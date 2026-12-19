package lifecycle

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	pep440 "github.com/aquasecurity/go-pep440-version"
	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const depsDevEndpoint = "https://api.deps.dev/v3alpha/versionbatch"

type depsDevProvider struct {
	client    http.Client
	private   sync.Map // known private package names in this invocation
	goPrivacy func() string
}

func newDepsDev() *depsDevProvider {
	return &depsDevProvider{goPrivacy: sync.OnceValue(goPrivacyPatterns), client: http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // Never forward the package list.
		},
	}}
}

type depsKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type depsRequest struct {
	Key depsKey `json:"versionKey"`
}

// Remember private projects across all installations and later batches.
func (p *depsDevProvider) rememberPrivate(ctx context.Context, components []Component) {
	for _, c := range components {
		if c.Private || (ctx.Err() == nil && c.depsEcosystem() == packageurl.TypeGolang && module.MatchPrefixPatterns(p.goPrivacy(), c.Name)) {
			p.private.Store(c.PrivacyKey(), true)
		}
	}
}

func (p *depsDevProvider) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	out := LookupResult{APIVersion: APIVersion}
	p.rememberPrivate(ctx, batch.Components)
	ids := make(map[depsRequest][]string)
	var requests []depsRequest
	for _, c := range batch.Components {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		key, ok := p.depsKey(&c)
		if !ok {
			out.Findings = append(out.Findings, Finding{ID: c.ID, Source: depsDevName, Scope: Upstream, Status: Unknown})
			continue
		}
		r := depsRequest{key}
		if ids[r] == nil {
			requests = append(requests, r)
		}
		ids[r] = append(ids[r], c.ID)
	}
	for chunk := range slices.Chunk(requests, 500) {
		answers, err := p.getVersions(ctx, chunk)
		for _, r := range chunk {
			f := answers[r]
			for _, id := range ids[r] {
				if err != nil && f.Status == "" {
					out.Errors = append(out.Errors, ComponentError{ID: id, Source: depsDevName, Reason: err.Error()})
					continue
				}
				f.ID, f.Status = id, cmp.Or(f.Status, Unknown)
				out.Findings = append(out.Findings, f)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return out, ctx.Err()
}

func (p *depsDevProvider) getVersions(ctx context.Context, requests []depsRequest) (map[depsRequest]Finding, error) {
	batch := struct {
		Requests []depsRequest `json:"requests"`
		Token    string        `json:"pageToken,omitempty"`
	}{Requests: requests}
	// An unset status distinguishes unanswered requests from completed pages on failure.
	answers := make(map[depsRequest]Finding, len(requests))
	for _, r := range requests {
		answers[r] = Finding{Source: depsDevName, Scope: Upstream}
	}
	for range requests {
		var reply struct {
			Responses []struct {
				Request depsRequest
				Version struct {
					IsDeprecated     bool
					DeprecatedReason string
				}
			}
			NextPageToken string
		}
		body, _ := json.Marshal(batch) // Only string fields, no custom marshalers.
		if err := providerJSON(ctx, &p.client, depsDevEndpoint, body, 8<<20, &reply); err != nil && !errors.Is(err, errProviderNotFound) {
			return answers, err
		}
		// Match only echoed requests, never canonicalized version keys or response positions.
		for _, row := range reply.Responses {
			if f, ok := answers[row.Request]; ok {
				if f.Status == "" && row.Version.IsDeprecated {
					f.Status, f.Reason = Deprecated, providerReason(row.Version.DeprecatedReason)
				} else {
					f.Status, f.Reason = Unknown, "" // Including duplicate answers.
				}
				answers[row.Request] = f
			}
		}
		if reply.NextPageToken == "" {
			return answers, nil
		}
		if len(reply.NextPageToken) > 4096 || reply.NextPageToken == batch.Token {
			break
		}
		batch.Token = reply.NextPageToken
	}
	return answers, errors.New("invalid deps.dev pagination")
}

const depsName = `[a-zA-Z0-9](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9])?`

var (
	depsAliases        = map[string]string{"go": packageurl.TypeGolang, "rubygems": packageurl.TypeGem}
	depsPyPISeparators = regexp.MustCompile(`[-_.]+`)
	depsPrivate        = regexp.MustCompile(`(?i)(^|[@:./_-])(private|local|localhost|internal|corp|intranet|lan)([:./_-]|$)`)
	depsGoBuild        = regexp.MustCompile(`(?i)[.-](dev|devel|dirty|snapshot)([.-]|$)`)
	depsPackageName    = regexp.MustCompile(`^` + depsName + `$`)
	depsFixedVersion   = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)*([.-](alpha|beta|rc|pre|m|ga|final|release|sp|android|jre)([.-]?[0-9]+)?)?$`)
)

func depsSemver(v string) bool { return semver.Canonical("v"+v) == "v"+v }

var depsRules = map[string]struct {
	system  string
	name    *regexp.Regexp
	version func(string) bool
}{
	packageurl.TypeNPM:   {"NPM", regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`), depsSemver},
	packageurl.TypeCargo: {"CARGO", regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`), depsSemver},
	packageurl.TypeGem:   {"RUBYGEMS", depsPackageName, depsFixedVersion.MatchString},
	packageurl.TypeMaven: {"MAVEN", regexp.MustCompile(`^` + depsName + `/` + depsName + `$`), depsFixedVersion.MatchString},
	packageurl.TypeNuget: {"NUGET", depsPackageName, regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}(-[a-zA-Z0-9.-]+)?$`).MatchString},
	packageurl.TypePyPi: {"PYPI", depsPackageName, func(version string) bool {
		v, err := pep440.Parse(version)
		return err == nil && v.Local() == "" && version == strings.TrimSpace(version)
	}},
}

func (c *Component) depsEcosystem() string {
	e := strings.ToLower(c.Ecosystem)
	return cmp.Or(depsAliases[e], e)
}

// PrivacyKey identifies the project, not a particular installation or release.
func (c *Component) PrivacyKey() string {
	e, name := c.depsEcosystem(), strings.ToLower(c.Name)
	if e == packageurl.TypePyPi {
		name = depsPyPISeparators.ReplaceAllString(name, "-")
	}
	return e + ":" + name
}

// Only send concrete library coordinates, never paths or raw PURLs.
func (p *depsDevProvider) depsKey(c *Component) (depsKey, bool) {
	name, version := c.Name, c.Version
	e := c.depsEcosystem()
	_, private := p.private.Load(c.PrivacyKey())
	if private || c.Type != Library || len(name) > 512 || len(version) > 512 ||
		depsPrivate.MatchString(name) || depsPrivate.MatchString(version) || (c.PURL != "" && !depsMatchesPURL(c, e)) {
		return depsKey{}, false
	}
	// Go validates the module path and major version together.
	if e == packageurl.TypeGolang {
		return depsKey{"GO", name, version}, publicGoModule(name, version)
	}
	rule, ok := depsRules[e]
	if !ok || !rule.name.MatchString(name) || !rule.version(version) {
		return depsKey{}, false
	}
	if e == packageurl.TypeMaven {
		name = strings.Replace(name, "/", ":", 1)
	}
	return depsKey{rule.system, name, version}, true
}

func publicGoModule(name, version string) bool {
	host, _, _ := strings.Cut(name, "/")
	return module.Check(name, version) == nil && module.CanonicalVersion(version) == version &&
		!module.IsPseudoVersion(version) && version != "v0.0.0" && !depsGoBuild.MatchString(version) &&
		net.ParseIP(host) == nil && !strings.HasSuffix(host, ".test") && !strings.HasSuffix(host, ".invalid")
}

func depsMatchesPURL(c *Component, ecosystem string) bool {
	pkg, err := packageurl.FromString(c.PURL)
	q := pkg.Qualifiers.Map()
	if err != nil || pkg.Type != ecosystem || cmp.Or(pkg.Version, c.Version) != c.Version ||
		cmp.Or(pkg.Subpath, q["repository_url"], q["download_url"], q["vcs_url"]) != "" {
		return false
	}
	full := strings.TrimPrefix(pkg.Namespace+"/"+pkg.Name, "/")
	switch ecosystem {
	case packageurl.TypePyPi:
		return strings.EqualFold(full, strings.ReplaceAll(c.Name, "_", "-"))
	case packageurl.TypeGolang, packageurl.TypeNuget:
		return strings.EqualFold(full, c.Name)
	}
	return full == c.Name && (ecosystem != packageurl.TypeMaven || pkg.Namespace != "")
}

// Read go env -w without invoking a toolchain. Fail closed on unreadable policy.
func goPrivacyPatterns() string {
	file := os.Getenv("GOENV")
	dir, err := os.UserConfigDir()
	if file == "" && err != nil {
		return "*"
	}
	var data []byte
	if file != "off" {
		file = cmp.Or(file, filepath.Join(dir, "go", "env"))
		info, err := os.Stat(file)
		if err == nil && info.Mode().IsRegular() && info.Size() <= 1<<20 {
			data, err = os.ReadFile(file)
			if err != nil {
				return "*"
			}
		} else if !os.IsNotExist(err) {
			return "*"
		}
	}
	keys := []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"}
	stored := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && slices.Contains(keys, key) {
			stored[key] = strings.TrimSuffix(value, "\r")
		}
	}
	for i, key := range keys {
		keys[i] = cmp.Or(os.Getenv(key), stored[key])
	}
	return strings.Join(keys, ",")
}

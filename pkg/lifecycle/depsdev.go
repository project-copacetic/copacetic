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
		// Programmatic callers can supply qualified PURLs directly, without
		// passing through the scanner's SetPackageURL normalization.
		e := c.depsEcosystem()
		qualified := strings.ContainsAny(c.PURL, "?#") && !depsMatchesPURL(&c, e)
		if c.Private || qualified || (ctx.Err() == nil && e == packageurl.TypeGolang && p.privateGoModule(c.Name)) {
			p.private.Store(c.PrivacyKey(), true)
		}
	}
}

func (p *depsDevProvider) isPrivate(c *Component) bool {
	_, private := p.private.Load(c.PrivacyKey())
	return private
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
			f, present := answers[r]
			// Leave omitted rows for the shared validator to report as
			// missing. Only a matching response can supply a cacheable finding.
			for _, id := range ids[r] {
				switch {
				case !present:
					out.Errors = append(out.Errors, ComponentError{ID: id, Source: depsDevName, Reason: "duplicate deps.dev response"})
				case f.Status != "":
					f.ID = id
					out.Findings = append(out.Findings, f)
				case err != nil:
					out.Errors = append(out.Errors, ComponentError{ID: id, Source: depsDevName, Reason: err.Error()})
				}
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
	// Only a matching response sets a status, including an explicit unknown.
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
		if err := providerJSON(ctx, &p.client, depsDevEndpoint, body, 8<<20, &reply); err != nil {
			return answers, err
		}
		// Match only echoed requests, never canonicalized version keys or response positions.
		for _, row := range reply.Responses {
			if f, ok := answers[row.Request]; ok {
				if f.Status != "" {
					// A duplicate invalidates this key for all remaining pages.
					delete(answers, row.Request)
					continue
				}
				if row.Version.IsDeprecated {
					f.Status, f.Reason = Deprecated, providerReason(row.Version.DeprecatedReason)
				} else {
					f.Status = Unknown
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
	depsPrivate      = regexp.MustCompile(`(?i)(^|[@:./_-])(private|local|localhost|internal|corp|intranet|lan)([:./_-]|$)`)
	depsGoBuild      = regexp.MustCompile(`(?i)[.-](dev|devel|dirty|snapshot)([.-]|$)`)
	depsPackageName  = regexp.MustCompile(`^` + depsName + `$`)
	depsFixedVersion = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)*([.-](alpha|beta|rc|pre|m|ga|final|release|sp|android|jre)([.-]?[0-9]+)?)?$`)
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

// Only send concrete library coordinates, never paths or raw PURLs.
func (p *depsDevProvider) depsKey(c *Component) (depsKey, bool) {
	name, version := c.Name, c.Version
	e := c.depsEcosystem()
	if p.isPrivate(c) || c.Type != Library || len(name) > 512 || len(version) > 512 ||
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
		net.ParseIP(host) == nil && !strings.HasSuffix(host, ".test") && !strings.HasSuffix(host, ".invalid") &&
		host != "home.arpa" && !strings.HasSuffix(host, ".home.arpa")
}

func depsMatchesPURL(c *Component, ecosystem string) bool {
	pkg, err := parsePackageURL(c.PURL)
	q := pkg.Qualifiers.Map()
	if err != nil || pkg.Type != ecosystem || cmp.Or(pkg.Version, c.Version) != c.Version ||
		cmp.Or(pkg.Subpath, q["repository_url"], q["download_url"], q["vcs_url"], q["tag_id"]) != "" {
		return false
	}
	full := strings.TrimPrefix(pkg.Namespace+"/"+pkg.Name, "/")
	switch ecosystem {
	case packageurl.TypePyPi:
		return NormalizePyPIName(full) == NormalizePyPIName(c.Name)
	case packageurl.TypeGolang:
		// An explicitly mixed-case path must agree exactly. Trivy can also
		// provide a completely lowercased PURL alongside the original name.
		folded := strings.ToLower(c.Name)
		return full == c.Name || full == folded
	case packageurl.TypeNuget:
		return strings.EqualFold(full, c.Name)
	}
	return full == c.Name && (ecosystem != packageurl.TypeMaven || pkg.Namespace != "")
}

// Match both the original path and the spelling a scanner may have folded.
// Only privacy checks use these aliases; outbound requests keep the exact path.
func (p *depsDevProvider) privateGoModule(name string) bool {
	patterns := p.goPrivacy()
	return module.MatchPrefixPatterns(patterns, name) || module.MatchPrefixPatterns(patterns, strings.ToLower(name))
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
	patterns := strings.Join(keys, ",")
	if folded := strings.ToLower(patterns); folded != patterns {
		return patterns + "," + folded
	}
	return patterns
}

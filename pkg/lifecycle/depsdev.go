package lifecycle

import (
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

func newDepsDev() LifecycleProvider {
	return &depsDevProvider{goPrivacy: sync.OnceValue(goPrivacyPatterns), client: http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // Never forward the package list.
		},
	}}
}

type depsVersionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type depsRequest struct {
	Key depsVersionKey `json:"versionKey"`
}

type depsVersion struct {
	Deprecated bool   `json:"isDeprecated"`
	Reason     string `json:"deprecatedReason"`
}

// Suppress the whole project when any installation is known to be private.
// Version spellings vary across inventories (e.g. PyPI 1.2 and 1.2.0), and
// the package name itself can disclose private information.
func (c *Component) PrivacyKey() string {
	ecosystem, name := strings.ToLower(c.Ecosystem), strings.ToLower(c.Name)
	switch ecosystem {
	case packageurl.TypePyPi:
		name = depsPyPISeparators.ReplaceAllString(name, "-")
	case "go":
		ecosystem = packageurl.TypeGolang
	case "rubygems":
		ecosystem = packageurl.TypeGem
	}
	return ecosystem + ":" + name
}

func (p *depsDevProvider) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	result := LookupResult{APIVersion: APIVersion}
	for i := range batch.Components {
		c := &batch.Components[i]
		if c.Private {
			p.private.Store(c.PrivacyKey(), true)
		}
	}
	ids := make(map[depsVersionKey][]string)
	var requests []depsRequest
	for i := range batch.Components {
		c := &batch.Components[i]
		if err := ctx.Err(); err != nil {
			return result, err
		}
		key, ok := p.depsKey(c)
		_, private := p.private.Load(c.PrivacyKey())
		if !ok || private {
			result.Findings = append(result.Findings, Finding{ID: c.ID, Source: depsDevName, Scope: Upstream, Status: Unknown})
			continue
		}
		if ids[key] == nil {
			requests = append(requests, depsRequest{Key: key})
		}
		ids[key] = append(ids[key], c.ID)
	}

	// Bound each POST and keep completed batches/pages if the budget expires.
	for chunk := range slices.Chunk(requests, 500) {
		versions, err := p.getVersions(ctx, chunk)
		for _, req := range chunk {
			version, found := versions[req.Key]
			for _, id := range ids[req.Key] {
				if !found && err != nil {
					result.Errors = append(result.Errors, ComponentError{ID: id, Source: depsDevName, Reason: err.Error()})
					continue
				}
				f := Finding{ID: id, Source: depsDevName, Scope: Upstream, Status: Unknown}
				if version.Deprecated {
					f.Status, f.Reason = Deprecated, version.Reason
				}
				result.Findings = append(result.Findings, f)
			}
		}
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
	}
	return result, nil
}

func (p *depsDevProvider) getVersions(ctx context.Context, requests []depsRequest) (map[depsVersionKey]depsVersion, error) {
	batch := struct {
		Requests []depsRequest `json:"requests"`
		Token    string        `json:"pageToken,omitempty"`
	}{Requests: requests}
	requested := make(map[depsVersionKey]bool, len(requests))
	for _, req := range requests {
		requested[req.Key] = true
	}
	versions := make(map[depsVersionKey]depsVersion)
	for page := 0; page < len(requests); page++ {
		body, err := json.Marshal(batch)
		if err != nil {
			return versions, err
		}
		var reply struct {
			Responses []struct {
				Request depsRequest `json:"request"`
				Version depsVersion `json:"version"`
			} `json:"responses"`
			Next string `json:"nextPageToken"`
		}
		err = providerJSON(ctx, &p.client, depsDevEndpoint, body, 8<<20, &reply)
		if errors.Is(err, errProviderNotFound) {
			return versions, nil
		}
		if err != nil {
			return versions, err
		}
		for _, item := range reply.Responses {
			// Only the echoed request is uncanonicalized. The version's own
			// key can differ; response order and PyPI projectStatus are not evidence.
			key := item.Request.Key
			if !requested[key] {
				continue
			}
			if _, duplicate := versions[key]; duplicate {
				versions[key] = depsVersion{}
			} else {
				versions[key] = item.Version
			}
		}
		if reply.Next == "" {
			return versions, nil
		}
		if len(reply.Next) > 4096 || reply.Next == batch.Token {
			break
		}
		batch.Token = reply.Next
	}
	return versions, errors.New("invalid deps.dev pagination")
}

var (
	depsPyPISeparators = regexp.MustCompile(`[-_.]+`)
	depsPrivate        = regexp.MustCompile(`(?i)(^|[@:./_-])(private|local|localhost|internal|corp|intranet|lan)([:./_-]|$)`)
	depsGoBuild        = regexp.MustCompile(`(?i)[.-](dev|devel|dirty|snapshot)([.-]|$)`)
	depsPackageName    = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_.-]*[a-zA-Z0-9])?$`)
	depsNPMName        = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	depsNugetVersion   = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}(-[a-zA-Z0-9.-]+)?$`)
	depsCargoName      = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)
	// Maven and RubyGems have much looser version syntax than SemVer. Accept
	// numeric releases and common fixed qualifiers, not ranges or snapshots.
	depsFixedVersion = regexp.MustCompile(`(?i)^[0-9]+(\.[0-9]+)*([.-](alpha|beta|rc|pre|m|ga|final|release|sp|android|jre)([.-]?[0-9]+)?)?$`)
)

// Allow only concrete library coordinates for the ecosystems we inventory.
// In particular, never use a filesystem path or a raw PURL as a package name.
func (p *depsDevProvider) depsKey(c *Component) (depsVersionKey, bool) {
	name, version := c.Name, c.Version
	if c.Type != Library || c.Private || len(name) == 0 || len(name) > 512 || len(version) == 0 || len(version) > 512 ||
		depsPrivate.MatchString(name) || depsPrivate.MatchString(version) {
		return depsVersionKey{}, false
	}
	ecosystem := strings.ToLower(c.Ecosystem)
	switch ecosystem {
	case "go":
		ecosystem = packageurl.TypeGolang
	case "rubygems":
		ecosystem = packageurl.TypeGem
	}
	if c.PURL != "" && !depsMatchesPURL(c, ecosystem) {
		return depsVersionKey{}, false
	}
	key := depsVersionKey{Name: name, Version: version}
	switch ecosystem {
	case packageurl.TypeNPM, packageurl.TypeCargo:
		key.System = strings.ToUpper(ecosystem)
		pattern := depsNPMName
		if ecosystem == packageurl.TypeCargo {
			pattern = depsCargoName
		}
		v := "v" + version
		return key, pattern.MatchString(name) && semver.IsValid(v) && semver.Canonical(v) == v
	case packageurl.TypeMaven:
		group, artifact, ok := strings.Cut(name, "/")
		key.System, key.Name = "MAVEN", group+":"+artifact
		return key, ok && depsPackageName.MatchString(group) && depsPackageName.MatchString(artifact) && depsFixedVersion.MatchString(version)
	case packageurl.TypeGem:
		key.System = "RUBYGEMS"
		return key, depsPackageName.MatchString(name) && depsFixedVersion.MatchString(version)
	case packageurl.TypeNuget:
		key.System = "NUGET"
		return key, depsPackageName.MatchString(name) && depsNugetVersion.MatchString(version)
	case packageurl.TypePyPi:
		key.System = "PYPI"
		v, err := pep440.Parse(version)
		return key, depsPackageName.MatchString(name) && err == nil && v.Local() == "" && version == strings.TrimSpace(version)
	case packageurl.TypeGolang:
		key.System = "GO"
		return key, publicGoModule(name, version) && !module.MatchPrefixPatterns(p.goPrivacy(), name)
	default:
		return depsVersionKey{}, false
	}
}

func depsMatchesPURL(c *Component, ecosystem string) bool {
	pkg, err := packageurl.FromString(c.PURL)
	if err != nil || pkg.Type != ecosystem || (pkg.Version != "" && pkg.Version != c.Version) || pkg.Subpath != "" {
		return false
	}
	for _, q := range pkg.Qualifiers {
		if q.Key == "repository_url" || q.Key == "download_url" || q.Key == "vcs_url" {
			return false
		}
	}
	full := pkg.Name
	if pkg.Namespace != "" {
		full = pkg.Namespace + "/" + full
	}
	switch ecosystem {
	case packageurl.TypePyPi:
		return strings.EqualFold(full, strings.ReplaceAll(c.Name, "_", "-"))
	case packageurl.TypeGolang, packageurl.TypeNuget:
		return strings.EqualFold(full, c.Name)
	case packageurl.TypeMaven:
		return pkg.Namespace != "" && full == c.Name
	default:
		return full == c.Name
	}
}

func publicGoModule(name, version string) bool {
	if module.Check(name, version) != nil || module.CanonicalVersion(version) != version || module.IsPseudoVersion(version) || version == "v0.0.0" || depsGoBuild.MatchString(version) {
		return false
	}
	host, _, _ := strings.Cut(name, "/")
	if net.ParseIP(host) != nil || strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".invalid") {
		return false
	}
	return true
}

// Honor both process settings and `go env -w` without running a toolchain or
// requiring one on PATH. A nonempty environment value overrides the file.
func goPrivacyPatterns() string {
	file := os.Getenv("GOENV")
	if file == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "*"
		}
		file = filepath.Join(dir, "go", "env")
	}
	keys := []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"}
	values := make(map[string]string)
	if file != "off" {
		info, err := os.Stat(file)
		switch {
		case os.IsNotExist(err):
		case err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20:
			return "*" // Don't disclose Go names if the policy cannot be read.
		default:
			data, err := os.ReadFile(file)
			if err != nil {
				return "*"
			}
			for line := range strings.SplitSeq(string(data), "\n") {
				key, value, ok := strings.Cut(line, "=")
				if ok && slices.Contains(keys, key) {
					values[key] = strings.TrimSuffix(value, "\r")
				}
			}
		}
	}
	var patterns []string
	for _, key := range keys {
		value := os.Getenv(key)
		if value == "" {
			value = values[key]
		}
		if value != "" {
			patterns = append(patterns, value)
		}
	}
	return strings.Join(patterns, ",")
}

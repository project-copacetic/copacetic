package patch

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/containerd/platforms"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
)

func (t *lifecycleTarget) reportOnly(ctx context.Context, opts *types.Options) {
	if t.updates == nil {
		return
	}
	if opts.OCISource != nil {
		t.configDigest, _ = opts.OCISource.PlatformConfigDigest(ctx, &t.platform.Platform)
	}
	t.assessOS(ctx, opts.Lifecycle, nil, "")
	t.result.Assess(ctx, opts.Lifecycle, t.withReportInventory(nil))
}

// A tag or architecture alone cannot bind observations to the input.
func (t *lifecycleTarget) matchesReport() bool {
	if t.updates == nil || t.configDigest == "" || t.updates.ImageID != t.configDigest.String() {
		return false
	}
	cfg := t.updates.Metadata.Config
	reported := ispec.Platform{OS: cfg.OS, Architecture: cfg.Arch, Variant: cfg.Variant}
	return cfg.OS != "" && cfg.Arch != "" && platforms.Format(platforms.Normalize(reported)) == platforms.Format(platforms.Normalize(t.platform.Platform))
}

// Native metadata takes precedence at a known installation. Privacy is a
// property of the project, even if the observation carrying it is a duplicate.
func (t *lifecycleTarget) withReportInventory(found []lifecycle.Component) []lifecycle.Component {
	if t.updates == nil || len(t.updates.Packages) == 0 {
		return found
	}
	if !t.matchesReport() {
		t.result.Gaps = append(t.result.Gaps, "Skipped Trivy inventory: image configuration digest or platform could not be verified.")
		return found
	}
	type key struct{ ecosystem, name, location string }
	observed := map[key]string{}
	installed := map[key]bool{}
	private := map[string]bool{}
	for _, c := range found {
		installed[key{c.Ecosystem, c.Name, c.Version}] = true
		if c.Private {
			private[c.PrivacyKey()] = true
		}
		for _, p := range c.Paths {
			observed[key{c.Ecosystem, c.Name, inventoryPath(c.Type, p)}] = c.Version
		}
	}
	skipped := 0
	for _, entry := range t.updates.Packages {
		c, ok := reportComponent(entry)
		if !ok {
			skipped++
			continue
		}
		if c.Private {
			private[c.PrivacyKey()] = true
		}
		if entry.Path == "" && installed[key{c.Ecosystem, c.Name, c.Version}] {
			continue
		}
		location := inventoryPath(c.Type, entry.Path)
		version, exists := observed[key{c.Ecosystem, c.Name, location}]
		switch {
		case !exists:
			found = append(found, c)
		case version != c.Version:
			skipped++
		}
	}
	for i := range found {
		found[i].Private = private[found[i].PrivacyKey()]
	}
	if skipped > 0 {
		t.result.Gaps = append(t.result.Gaps, fmt.Sprintf("Skipped %d conflicting or unversioned Trivy package entries.", skipped))
	}
	return found
}

func inventoryPath(kind lifecycle.Kind, p string) string {
	if p == "" || kind == lifecycle.OSPackage {
		return ""
	}
	return path.Join("/", p)
}

var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)

// Trivy moves the epoch into a qualifier. Keep a single version for PURL and package comparisons.
func restoreEpoch(p *packageurl.PackageURL, value string) bool {
	if value == "" || (p.Type != packageurl.TypeDebian && p.Type != packageurl.TypeRPM) {
		return true
	}
	epoch, err := strconv.ParseUint(value, 10, 32)
	if err != nil || strings.Contains(p.Version, ":") {
		return false
	}
	if epoch != 0 {
		p.Version = strconv.FormatUint(epoch, 10) + ":" + p.Version
	}
	return true
}

func reportComponent(entry unversioned.ReportPackage) (lifecycle.Component, bool) {
	if entry.PURL == nil || entry.PURL.Version == "" {
		return lifecycle.Component{}, false
	}
	p := *entry.PURL
	q := p.Qualifiers.Map()
	if !restoreEpoch(&p, q["epoch"]) {
		return lifecycle.Component{}, false
	}
	if entry.Version != "" && entry.Version != p.Version {
		return lifecycle.Component{}, false
	}
	c := lifecycle.Component{Type: lifecycle.Library, Ecosystem: p.Type, Name: p.Name, Version: p.Version, Evidence: "Trivy package inventory"}
	c.Private = cmp.Or(q["download_url"], q["vcs_url"]) != ""
	c.SetPackageURL(&p)
	if entry.Path != "" {
		c.Paths = []string{path.Join("/", entry.Path)}
	}
	switch p.Type {
	case packageurl.TypeDebian, packageurl.TypeRPM, packageurl.TypeApk:
		c.Type, c.Owner = lifecycle.OSPackage, lifecycle.DistributionOwner
		// Trivy lowercases APK PURLs, but the installed name can be mixed case.
		if p.Type == packageurl.TypeApk && strings.EqualFold(entry.Name, p.Name) {
			c.Name = entry.Name
		}
	case packageurl.TypePyPi:
		c.Name = pythonNameSeparators.ReplaceAllString(strings.ToLower(c.Name), "-")
		entry.Name = pythonNameSeparators.ReplaceAllString(entry.Name, "-")
	default:
		if p.Namespace != "" {
			c.Name = p.Namespace + "/" + p.Name
		}
		if p.Type == packageurl.TypeNPM {
			c.Name = strings.ToLower(c.Name)
		}
	}
	names := []string{"", p.Name, c.Name}
	if p.Type == packageurl.TypeMaven {
		names = append(names, p.Namespace+":"+p.Name)
	}
	return c, slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, entry.Name) })
}

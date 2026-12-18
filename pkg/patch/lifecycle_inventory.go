package patch

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/containerd/platforms"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	packageurl "github.com/package-url/packageurl-go"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
)

// A mutable tag or a matching architecture alone cannot establish that
// scanner observations, including OS metadata, belong to the selected image.
func (t *lifecycleTarget) matchesReport() bool {
	if t.updates == nil || t.configDigest == "" || t.updates.ImageID != t.configDigest.String() {
		return false
	}
	cfg := t.updates.Metadata.Config
	reported := ispec.Platform{OS: cfg.OS, Architecture: cfg.Arch, Variant: cfg.Variant}
	return cfg.OS != "" && cfg.Arch != "" && platforms.Format(platforms.Normalize(reported)) == platforms.Format(platforms.Normalize(t.platform.Platform))
}

var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)

// A report's update list is not an inventory. Accept the optional package list
// only for the exact input config and platform.
func (t *lifecycleTarget) withReportInventory(found []lifecycle.Component) []lifecycle.Component {
	if t.updates == nil || len(t.updates.Packages) == 0 {
		return found
	}
	if !t.matchesReport() {
		t.result.Gaps = append(t.result.Gaps, "Skipped Trivy inventory: image configuration digest or platform could not be verified.")
		return found
	}
	type key struct{ ecosystem, name, location string }
	observed := make(map[key]string)
	// Inventory paths may point to a directory, a manifest or no file at
	// all. Never let a second observation disclose known-private coordinates.
	type coordinate struct{ ecosystem, name, version string }
	private := make(map[string]bool)
	installed := make(map[coordinate]bool)
	for _, c := range found {
		id := coordinate{c.Ecosystem, c.Name, c.Version}
		installed[id] = true
		if c.Private {
			private[c.PrivacyKey()] = true
		}
		for _, p := range c.Paths {
			if c.Type == lifecycle.OSPackage {
				p = ""
			}
			observed[key{c.Ecosystem, c.Name, p}] = c.Version
		}
	}
	skipped := 0
	for _, entry := range t.updates.Packages {
		c, ok := reportComponent(entry)
		if !ok {
			skipped++
			continue
		}
		id := coordinate{c.Ecosystem, c.Name, c.Version}
		if c.Private {
			private[c.PrivacyKey()] = true
		}
		if len(c.Paths) == 0 && installed[id] {
			continue
		}
		location := ""
		if len(c.Paths) > 0 && c.Type != lifecycle.OSPackage {
			location = c.Paths[0]
		}
		if version, exists := observed[key{c.Ecosystem, c.Name, location}]; exists {
			// Native observations carry ownership, privacy and installation evidence.
			if version != c.Version {
				skipped++
			}
			continue
		}
		found = append(found, c)
	}
	// Include privacy evidence from both sources even if the observation
	// carrying it was a duplicate and did not add a new installation.
	for i := range found {
		c := &found[i]
		if private[c.PrivacyKey()] {
			c.Private = true
		}
	}
	if skipped > 0 {
		t.result.Gaps = append(t.result.Gaps, fmt.Sprintf("Skipped %d conflicting or unversioned Trivy package entries.", skipped))
	}
	return found
}

func reportComponent(entry unversioned.ReportPackage) (lifecycle.Component, bool) {
	p, err := packageurl.FromString(entry.PURL)
	if err != nil || p.Name == "" || p.Version == "" {
		return lifecycle.Component{}, false
	}
	// Trivy moves the epoch from the distribution version to a PURL
	// qualifier. Restore it before comparing against the installed version
	// or removing qualifiers, so different epochs never match by accident.
	if p.Type == packageurl.TypeDebian || p.Type == packageurl.TypeRPM {
		for _, q := range p.Qualifiers {
			if q.Key != "epoch" {
				continue
			}
			epoch, err := strconv.ParseUint(q.Value, 10, 32)
			if err != nil || strings.Contains(p.Version, ":") {
				return lifecycle.Component{}, false
			}
			if epoch != 0 {
				p.Version = strconv.FormatUint(epoch, 10) + ":" + p.Version
			}
		}
	}
	if entry.Version != "" && entry.Version != p.Version {
		return lifecycle.Component{}, false
	}
	c := lifecycle.Component{Type: lifecycle.Library, Ecosystem: p.Type, Name: p.Name, Version: p.Version, Evidence: "Trivy package inventory"}
	switch p.Type {
	case packageurl.TypeDebian, packageurl.TypeRPM, packageurl.TypeApk:
		c.Type = lifecycle.OSPackage
		c.Owner = lifecycle.DistributionOwner
	default:
		if p.Namespace != "" {
			c.Name = p.Namespace + "/" + p.Name
		}
	}
	switch p.Type {
	case packageurl.TypePyPi:
		c.Name = pythonNameSeparators.ReplaceAllString(strings.ToLower(c.Name), "-")
		entry.Name = pythonNameSeparators.ReplaceAllString(strings.ToLower(entry.Name), "-")
	case packageurl.TypeNPM:
		c.Name = strings.ToLower(c.Name)
	}
	mavenName := p.Type == packageurl.TypeMaven && entry.Name == p.Namespace+":"+p.Name
	if entry.Name != "" && !strings.EqualFold(entry.Name, c.Name) && !strings.EqualFold(entry.Name, p.Name) && !mavenName {
		return lifecycle.Component{}, false
	}
	if entry.Path != "" {
		c.Paths = []string{path.Join("/", entry.Path)}
	}
	// File locations and private repository URLs do not belong in provider batches.
	for _, q := range p.Qualifiers {
		if q.Key == "repository_url" || q.Key == "download_url" || q.Key == "vcs_url" {
			c.Private = true
		}
	}
	p.Subpath = ""
	p.Qualifiers = nil
	c.PURL = p.ToString()
	return c, true
}

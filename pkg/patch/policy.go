package patch

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// PackagePolicy configures per-package exclusions and exact version pins so
// operators can skip a known-bad community patch release (e.g. foo@1.2.4) or
// pin a specific safe version while still shipping all other fixes.
type PackagePolicy struct {
	// Exclude rules match either "name" (exclude package at any version) or
	// "name@version" (exclude only when selected FixedVersion equals version).
	Exclude []string
	// Pin rules have the form "name=version", overriding the selected FixedVersion
	// for that package when the pinned version satisfies the advisory.
	Pin []string
}

type excludeRule struct {
	name    string
	version string // empty means exclude package regardless of target version
}

// ParsePackagePolicy validates and parses CLI --exclude-pkg and --pin-pkg specs.
func ParsePackagePolicy(excludes, pins []string) (*PackagePolicy, error) {
	p := &PackagePolicy{}
	for _, raw := range excludes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "@") {
			// Scoped npm package: @scope/pkg or @scope/pkg@version
			lastAt := strings.LastIndex(s, "@")
			if lastAt <= 0 {
				return nil, fmt.Errorf("invalid --exclude-pkg value %q", raw)
			}
			if lastAt == 0 {
				// No version suffix; valid scoped name
				p.Exclude = append(p.Exclude, s)
			} else {
				ver := strings.TrimSpace(s[lastAt+1:])
				if ver == "" {
					return nil, fmt.Errorf("invalid --exclude-pkg value %q: empty version after '@'", raw)
				}
				p.Exclude = append(p.Exclude, s)
			}
			continue
		}
		if name, ver, hasAt := strings.Cut(s, "@"); hasAt {
			if strings.TrimSpace(name) == "" || strings.TrimSpace(ver) == "" {
				return nil, fmt.Errorf("invalid --exclude-pkg value %q: expected name or name@version", raw)
			}
		}
		p.Exclude = append(p.Exclude, s)
	}

	for _, raw := range pins {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		name, ver, ok := strings.Cut(s, "=")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(ver) == "" {
			return nil, fmt.Errorf("invalid --pin-pkg value %q: expected name=version", raw)
		}
		p.Pin = append(p.Pin, strings.TrimSpace(name)+"="+strings.TrimSpace(ver))
	}
	return p, nil
}

func (p *PackagePolicy) parseRules() ([]excludeRule, map[string]string) {
	if p == nil {
		return nil, nil
	}
	var excludes []excludeRule
	for _, s := range p.Exclude {
		if strings.HasPrefix(s, "@") {
			lastAt := strings.LastIndex(s, "@")
			if lastAt > 0 {
				excludes = append(excludes, excludeRule{name: s[:lastAt], version: s[lastAt+1:]})
			} else {
				excludes = append(excludes, excludeRule{name: s})
			}
			continue
		}
		if name, ver, ok := strings.Cut(s, "@"); ok {
			excludes = append(excludes, excludeRule{name: name, version: ver})
		} else {
			excludes = append(excludes, excludeRule{name: s})
		}
	}
	pins := make(map[string]string, len(p.Pin))
	for _, s := range p.Pin {
		if name, ver, ok := strings.Cut(s, "="); ok {
			pins[name] = ver
		}
	}
	return excludes, pins
}

// ApplyPackagePolicy mutates manifest in place according to policy, returning
// the list of human-readable policy actions taken (exclusions and pins).
func ApplyPackagePolicy(manifest *unversioned.UpdateManifest, policy *PackagePolicy) []string {
	if manifest == nil || policy == nil || (len(policy.Exclude) == 0 && len(policy.Pin) == 0) {
		return nil
	}
	excludes, pins := policy.parseRules()
	var notes []string

	applySlice := func(pkgs []unversioned.UpdatePackage, summary *unversioned.PatchSummary) []unversioned.UpdatePackage {
		for i := range pkgs {
			u := &pkgs[i]
			if u.FixedVersion == "" {
				continue
			}

			// Apply pin first (if configured for this package).
			if pinnedVer, ok := pins[u.Name]; ok {
				if u.AdvisoryFixedVersions != "" && !report.AdvisorySatisfiedByVersion(u.AdvisoryFixedVersions, pinnedVer) {
					notes = append(notes, fmt.Sprintf("pin %s=%s does not satisfy %s (%s); marking unresolved", u.Name, pinnedVer, u.VulnerabilityID, u.AdvisoryFixedVersions))
					u.FixedVersion = ""
					if summary != nil && summary.Patched > 0 {
						summary.Patched--
						summary.Skipped++
					}
					continue
				}
				notes = append(notes, fmt.Sprintf("pinned %s from %s to %s", u.Name, u.FixedVersion, pinnedVer))
				u.FixedVersion = pinnedVer
			}

			// Apply exclusions (either whole package or exact name@version).
			for _, ex := range excludes {
				if ex.name != u.Name {
					continue
				}
				if ex.version == "" || ex.version == u.FixedVersion {
					notes = append(notes, fmt.Sprintf("excluded %s@%s (%s)", u.Name, u.FixedVersion, u.VulnerabilityID))
					u.FixedVersion = ""
					if summary != nil && summary.Patched > 0 {
						summary.Patched--
						summary.Skipped++
					}
					break
				}
			}
		}
		return pkgs
	}

	manifest.OSUpdates = applySlice(manifest.OSUpdates, manifest.OSSummary)
	manifest.LangUpdates = applySlice(manifest.LangUpdates, manifest.LibrarySummary)
	return notes
}

// PatchPlanEntry describes a single planned package target for --dry-run output
// and machine-readable batch-failure attribution.
type PatchPlanEntry struct {
	Class            string   `json:"class"`
	Type             string   `json:"type"`
	Name             string   `json:"name"`
	PkgPath          string   `json:"pkgPath,omitempty"`
	InstalledVersion string   `json:"installedVersion"`
	TargetVersion    string   `json:"targetVersion,omitempty"`
	Status           string   `json:"status"` // "planned" or "skipped"
	Advisories       []string `json:"advisories,omitempty"`
}

// PatchPlan is the machine-readable JSON emitted by --dry-run.
type PatchPlan struct {
	Image       string           `json:"image,omitempty"`
	Platform    string           `json:"platform,omitempty"`
	PolicyNotes []string         `json:"policyNotes,omitempty"`
	Entries     []PatchPlanEntry `json:"entries"`
}

// BuildPatchPlan converts a parsed, policy-filtered UpdateManifest into a
// deterministic, machine-readable PatchPlan grouped by (class, type, name, pkgPath).
func BuildPatchPlan(image, platform string, manifest *unversioned.UpdateManifest, policyNotes []string) *PatchPlan {
	plan := &PatchPlan{
		Image:       image,
		Platform:    platform,
		PolicyNotes: policyNotes,
		Entries:     []PatchPlanEntry{},
	}
	if manifest == nil {
		return plan
	}

	type planKey struct {
		class, pkgType, name, pkgPath, target string
	}
	byKey := make(map[planKey]*PatchPlanEntry)
	addRows := func(class string, rows []unversioned.UpdatePackage) {
		for _, u := range rows {
			c := u.Class
			if c == "" {
				c = class
			}
			k := planKey{c, u.Type, u.Name, u.PkgPath, u.FixedVersion}
			entry, exists := byKey[k]
			if !exists {
				status := "planned"
				if u.FixedVersion == "" {
					status = "skipped"
				}
				entry = &PatchPlanEntry{
					Class:            c,
					Type:             u.Type,
					Name:             u.Name,
					PkgPath:          u.PkgPath,
					InstalledVersion: u.InstalledVersion,
					TargetVersion:    u.FixedVersion,
					Status:           status,
				}
				byKey[k] = entry
			}
			if u.VulnerabilityID != "" {
				entry.Advisories = append(entry.Advisories, u.VulnerabilityID)
			}
		}
	}

	addRows("os-pkgs", manifest.OSUpdates)
	addRows(utils.LangPackages, manifest.LangUpdates)

	for _, e := range byKey {
		sort.Strings(e.Advisories)
		e.Advisories = utils.DeduplicateStringSlice(e.Advisories)
		plan.Entries = append(plan.Entries, *e)
	}
	sort.Slice(plan.Entries, func(i, j int) bool {
		a, b := plan.Entries[i], plan.Entries[j]
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.PkgPath != b.PkgPath {
			return a.PkgPath < b.PkgPath
		}
		return a.TargetVersion < b.TargetVersion
	})
	return plan
}

// WritePatchPlan writes plan as formatted JSON to w.
func WritePatchPlan(w io.Writer, plan *PatchPlan) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

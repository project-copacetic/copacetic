package patch

import (
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

var pep503NormRe = regexp.MustCompile(`[-_.]+`)

func normalizePolicyPackageName(pkgType, name string) string {
	switch pkgType {
	case utils.PythonPackages:
		return strings.ToLower(pep503NormRe.ReplaceAllString(name, "-"))
	case utils.DotNetPackages:
		return strings.ToLower(name)
	default:
		return name
	}
}

// PatchPlanEntry describes a single planned package target for --dry-run output
// and machine-readable batch-failure attribution.
type PatchPlanEntry struct {
	Class            string            `json:"class"`
	Type             string            `json:"type"`
	Name             string            `json:"name"`
	PkgPath          string            `json:"pkgPath,omitempty"`
	InstalledVersion string            `json:"installedVersion"`
	TargetVersion    string            `json:"targetVersion,omitempty"`
	Status           string            `json:"status"` // "planned" or "skipped"
	Advisories       []string          `json:"advisories,omitempty"`
	BehaviorWarnings []BehaviorWarning `json:"behaviorWarnings,omitempty"`
}

// PatchPlan is the machine-readable JSON emitted by --dry-run.
type PatchPlan struct {
	Image    string           `json:"image,omitempty"`
	Platform string           `json:"platform,omitempty"`
	Entries  []PatchPlanEntry `json:"entries"`
}

// BuildPatchPlan converts a parsed UpdateManifest into a deterministic,
// machine-readable PatchPlan grouped by (class, type, name, pkgPath).
func BuildPatchPlan(image, platform string, manifest *unversioned.UpdateManifest) *PatchPlan {
	plan := &PatchPlan{
		Image:    image,
		Platform: platform,
		Entries:  []PatchPlanEntry{},
	}
	if manifest == nil {
		return plan
	}

	supportedLangTypes := map[string]bool{
		utils.PythonPackages: true,
		utils.NodePackages:   true,
		utils.GoModules:      true,
		utils.GoBinary:       true,
		utils.DotNetPackages: true,
	}

	type planKey struct {
		class, pkgType, name, pkgPath, target string
	}
	byKey := make(map[planKey]*PatchPlanEntry)
	cwesByKey := make(map[planKey][]string)
	addRows := func(class string, rows []unversioned.UpdatePackage) {
		for i := range rows {
			u := &rows[i]
			c := u.Class
			if c == "" {
				c = class
			}
			target := u.FixedVersion
			status := "planned"
			if target == "" {
				status = "skipped"
			} else if c == utils.LangPackages && u.Type != "" && !supportedLangTypes[u.Type] {
				status = "skipped"
				target = ""
			}
			k := planKey{c, u.Type, u.Name, u.PkgPath, target}
			entry, exists := byKey[k]
			if !exists {
				entry = &PatchPlanEntry{
					Class:            c,
					Type:             u.Type,
					Name:             u.Name,
					PkgPath:          u.PkgPath,
					InstalledVersion: u.InstalledVersion,
					TargetVersion:    target,
					Status:           status,
				}
				byKey[k] = entry
			}
			if u.VulnerabilityID != "" {
				entry.Advisories = append(entry.Advisories, u.VulnerabilityID)
			}
			if len(u.CweIDs) > 0 {
				cwesByKey[k] = append(cwesByKey[k], u.CweIDs...)
			}
		}
	}

	addRows("os-pkgs", manifest.OSUpdates)
	addRows(utils.LangPackages, manifest.LangUpdates)

	for k, e := range byKey {
		sort.Strings(e.Advisories)
		e.Advisories = utils.DeduplicateStringSlice(e.Advisories)
		if e.Status == "planned" && e.Class == utils.LangPackages {
			e.BehaviorWarnings = EvaluateBehaviorWarnings(e.Type, e.Name, e.InstalledVersion, e.TargetVersion, cwesByKey[k])
		}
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

// WritePatchPlans writes a list of per-platform patch plans as formatted JSON to w.
func WritePatchPlans(w io.Writer, plans []*PatchPlan) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plans)
}

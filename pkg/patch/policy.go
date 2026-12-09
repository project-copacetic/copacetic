package patch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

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

// PatchPlan is the machine-readable JSON emitted by --dry-run (or rendered via
// pkg/tui when stdout is an interactive terminal).
type PatchPlan struct {
	Image    string           `json:"image,omitempty"`
	Platform string           `json:"platform,omitempty"`
	Entries  []PatchPlanEntry `json:"entries"`
}

// BuildPatchPlan converts a parsed UpdateManifest into a deterministic,
// machine-readable PatchPlan grouped by (class, type, name, pkgPath).
func BuildPatchPlan(image, platform string, manifest *unversioned.UpdateManifest) *PatchPlan {
	return BuildPatchPlanWithOptions(image, platform, manifest, "")
}

// BuildPatchPlanWithOptions builds a dry-run patch plan reflecting runtime
// policy such as toolchainPatchLevel (Go stdlib updates are skipped unless
// toolchainPatchLevel is explicitly set).
func BuildPatchPlanWithOptions(image, platform string, manifest *unversioned.UpdateManifest, toolchainPatchLevel string) *PatchPlan {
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

	const (
		planStatusPlanned = "planned"
		planStatusSkipped = "skipped"
	)

	type planKey struct {
		class, pkgType, name, pkgPath, installed, target string
	}
	byKey := make(map[planKey]*PatchPlanEntry)
	advCtxByKey := make(map[planKey][]AdvisoryContext)
	addRows := func(class string, rows []unversioned.UpdatePackage) {
		for i := range rows {
			u := &rows[i]
			c := u.Class
			if c == "" {
				c = class
			}
			target := u.FixedVersion
			status := planStatusPlanned
			switch {
			case target == "":
				status = planStatusSkipped
			case c == utils.LangPackages && (u.Type == "" || !supportedLangTypes[u.Type]):
				status = planStatusSkipped
				target = ""
			case c == utils.LangPackages && (u.Type == utils.GoBinary || u.Type == utils.GoModules) && u.Name == "stdlib" && toolchainPatchLevel == "":
				// Go stdlib patching requires explicit --toolchain-patch-level opt-in.
				status = planStatusSkipped
				target = ""
			}
			k := planKey{c, u.Type, u.Name, u.PkgPath, u.InstalledVersion, target}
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
			if u.AdvisoryTitle != "" || len(u.CweIDs) > 0 {
				advCtxByKey[k] = append(advCtxByKey[k], AdvisoryContext{
					ID:         u.VulnerabilityID,
					Title:      u.AdvisoryTitle,
					PrimaryURL: u.AdvisoryURL,
					CweIDs:     u.CweIDs,
				})
			}
		}
	}

	addRows("os-pkgs", manifest.OSUpdates)
	addRows(utils.LangPackages, manifest.LangUpdates)

	for k, e := range byKey {
		sort.Strings(e.Advisories)
		e.Advisories = utils.DeduplicateStringSlice(e.Advisories)
		if e.Status == "planned" && e.Class == utils.LangPackages {
			e.BehaviorWarnings = EvaluateBehaviorWarnings(e.InstalledVersion, e.TargetVersion, advCtxByKey[k])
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
		if a.InstalledVersion != b.InstalledVersion {
			return a.InstalledVersion < b.InstalledVersion
		}
		return a.TargetVersion < b.TargetVersion
	})
	return plan
}

func toTUIDryRunEntries(entries []PatchPlanEntry) []tui.DryRunEntry {
	out := make([]tui.DryRunEntry, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		warnings := make([]tui.DryRunWarning, 0, len(e.BehaviorWarnings))
		for _, w := range e.BehaviorWarnings {
			label := w.AdvisoryID
			if label == "" {
				label = w.CWE
			}
			warnings = append(warnings, tui.DryRunWarning{
				Label:       label,
				Summary:     w.Summary,
				RolloutHint: w.RolloutHint,
				Reference:   w.UpstreamReference,
			})
		}
		out = append(out, tui.DryRunEntry{
			Class:            e.Class,
			Type:             e.Type,
			Name:             e.Name,
			PkgPath:          e.PkgPath,
			InstalledVersion: e.InstalledVersion,
			TargetVersion:    e.TargetVersion,
			Status:           e.Status,
			AdvisoryCount:    len(e.Advisories),
			Warnings:         warnings,
		})
	}
	return out
}

// WritePatchPlan writes plan as styled TUI text when writing to an interactive
// terminal, or formatted JSON when piped/redirected for scripts and CI.
func WritePatchPlan(w io.Writer, plan *PatchPlan) error {
	if w == os.Stdout && tui.IsStdoutTerminal() {
		_, err := fmt.Fprint(w, tui.RenderDryRunPlan(tui.DryRunPlanView{
			Image:    plan.Image,
			Platform: plan.Platform,
			Entries:  toTUIDryRunEntries(plan.Entries),
		}))
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

// WritePatchPlans writes a list of per-platform patch plans as styled TUI text
// on an interactive terminal, or formatted JSON when piped/redirected.
func WritePatchPlans(w io.Writer, plans []*PatchPlan) error {
	if w == os.Stdout && tui.IsStdoutTerminal() {
		for i, plan := range plans {
			if i > 0 {
				if _, err := fmt.Fprintln(w); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprint(w, tui.RenderDryRunPlan(tui.DryRunPlanView{
				Image:    plan.Image,
				Platform: plan.Platform,
				Entries:  toTUIDryRunEntries(plan.Entries),
			})); err != nil {
				return err
			}
		}
		return nil
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(plans)
}

// DisplayBehaviorWarnings prints a compact behavior-notes block to stderr
// during normal (non-dry-run) patching whenever planned library updates carry
// advisory or CWE behavioral notes.
func DisplayBehaviorWarnings(image, platform string, manifest *unversioned.UpdateManifest, toolchainPatchLevel string) {
	if manifest == nil || len(manifest.LangUpdates) == 0 {
		return
	}
	plan := BuildPatchPlanWithOptions(image, platform, manifest, toolchainPatchLevel)
	if rendered := tui.RenderBehaviorWarningsBlock(toTUIDryRunEntries(plan.Entries)); rendered != "" {
		fmt.Fprint(os.Stderr, rendered)
	}
}

package common

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// ReportExaminedNothing reports whether a scan report has no information about
// the selected package types: it names no OS, as for a language-only image, or its
// OS packages were not scanned, and library packages were not selected.
func ReportExaminedNothing(updates *unversioned.UpdateManifest, pkgTypes string) bool {
	return updates != nil && (strings.TrimSpace(updates.Metadata.OS.Type) == "" || updates.OSNotExamined) &&
		len(updates.OSUpdates) == 0 && !strings.Contains(pkgTypes, utils.PkgTypeLibrary)
}

// NoOSResults explains a report for which ReportExaminedNothing is true.
const NoOSResults = "the scan report has no results for OS packages, and only OS packages are selected; " +
	"select the package type library to patch application dependencies"

// ErrNothingApplied means that the report has fixes to install and that none of
// them was applied, so that the image is neither patched nor up to date.
var ErrNothingApplied = errors.New("none of the reported fixes could be applied")

// InstallResult is what the package managers of a run reported.
type InstallResult struct {
	OSErrored   []string // packages that the OS package manager returned as errored
	OSApplied   []string // see pkgmgr.AppliedPackages
	LangErrored []string // packages that language managers returned as errored
	Outcomes    []unversioned.TargetOutcome
	// OutcomePackageTypes are the package types whose manager records outcomes.
	OutcomePackageTypes []string
}

// CheckApplied returns an error with the reasons if every fix in the report was
// skipped or failed, and nil if one was applied or there was none.
func (r *InstallResult) CheckApplied(updates *unversioned.UpdateManifest) error {
	if updates == nil || !updates.HasFixes() {
		return nil
	}
	var reasons []string
	for i := range updates.OSUpdates {
		u := &updates.OSUpdates[i]
		if u.FixedVersion == "" {
			continue
		}
		if !slices.Contains(r.OSErrored, u.Name) || slices.Contains(r.OSApplied, u.Name) {
			return nil
		}
		reasons = append(reasons, u.Name)
	}
	results := NewLangResults(r.LangErrored, r.Outcomes, r.OutcomePackageTypes)
	for i := range updates.LangUpdates {
		u := &updates.LangUpdates[i]
		if u.FixedVersion == "" {
			continue
		}
		observed, fixed := results.Fixed(u)
		if fixed {
			return nil
		}
		reason := u.Name
		outcome, recorded := results.outcome(u)
		switch {
		case observed != "":
			reason += fmt.Sprintf(" (%s does not fix %s)", observed, u.VulnerabilityID)
		case recorded && outcome.Reason != "":
			reason += " (" + outcome.Reason + ")"
		case !supportedLangTypes[u.Type]:
			reason += fmt.Sprintf(" (Copa cannot patch %s packages)", u.Type)
		}
		reasons = append(reasons, reason)
	}
	const maxReasons = 5
	reasons = utils.DeduplicateStringSlice(reasons)
	if more := len(reasons) - maxReasons; more > 0 {
		reasons = append(reasons[:maxReasons], fmt.Sprintf("and %d more", more))
	}
	return fmt.Errorf("%w: %s", ErrNothingApplied, strings.Join(reasons, ", "))
}

// LangResults says which language findings a patch fixed.
type LangResults struct {
	outcomes map[langTarget]unversioned.TargetOutcome
	reported map[string]bool // package types whose manager records outcomes
	errored  []string        // names from managers that do not
}

type langTarget struct{ pkgType, name, pkgPath, installed, vulnID string }

// NewLangResults takes the errored packages and the outcomes that language managers
// returned, with the package types whose manager records outcomes.
func NewLangResults(errored []string, outcomes []unversioned.TargetOutcome, outcomePackageTypes []string) *LangResults {
	r := &LangResults{
		outcomes: make(map[langTarget]unversioned.TargetOutcome, len(outcomes)),
		reported: make(map[string]bool, len(outcomePackageTypes)),
		errored:  errored,
	}
	for _, t := range outcomePackageTypes {
		r.reported[t] = true
	}
	for _, o := range outcomes {
		k := langTarget{o.Type, o.Name, o.PkgPath, o.InstalledVersion, o.VulnerabilityID}
		// Never let a later verified outcome overwrite a prior failure/skip for
		// the same target (e.g. pathless outcomes across two apps).
		if existing, exists := r.outcomes[k]; exists && existing.Status != unversioned.TargetStatusVerified {
			continue
		}
		r.outcomes[k] = o
		r.reported[o.Type] = true
	}
	return r
}

// outcome returns what the manager recorded for a finding. An outcome without an
// installed version covers every version at the path, and one without a
// vulnerability ID every finding of the target.
func (r *LangResults) outcome(u *unversioned.UpdatePackage) (unversioned.TargetOutcome, bool) {
	lookup := func(installed string) (unversioned.TargetOutcome, bool) {
		for _, vulnID := range []string{u.VulnerabilityID, ""} {
			if o, ok := r.outcomes[langTarget{u.Type, u.Name, u.PkgPath, installed, vulnID}]; ok {
				return o, true
			}
		}
		return unversioned.TargetOutcome{}, false
	}
	outcome, ok := lookup(u.InstalledVersion)
	if general, found := lookup(""); found && (!ok || general.Status != unversioned.TargetStatusVerified) {
		return general, true
	}
	return outcome, ok
}

// Fixed reports whether the patch fixed a finding, and the version it observed if
// the manager recorded one.
func (r *LangResults) Fixed(u *unversioned.UpdatePackage) (observed string, ok bool) {
	switch {
	case u.FixedVersion == "":
		// Advisory was not satisfied by the selected version (e.g. patch-level cap).
		return "", false
	case r.reported[u.Type]:
		outcome, found := r.outcome(u)
		if !found || outcome.Status != unversioned.TargetStatusVerified || outcome.ObservedVersion == "" {
			return "", false
		}
		return outcome.ObservedVersion, u.AdvisoryFixedVersions == "" || report.AdvisorySatisfied(u.Type, u.AdvisoryFixedVersions, outcome.ObservedVersion)
	default:
		// The legacy error list. Unsupported plugin package types have no manager
		// and must never be credited as fixed.
		return "", supportedLangTypes[u.Type] && !slices.Contains(r.errored, u.Name)
	}
}

// supportedLangTypes are the language package types that have a manager.
var supportedLangTypes = map[string]bool{
	utils.PythonPackages: true,
	utils.NodePackages:   true,
	utils.GoModules:      true,
	utils.GoBinary:       true,
	utils.DotNetPackages: true,
}

package unversioned

import "strings"

// PatchSummary captures counts of vulnerabilities by patch outcome.
type PatchSummary struct {
	Total   int `json:"total"`   // vulns considered (after pkg-type filtering)
	Patched int `json:"patched"` // vulns with a fix that Copa can apply
	Skipped int `json:"skipped"` // vulns with no fix or fix excluded by patch-level
}

type UpdateManifest struct {
	LibraryPatchLevel string             `json:"-"` // Local policy for installed siblings absent from the report.
	Metadata          Metadata           `json:"metadata"`
	OSUpdates         UpdatePackages     `json:"osupdates"`
	LangUpdates       LangUpdatePackages `json:"langupdates"`
	OSSummary         *PatchSummary      `json:"-"` // internal, not serialized
	LibrarySummary    *PatchSummary      `json:"-"` // internal, not serialized
}

// HasInstallableOSUpdates reports whether any OS row has a fix to install.
// Scanner plugins may retain unfixed rows for reporting.
func (m *UpdateManifest) HasInstallableOSUpdates() bool {
	for i := range m.OSUpdates {
		if m.OSUpdates[i].FixedVersion != "" {
			return true
		}
	}
	return false
}

// CombinedSummary merges OS and library summaries into a single PatchSummary.
// Returns nil if neither summary is available.
func (m *UpdateManifest) CombinedSummary() *PatchSummary {
	if m.OSSummary == nil && m.LibrarySummary == nil {
		return nil
	}
	s := &PatchSummary{}
	if m.OSSummary != nil {
		s.Total += m.OSSummary.Total
		s.Patched += m.OSSummary.Patched
		s.Skipped += m.OSSummary.Skipped
	}
	if m.LibrarySummary != nil {
		s.Total += m.LibrarySummary.Total
		s.Patched += m.LibrarySummary.Patched
		s.Skipped += m.LibrarySummary.Skipped
	}
	return s
}

// CombinedSummaryAfterPatch is CombinedSummary with the vulnerabilities of the
// packages the patch reported as not patched counted as skipped instead of
// patched. OS and language package failures are given separately, because a
// name is unique only within its ecosystem. Returns nil if no summary is
// available.
func (m *UpdateManifest) CombinedSummaryAfterPatch(osErrored, langErrored []string) *PatchSummary {
	s := m.CombinedSummary()
	if s == nil {
		return s
	}
	// The report has one update per vulnerability with a usable fix.
	skip := func(updates []UpdatePackage, erroredPackages []string) {
		if len(erroredPackages) == 0 {
			return
		}
		errored := make(map[string]struct{}, len(erroredPackages))
		for _, name := range erroredPackages {
			errored[name] = struct{}{}
		}
		for i := range updates {
			u := &updates[i]
			if _, ok := errored[u.Name]; ok && u.FixedVersion != "" && s.Patched > 0 {
				s.Patched--
				s.Skipped++
			}
		}
	}
	if m.OSSummary != nil {
		skip(m.OSUpdates, osErrored)
	}
	if m.LibrarySummary != nil {
		skip(m.LangUpdates, langErrored)
	}
	return s
}

type UpdatePackages []UpdatePackage

type LangUpdatePackages []UpdatePackage

type Metadata struct {
	OS          OS     `json:"os"`
	Config      Config `json:"config"`
	NodeVersion string `json:"nodeVersion,omitempty"` // Detected Node.js version from image
	YarnVersion string `json:"yarnVersion,omitempty"` // Detected Yarn version from image
}

// ImageOS returns the reported platform OS, not the Linux distribution.
// A Windows family rules out Linux even if config.os is absent or contradictory.
func (m *Metadata) ImageOS() string {
	if strings.EqualFold(strings.TrimSpace(m.OS.Type), "windows") {
		return "windows"
	}
	return strings.TrimSpace(m.Config.OS)
}

type OS struct {
	Type    string `json:"type"`
	Version string `json:"version"`
}

type Config struct {
	// OS is the operating system the scanned image's config declares, such as
	// linux, when the scanner reports it.
	OS      string `json:"os,omitempty"`
	Arch    string `json:"arch"`
	Variant string `json:"variant"`
}

type UpdatePackage struct {
	Name             string `json:"name"`
	InstalledVersion string `json:"installedVersion"`
	FixedVersion     string `json:"fixedVersion"`
	VulnerabilityID  string `json:"vulnerabilityID"`
	Type             string `json:"type"`
	Class            string `json:"class"`
	PkgPath          string `json:"pkgPath,omitempty"` // Path to package from Trivy report (e.g., "var/lib/ghost/versions/6.2.0/node_modules/@babel/runtime/package.json")
	// AdvisoryFixedVersions retains the combined fixed-version expression reported for this
	// specific advisory before target-version selection, so reporting and VEX attribution
	// can prove whether an observed installed version actually satisfies this advisory.
	AdvisoryFixedVersions string `json:"-"`
	// CweIDs, AdvisoryTitle, and AdvisoryURL retain scanner advisory metadata
	// (when provided) so dry-run plans and logs can surface behavioral change
	// context for arbitrary packages without hardcoded package lists.
	CweIDs        []string `json:"-"`
	AdvisoryTitle string   `json:"-"`
	AdvisoryURL   string   `json:"-"`
}

// TargetOutcomeStatus describes the observed outcome for a single language package target.
type TargetOutcomeStatus string

const (
	TargetStatusVerified TargetOutcomeStatus = "verified"
	TargetStatusFailed   TargetOutcomeStatus = "failed"
	TargetStatusSkipped  TargetOutcomeStatus = "skipped"
)

// TargetOutcome records the positively observed result of attempting to patch a single
// package instance (identified by Type, Name, and PkgPath).
type TargetOutcome struct {
	Type             string              `json:"type"`
	Name             string              `json:"name"`
	PkgPath          string              `json:"pkgPath,omitempty"`
	InstalledVersion string              `json:"installedVersion,omitempty"`
	SelectedVersion  string              `json:"selectedVersion,omitempty"`
	ObservedVersion  string              `json:"observedVersion,omitempty"`
	Status           TargetOutcomeStatus `json:"status"`
	Reason           string              `json:"reason,omitempty"`
}

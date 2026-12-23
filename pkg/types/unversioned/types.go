package unversioned

import (
	"slices"
	"strings"
)

// PatchSummary captures counts of vulnerabilities by patch outcome.
type PatchSummary struct {
	Total   int `json:"total"`   // vulns considered (after pkg-type filtering)
	Patched int `json:"patched"` // vulns with a fix that Copa can apply
	Skipped int `json:"skipped"` // vulns with no fix or fix excluded by patch-level
}

type UpdateManifest struct {
	// OSNotExamined means that the report names a distribution but has no results of
	// a scan of its packages. Not every scanner says so.
	OSNotExamined bool `json:"-"`

	Metadata       Metadata           `json:"metadata"`
	OSUpdates      UpdatePackages     `json:"osupdates"`
	LangUpdates    LangUpdatePackages `json:"langupdates"`
	OSSummary      *PatchSummary      `json:"-"` // internal, not serialized
	LibrarySummary *PatchSummary      `json:"-"` // internal, not serialized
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

// CombinedSummaryAfterPatch is CombinedSummary with only the vulnerabilities in
// validated, the updates the patch verified, counted as patched. The VEX document
// is written from the same updates, so the two always agree. Returns nil if no
// summary is available.
func (m *UpdateManifest) CombinedSummaryAfterPatch(validated *UpdateManifest) *PatchSummary {
	s := m.CombinedSummary()
	if s == nil {
		return s
	}
	// The report has one update per vulnerability with a usable fix.
	patched := 0
	if validated != nil {
		if m.OSSummary != nil {
			patched += len(validated.OSUpdates)
		}
		if m.LibrarySummary != nil {
			patched += len(validated.LangUpdates)
		}
	}
	if patched < s.Patched {
		s.Skipped += s.Patched - patched
		s.Patched = patched
	}
	return s
}

// HasFixes reports whether any update names a version to install. A finding
// with no fix, or none the patch level allows, has an empty FixedVersion.
func HasFixes(updates []UpdatePackage) bool {
	return slices.ContainsFunc(updates, func(u UpdatePackage) bool { return u.FixedVersion != "" })
}

// HasFixes reports whether the report leaves anything to install.
func (m *UpdateManifest) HasFixes() bool {
	return HasFixes(m.OSUpdates) || HasFixes(m.LangUpdates)
}

// ForeignOS returns the operating system that the report declares if it is not
// Linux, which is the only one Copa patches, and "" otherwise. Not every scanner
// reports the OS of the image config, but some name the OS as the distribution.
func (m *UpdateManifest) ForeignOS() string {
	if os := strings.ToLower(strings.TrimSpace(m.Metadata.Config.OS)); os != "" && os != "linux" {
		return os
	}
	if osType := strings.ToLower(strings.TrimSpace(m.Metadata.OS.Type)); slices.Contains([]string{"windows", "darwin", "freebsd"}, osType) {
		return osType
	}
	return ""
}

type UpdatePackages []UpdatePackage

type LangUpdatePackages []UpdatePackage

type Metadata struct {
	OS          OS     `json:"os"`
	Config      Config `json:"config"`
	NodeVersion string `json:"nodeVersion,omitempty"` // Detected Node.js version from image
	YarnVersion string `json:"yarnVersion,omitempty"` // Detected Yarn version from image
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
	// PURL is the scanner's package URL for the installed package. It keeps the
	// package's own architecture, epoch and distro, which the other fields lack.
	PURL string `json:"purl,omitempty"`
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
	Type             string `json:"type"`
	Name             string `json:"name"`
	PkgPath          string `json:"pkgPath,omitempty"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	// VulnerabilityID limits the outcome to one finding. An empty one covers every
	// finding of the target.
	VulnerabilityID string              `json:"vulnerabilityID,omitempty"`
	SelectedVersion string              `json:"selectedVersion,omitempty"`
	ObservedVersion string              `json:"observedVersion,omitempty"`
	Status          TargetOutcomeStatus `json:"status"`
	Reason          string              `json:"reason,omitempty"`
}

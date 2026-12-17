package unversioned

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

// CombinedSummaryAfterPatch is CombinedSummary with the library vulnerabilities of
// the packages that the language managers reported as not patched (erroredPackages)
// counted as skipped instead of patched. Returns nil if no summary is available.
func (m *UpdateManifest) CombinedSummaryAfterPatch(erroredPackages []string) *PatchSummary {
	s := m.CombinedSummary()
	if s == nil || m.LibrarySummary == nil || len(erroredPackages) == 0 {
		return s
	}
	errored := make(map[string]struct{}, len(erroredPackages))
	for _, name := range erroredPackages {
		errored[name] = struct{}{}
	}
	// The report has one library update per vulnerability with a usable fix.
	for i := range m.LangUpdates {
		u := &m.LangUpdates[i]
		if _, ok := errored[u.Name]; ok && u.FixedVersion != "" && s.Patched > 0 {
			s.Patched--
			s.Skipped++
		}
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

type OS struct {
	Type    string `json:"type"`
	Version string `json:"version"`
}

type Config struct {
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

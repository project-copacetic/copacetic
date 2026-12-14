package report

import (
	"testing"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivyTypes "github.com/aquasecurity/trivy/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZeroMajorClassification(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		fixed     []string
		level     string
		want      string
	}{
		{
			name:      "0.0.z bump requires major",
			installed: "0.0.12",
			fixed:     []string{"0.0.13"},
			level:     utils.PatchTypePatch,
			want:      "",
		},
		{
			name:      "0.x minor bump blocked at patch",
			installed: "0.21.1",
			fixed:     []string{"0.28.0"},
			level:     utils.PatchTypePatch,
			want:      "",
		},
		{
			name:      "0.x minor bump requires major",
			installed: "0.21.1",
			fixed:     []string{"0.28.0"},
			level:     utils.PatchTypeMinor,
			want:      "",
		},
		{
			name:      "0.x patch bump stays allowed at patch",
			installed: "0.21.1",
			fixed:     []string{"0.21.2"},
			level:     utils.PatchTypePatch,
			want:      "0.21.2",
		},
		{
			name:      "0.x to 1.0.0 is major (blocked at minor)",
			installed: "0.21.1",
			fixed:     []string{"1.0.0"},
			level:     utils.PatchTypeMinor,
			want:      "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FindOptimalFixedVersionWithPatchLevel(tc.installed, tc.fixed, tc.level)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTrivyParse_NoOverAttributionAcrossAdvisories(t *testing.T) {
	rep := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "debian", Name: "12"},
		},
		Results: []trivyTypes.Result{
			{
				Class: utils.LangPackages,
				Type:  utils.PythonPackages,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2026-0001",
						PkgName:          "foo",
						PkgPath:          "usr/local/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA",
						InstalledVersion: "1.2.3",
						FixedVersion:     "1.2.4",
					},
					{
						VulnerabilityID:  "CVE-2026-0002",
						PkgName:          "foo",
						PkgPath:          "usr/local/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA",
						InstalledVersion: "1.2.3",
						FixedVersion:     "1.3.0",
					},
				},
			},
		},
	}

	manifest := parseReportToManifest(t, rep, utils.PatchTypePatch)
	require.Len(t, manifest.LangUpdates, 2)
	assert.Equal(t, 2, manifest.LibrarySummary.Total)
	assert.Equal(t, 1, manifest.LibrarySummary.Patched)
	assert.Equal(t, 1, manifest.LibrarySummary.Skipped)

	byVuln := map[string]string{}
	for _, u := range manifest.LangUpdates {
		byVuln[u.VulnerabilityID] = u.FixedVersion
	}
	assert.Equal(t, "1.2.4", byVuln["CVE-2026-0001"])
	assert.Equal(t, "", byVuln["CVE-2026-0002"], "CVE fixed only in 1.3.0 must not be credited to 1.2.4")
}

func TestAdvisorySatisfiedByVersion_MultiBranchMinorDoesNotCreditVulnerableVersion(t *testing.T) {
	// Advisory 1 fixes 1.22 branch at 1.22.8 and 1.23 branch at 1.23.2.
	// Advisory 2 fixes 1.23 branch at 1.23.1.
	// Installed is 1.23.0: 1.23.1 MUST NOT satisfy Advisory 1 (1.23.2 is required).
	assert.False(t, AdvisorySatisfiedByVersion("1.22.8, 1.23.2", "1.23.1"))
	assert.True(t, AdvisorySatisfiedByVersion("1.22.8, 1.23.2", "1.23.2"))
	assert.True(t, AdvisorySatisfiedByVersion("1.22.8, 1.23.2", "1.24.0"))

	selected := SelectOptimalVersionForAdvisories("1.23.0", []string{"1.22.8, 1.23.2", "1.23.1"}, utils.PatchTypePatch)
	assert.Equal(t, "1.23.2", selected)
}

func TestAdvisorySatisfiedByVersion_PrereleaseDoesNotSatisfyStableFix(t *testing.T) {
	// Installed 1.2.3; Advisory 1 fixed in 1.2.4-beta.1, Advisory 2 fixed in 1.2.4.
	// 1.2.4-beta.1 must NOT satisfy 1.2.4; SelectOptimalVersionForAdvisories must pick 1.2.4.
	assert.False(t, AdvisorySatisfiedByVersion("1.2.4", "1.2.4-beta.1"))
	assert.True(t, AdvisorySatisfiedByVersion("1.2.4-beta.1", "1.2.4"))
	selected := SelectOptimalVersionForAdvisories("1.2.3", []string{"1.2.4-beta.1", "1.2.4"}, utils.PatchTypePatch)
	assert.Equal(t, "1.2.4", selected)

	// Numeric prerelease identifiers must compare numerically (beta.2 < beta.10).
	assert.False(t, AdvisorySatisfiedByVersion("1.2.4-beta.10", "1.2.4-beta.2"))
	assert.True(t, AdvisorySatisfiedByVersion("1.2.4-beta.2", "1.2.4-beta.10"))
	selectedBeta := SelectOptimalVersionForAdvisories("1.2.3", []string{"1.2.4-beta.2", "1.2.4-beta.10"}, utils.PatchTypePatch)
	assert.Equal(t, "1.2.4-beta.10", selectedBeta)

	// 4-part NuGet revision component must be compared (1.2.3.1 < 1.2.3.2).
	assert.False(t, AdvisorySatisfiedByVersion("1.2.3.2", "1.2.3.1"))
	assert.True(t, AdvisorySatisfiedByVersion("1.2.3.1", "1.2.3.2"))
	selectedRev := SelectOptimalVersionForAdvisories("1.2.3.0", []string{"1.2.3.1", "1.2.3.2"}, utils.PatchTypePatch)
	assert.Equal(t, "1.2.3.2", selectedRev)

	// PEP 440 post-release must compare higher than base release (1.2.3 < 1.2.3.post1),
	// and a trailing .devN segment must NOT satisfy the final .post1 release.
	assert.False(t, AdvisorySatisfiedByVersion("1.2.3.post1", "1.2.3"))
	assert.True(t, AdvisorySatisfiedByVersion("1.2.3", "1.2.3.post1"))
	assert.False(t, AdvisorySatisfiedByVersion("1.2.3.post1", "1.2.3.post1.dev1"))
	selectedPost := SelectOptimalVersionForAdvisories("1.2.2", []string{"1.2.3", "1.2.3.post1"}, utils.PatchTypePatch)
	assert.Equal(t, "1.2.3.post1", selectedPost)

	// Exact-match must not bypass the highest-fix check on the same branch.
	assert.False(t, AdvisorySatisfiedByVersion("1.2.4-beta.1, 1.2.4", "1.2.4-beta.1"))
	assert.True(t, AdvisorySatisfiedByVersion("1.2.4-beta.1, 1.2.4", "1.2.4"))
}

func TestSelectOptimalVersionForAdvisories_MajorAndMinorPolicies(t *testing.T) {
	// CoreDNS quic-go under minor: prefer same-minor backport 0.37.7 over 0.59.1.
	gotQuic := SelectOptimalVersionForAdvisories(
		"v0.37.4",
		[]string{"0.42.0", "0.49.1, 0.54.1", "0.40.1, 0.39.4, 0.38.2, 0.37.7", "0.48.2", "0.57.0", "0.59.1"},
		utils.PatchTypeMinor,
	)
	assert.Equal(t, "0.37.7", gotQuic)

	// npm tar 7.5.11 under major with linear fixes: pick 8.0.2 to cover 8.x fixes too.
	gotTar := SelectOptimalVersionForAdvisories(
		"7.5.11",
		[]string{"7.5.16", "7.5.24", "8.0.0", "8.0.2"},
		utils.PatchTypeMajor,
	)
	assert.Equal(t, "8.0.2", gotTar)

	// npm cross-spawn 7.0.3 under major with comma-separated branches: pick 7.1.1 covering all 3 advisories.
	gotSpawn := SelectOptimalVersionForAdvisories(
		"7.0.3",
		[]string{"7.0.5, 6.0.6", "7.1.0, 6.0.7", "7.1.1, 6.0.8"},
		utils.PatchTypeMajor,
	)
	assert.Equal(t, "7.1.1", gotSpawn)
}

// Regression cases from NopeCharon's #1778.
func TestMinorAdvisorySelection(t *testing.T) {
	assert.Empty(t, SelectOptimalVersionForAdvisories("0.37.4", []string{"0.59.1"}, utils.PatchTypeMinor))
	assert.Equal(t, "0.59.1", SelectOptimalVersionForAdvisories("0.37.4", []string{"0.37.7", "0.59.1"}, utils.PatchTypeMajor))
	assert.Equal(t, "1.30.6", SelectOptimalVersionForAdvisories("1.29.0", []string{"1.29.10, 1.30.6", "1.30.0"}, utils.PatchTypeMinor))
	assert.Equal(t, "0.0.13", SelectOptimalVersionForAdvisories("0.0.12", []string{"0.0.13"}, utils.PatchTypeMajor))
}

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

func TestCheckApplied(t *testing.T) {
	osFix := unversioned.UpdatePackage{Name: "curl", FixedVersion: "2"}
	osNoFix := unversioned.UpdatePackage{Name: "zlib"}
	python := unversioned.UpdatePackage{Name: "requests", Type: utils.PythonPackages, FixedVersion: "2"}
	jar := unversioned.UpdatePackage{Name: "log4j", Type: "jar", FixedVersion: "2"}
	outcome := func(status unversioned.TargetOutcomeStatus) []unversioned.TargetOutcome {
		return []unversioned.TargetOutcome{{Name: "requests", Type: utils.PythonPackages, Status: status, ObservedVersion: "2", Reason: "why"}}
	}
	manifest := func(osUpdates []unversioned.UpdatePackage, lang ...unversioned.UpdatePackage) *unversioned.UpdateManifest {
		return &unversioned.UpdateManifest{OSUpdates: osUpdates, LangUpdates: lang}
	}
	for _, tc := range []struct {
		name                string
		updates             *unversioned.UpdateManifest
		osErrs, langErrs    []string
		osApplied           []string
		outcomes            []unversioned.TargetOutcome
		outcomePackageTypes []string
		want                string // "" if something was applied or there was nothing to apply
	}{
		{name: "no report"},
		{name: "no fixes", updates: manifest([]unversioned.UpdatePackage{osNoFix})},
		{name: "OS package applied", updates: manifest([]unversioned.UpdatePackage{osFix})},
		{name: "OS package failed", updates: manifest([]unversioned.UpdatePackage{osNoFix, osFix}), osErrs: []string{"curl"}, want: "could be applied: curl"},
		{name: "OS package failed, library applied", updates: manifest([]unversioned.UpdatePackage{osFix}, python), osErrs: []string{"curl"}, outcomes: outcome(unversioned.TargetStatusVerified)},
		{name: "OS package applied, another finding of it invalid", updates: manifest([]unversioned.UpdatePackage{osFix}), osErrs: []string{"curl"}, osApplied: []string{"curl"}},
		{name: "library at a version without the fix", updates: manifest(nil, unversioned.UpdatePackage{
			Name: "requests", Type: utils.PythonPackages, FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4, 2.1", VulnerabilityID: "CVE-1",
		}), outcomes: outcome(unversioned.TargetStatusVerified), want: "requests (2 does not fix CVE-1)"},
		{name: "library skipped", updates: manifest(nil, python), outcomes: outcome(unversioned.TargetStatusSkipped), want: "requests (why)"},
		{name: "library without outcome", updates: manifest(nil, python), outcomePackageTypes: []string{utils.PythonPackages}, want: "could be applied"},
		{name: "error list, applied", updates: manifest(nil, python)},
		{name: "error list, failed", updates: manifest(nil, python), langErrs: []string{"requests"}, want: "requests"},
		{name: "type without a manager", updates: manifest(nil, jar), want: "log4j (Copa cannot patch jar packages)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&InstallResult{
				OSErrored: tc.osErrs, OSApplied: tc.osApplied, LangErrored: tc.langErrs, Outcomes: tc.outcomes, OutcomePackageTypes: tc.outcomePackageTypes,
			}).CheckApplied(tc.updates)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrNothingApplied)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// Two findings of one module can be satisfied by different versions in use.
func TestLangResultsPerFinding(t *testing.T) {
	first := unversioned.UpdatePackage{Name: "lib", Type: utils.GoModules, FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4, 1.3.2", VulnerabilityID: "CVE-1"}
	second := first
	second.VulnerabilityID, second.AdvisoryFixedVersions = "CVE-2", "1.2.4"
	outcome := func(vulnID, observed string) unversioned.TargetOutcome {
		return unversioned.TargetOutcome{Name: "lib", Type: utils.GoModules, VulnerabilityID: vulnID, ObservedVersion: observed, Status: unversioned.TargetStatusVerified}
	}
	results := NewLangResults(nil, []unversioned.TargetOutcome{outcome("CVE-1", "v1.3.1"), outcome("CVE-2", "v1.2.4")}, nil)
	_, fixed := results.Fixed(&first)
	assert.False(t, fixed)
	_, fixed = results.Fixed(&second)
	assert.True(t, fixed)

	// An outcome without a vulnerability ID covers both.
	results = NewLangResults(nil, []unversioned.TargetOutcome{outcome("", "v1.3.2")}, nil)
	for _, u := range []unversioned.UpdatePackage{first, second} {
		observed, fixed := results.Fixed(&u)
		assert.True(t, fixed)
		assert.Equal(t, "v1.3.2", observed)
	}
}

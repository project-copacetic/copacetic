package report

import (
	"fmt"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSelectVersionUsesEcosystemOrder runs each case through a plugin report,
// which picks versions the same way as a Trivy report.
func TestSelectVersionUsesEcosystemOrder(t *testing.T) {
	tests := []struct {
		name      string
		pkgType   string
		installed string
		fixed     []string // one per advisory
		level     string
		want      []string
	}{
		{"python prerelease is not downgraded", utils.PythonPackages, "10.0.0rc1", []string{"9.0.1, 10.0.0"}, utils.PatchTypeMajor, []string{"10.0.0"}},
		{"python prerelease to its release", utils.PythonPackages, "4.0rc1", []string{"4.0"}, utils.PatchTypePatch, []string{"4.0"}},
		{"python beta to a later patch", utils.PythonPackages, "4.2b1", []string{"4.2.16"}, utils.PatchTypePatch, []string{"4.2.16"}},
		{"python calendar version to a prerelease", utils.PythonPackages, "9.0.0", []string{"24.7.0rc1"}, utils.PatchTypeMajor, []string{"24.7.0rc1"}},
		{"python highest prerelease covers both", utils.PythonPackages, "22.10.0", []string{"23.10.0rc1", "24.7.0rc1"}, utils.PatchTypeMajor, []string{"24.7.0rc1", "24.7.0rc1"}},
		{"python release does not satisfy post release", utils.PythonPackages, "1.2.2", []string{"1.2.3.post1"}, utils.PatchTypePatch, []string{"1.2.3.post1"}},
		{"python uppercase prefix", utils.PythonPackages, "V1.2.3", []string{"2.0.0", "V1.2.4"}, utils.PatchTypePatch, []string{"", "V1.2.4"}},
		{"python epoch is a major upgrade", utils.PythonPackages, "1.2.4", []string{"1!1.2.5"}, utils.PatchTypeMinor, []string{""}},
		{"python version that is not PEP 440", utils.PythonPackages, "2004d", []string{"2024.1"}, utils.PatchTypeMajor, []string{""}},
		{"npm prerelease order", utils.NodePackages, "1.2.4-beta.2", []string{"1.2.4-beta.10"}, utils.PatchTypePatch, []string{"1.2.4-beta.10"}},
		{"npm fix older than installed", utils.NodePackages, "2.0.0", []string{"2.0.0-rc.1"}, utils.PatchTypeMajor, []string{""}},
		{"go pseudo-versions", utils.GoBinary, "v0.0.0-20220101000000-aaaaaaaaaaaa", []string{"0.0.0-20230101000000-bbbbbbbbbbbb"}, utils.PatchTypeMajor, []string{"0.0.0-20230101000000-bbbbbbbbbbbb"}},
		{"go older pseudo-version", utils.GoModules, "v0.0.0-20230101000000-aaaaaaaaaaaa", []string{"0.0.0-20220101000000-bbbbbbbbbbbb"}, utils.PatchTypeMajor, []string{""}},
		{"go release candidate of the standard library", utils.GoBinary, "v1.26rc1", []string{"1.25.8, 1.26.1"}, utils.PatchTypePatch, []string{"1.26.1"}},
		{"go release candidate to the next", utils.GoBinary, "v1.26rc1", []string{"1.26rc2"}, utils.PatchTypePatch, []string{"1.26.0-rc.2"}},
		{"go release candidates in two spellings", utils.GoBinary, "v1.26rc2", []string{"1.25.8, 1.26.0-rc.3"}, utils.PatchTypePatch, []string{"1.26.0-rc.3"}},
		{"go release candidate with the fix", utils.GoBinary, "v1.26rc4", []string{"1.25.8, 1.26.0-rc.3"}, utils.PatchTypeMajor, []string{""}},
		{"go release with the fix of a candidate", utils.GoBinary, "v1.26.0", []string{"1.26rc3"}, utils.PatchTypeMajor, []string{""}},
		{"go release with the prefix of the toolchain", utils.GoBinary, "1.21.8", []string{"go1.21.9, go1.22.2"}, utils.PatchTypePatch, []string{"1.21.9"}},
		{"go incompatible version", utils.GoBinary, "v28.0.0+incompatible", []string{"28.0.4"}, utils.PatchTypePatch, []string{"28.0.4"}},
		{"nuget four-part version", utils.DotNetPackages, "1.2.3.9", []string{"1.2.3.10"}, utils.PatchTypePatch, []string{"1.2.3.10"}},
		{"nuget four-part prerelease", utils.DotNetPackages, "1.2.3.4-RC.1", []string{"1.2.3.4"}, utils.PatchTypePatch, []string{"1.2.3.4"}},
		{"nuget prerelease ignores case", utils.DotNetPackages, "1.2.3-RC", []string{"1.2.3-beta"}, utils.PatchTypeMajor, []string{""}},
		{"nuget prerelease number with a leading zero", utils.DotNetPackages, "1.2.3.4-alpha.1.10", []string{"1.2.3.4-alpha.01.2"}, utils.PatchTypeMajor, []string{""}},
		{"nuget upgrade after an equal number", utils.DotNetPackages, "1.2.3.4-alpha.01.2", []string{"1.2.3.4-alpha.1.10"}, utils.PatchTypePatch, []string{"1.2.3.4-alpha.1.10"}},
		{"nuget build metadata", utils.DotNetPackages, "1.2.3+build.5", []string{"1.2.4"}, utils.PatchTypePatch, []string{"1.2.4"}},
		{"nuget malformed installed version", utils.DotNetPackages, "1.2.3-alpha..1", []string{"1.2.4"}, utils.PatchTypePatch, []string{""}},
		{"nuget malformed fixed version", utils.DotNetPackages, "1.2.3", []string{"1.2.4-@@@"}, utils.PatchTypeMajor, []string{""}},
		{"installed version unknown", utils.PythonPackages, "", []string{"1.0.1"}, utils.PatchTypeMajor, []string{"1.0.1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows := ""
			for i, fixed := range tt.fixed {
				if i > 0 {
					rows += ","
				}
				rows += fmt.Sprintf(`{"name": "pkg", "installedVersion": %q, "fixedVersion": %q, "vulnerabilityID": "CVE-%d", "type": %q, "class": "lang-pkgs"}`,
					tt.installed, fixed, i, tt.pkgType)
			}
			manifest, err := TryParseScanReport(writeV1alpha2Report(t, "", rows), "native", utils.PkgTypeLibrary, tt.level)
			require.NoError(t, err)
			var got []string
			for _, u := range manifest.LangUpdates {
				got = append(got, u.FixedVersion)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// Plugins can name a fixed Go release the way the toolchain does.
func TestAdvisorySatisfiedByGoRelease(t *testing.T) {
	const advisory = "go1.21.9, go1.22.2"
	for version, want := range map[string]bool{"1.21.13": true, "go1.21.13": true, "1.21.8": false, "1.22.1": false, "1.22.2": true, "1.23.0": true} {
		assert.Equal(t, want, AdvisorySatisfied(utils.GoBinary, advisory, version), version)
	}
}

// A PEP 440 epoch starts a new order, so an earlier epoch's branches do not count.
func TestAdvisorySatisfiedWithinEpoch(t *testing.T) {
	assert.False(t, AdvisorySatisfied(utils.PythonPackages, "1.2.5, V2.3.1", "V2.3.0"), "the prefix is no part of the branch")
	const advisory = "1.2.5, 1!1.3.1"
	for version, want := range map[string]bool{"1.2.5": true, "1.2.4": false, "1!1.2.4": false, "1!1.3.0": false, "1!1.3.1": true} {
		assert.Equal(t, want, AdvisorySatisfied(utils.PythonPackages, advisory, version), version)
	}
}

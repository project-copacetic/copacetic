package report

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivyTypes "github.com/aquasecurity/trivy/pkg/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	majorPatchLevel = "major"
	minorPatchLevel = "minor"
	patchPatchLevel = "patch"
)

// TestParseTrivyReport tests the parseTrivyReport function.
func TestParseTrivyReport(t *testing.T) {
	// Define a table of test cases with inputs and expected outputs
	tests := []struct {
		name    string
		file    string
		msr     *trivyTypes.Report
		wantErr bool
	}{
		{
			name: "valid file",
			file: "testdata/trivy_valid.json",
			msr: &trivyTypes.Report{
				SchemaVersion: 2,
				ArtifactName:  "alpine:3.14.0",
				ArtifactType:  "container_image",
				Metadata: trivyTypes.Metadata{
					OS: &ftypes.OS{
						Family: "alpine",
						Name:   "3.14.0",
					},
					ImageConfig: v1.ConfigFile{
						Architecture: "amd64",
					},
				},
				Results: []trivyTypes.Result{
					{
						Target: "alpine:3.14.0 (alpine 3.14.0)",
						Class:  trivyTypes.ClassOSPkg,
						Type:   "alpine",
						Vulnerabilities: []trivyTypes.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2021-36159",
								PkgID:            "apk-tools@2.12.5-r1",
								PkgName:          "apk-tools",
								InstalledVersion: "2.12.5-r1",
								FixedVersion:     "2.12.6-r0",
							},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name:    "invalid file",
			file:    "testdata/invalid.json",
			msr:     nil,
			wantErr: true,
		},
	}

	// Iterate over the test cases and run each subtest with t.Run
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Call the function under test with the input from the test case
			msr, err := parseTrivyReport(tc.file)

			// Check if the output matches the expected output from the test case
			if !reflect.DeepEqual(msr, tc.msr) {
				t.Errorf("got %v, want %v", msr, tc.msr)
			}

			if err != nil && !tc.wantErr {
				t.Errorf("got error %v, want no error", err)
			}
		})
	}
}

// TestOptimalVersionSelection tests the optimal version selection logic.
func TestOptimalVersionSelection(t *testing.T) {
	// Test the optimal version selection logic
	testCases := []struct {
		name             string
		installedVersion string
		fixedVersions    []string
		expected         string
		description      string
	}{
		{
			name:             "patch_version_preference",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.19", "2.0.6", "1.26.17"},
			expected:         "1.26.19", // Should pick highest patch version that fixes all CVEs
			description:      "Should prefer patch version over major version bump",
		},
		{
			name:             "minor_version_preference",
			installedVersion: "1.25.5",
			fixedVersions:    []string{"1.26.19", "2.0.6", "1.27.1"},
			expected:         "", // Should not fall back to minor/major when patch level is default
			description:      "Should not fall back to minor/major versions in strict patch mode",
		},
		{
			name:             "major_version_when_needed",
			installedVersion: "1.25.5",
			fixedVersions:    []string{"2.0.6", "2.2.2"},
			expected:         "", // Should not fall back to major when patch level is default
			description:      "Should not fall back to major versions in strict patch mode",
		},
		{
			name:             "comma_separated_versions",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"2.0.7, 1.26.18"},
			expected:         "1.26.18", // Should handle comma-separated and pick most compatible patch version
			description:      "Should handle comma-separated versions correctly and prefer compatibility",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := findOptimalFixedVersion(tc.installedVersion, tc.fixedVersions)
			if result != tc.expected {
				t.Errorf("got %s, want %s", result, tc.expected)
			}
		})
	}
}

// TestOptimalVersionSelectionWithPatchLevel tests the library patch level specific logic.
func TestOptimalVersionSelectionWithPatchLevel(t *testing.T) {
	testCases := []struct {
		name             string
		installedVersion string
		fixedVersions    []string
		patchLevel       string
		expected         string
		description      string
	}{
		// Patch level tests
		{
			name:             "patch_level_only_patch_versions",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.17", "1.26.19"},
			patchLevel:       patchPatchLevel,
			expected:         "1.26.19",
			description:      "Should pick highest patch version when patch level is specified",
		},
		{
			name:             "patch_level_with_mixed_versions_no_fallback",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.27.1", "2.0.6"}, // only minor and major available
			patchLevel:       patchPatchLevel,
			expected:         "",
			description:      "Should not fall back to minor/major when patch level is specified",
		},
		{
			name:             "patch_level_comma_separated_mixed",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.18, 1.27.1, 2.0.6"},
			patchLevel:       patchPatchLevel,
			expected:         "1.26.18",
			description:      "Should keep to patch level only with comma-separated values",
		},

		// Minor level tests
		{
			name:             "minor_level_prefers_patch",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.19, 1.27.1, 2.0.6"}, // alternative fixes for a single CVE
			patchLevel:       minorPatchLevel,
			expected:         "1.26.19",
			description:      "Should prefer patch over minor when minor level is specified",
		},
		{
			name:             "minor_level_uses_minor_when_no_patch",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.27.1", "2.0.6"},
			patchLevel:       minorPatchLevel,
			expected:         "1.27.1",
			description:      "Should use minor when no patch available and minor level is specified",
		},
		{
			name:             "minor_level_no_major_fallback",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"2.0.6", "2.1.0"},
			patchLevel:       minorPatchLevel,
			expected:         "",
			description:      "Should not fall back to major when minor level is specified",
		},

		// Major level tests
		{
			name:             "major_level_picks_highest_when_no_comma_separated",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.19", "1.27.1", "2.0.6"},
			patchLevel:       majorPatchLevel,
			expected:         "2.0.6",
			description:      "Should pick highest version when no comma-separated versions and major level is specified",
		},
		{
			name:             "major_level_use_major_when_only_option",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"2.0.6", "2.1.0"},
			patchLevel:       majorPatchLevel,
			expected:         "2.1.0",
			description:      "Should use major when it's the only option and major level is specified",
		},
		{
			name:             "major_level_comma_separated_prefers_patch",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.18, 2.0.6"},
			patchLevel:       majorPatchLevel,
			expected:         "1.26.18",
			description:      "Should prefer patch version from comma-separated values when major level is specified",
		},
		{
			name:             "major_level_picks_highest_minor_when_no_comma_separated",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.27.1", "1.28.0"},
			patchLevel:       majorPatchLevel,
			expected:         "1.28.0",
			description:      "Should pick highest version when no comma-separated versions and major level is specified",
		},

		// Edge cases
		{
			name:             "patch_level_empty_when_no_valid_versions",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.15", "1.25.0"}, // older versions
			patchLevel:       patchPatchLevel,
			expected:         "",
			description:      "Should return empty when no valid patch versions available",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := FindOptimalFixedVersionWithPatchLevel(tc.installedVersion, tc.fixedVersions, tc.patchLevel)
			if result != tc.expected {
				t.Errorf("%s: got %s, want %s", tc.description, result, tc.expected)
			}
		})
	}
}

// TestOptimalVersionSelectionPerCVE tests that the selected version is the lowest allowed
// version that fixes the most CVEs, where each element of fixedVersions is one CVE.
func TestOptimalVersionSelectionPerCVE(t *testing.T) {
	testCases := []struct {
		name             string
		installedVersion string
		fixedVersions    []string
		patchLevel       string
		expected         string
	}{
		{
			// ip-address from https://github.com/project-copacetic/copacetic/issues/1767
			name:             "minor_level_picks_same_major_version_fixing_all_cves",
			installedVersion: "10.5.0",
			fixedVersions:    []string{"10.5.1", "10.5.1", "10.7.1", "10.7.1", "10.7.4"},
			patchLevel:       minorPatchLevel,
			expected:         "10.7.4",
		},
		{
			// undici from https://github.com/project-copacetic/copacetic/issues/1767
			name:             "minor_level_picks_same_major_fix_from_alternatives",
			installedVersion: "6.28.0",
			fixedVersions: []string{
				"6.28.1, 7.29.1, 8.10.2", "6.28.1, 7.29.1, 8.10.2", "6.28.1, 7.29.1, 8.10.2",
				"6.29.1, 7.30.1, 8.12.2", "6.29.1, 7.30.1, 8.12.2", "6.29.1, 7.30.1, 8.12.2",
				"6.29.1, 7.30.1, 8.12.2", "6.29.1, 7.30.1, 8.12.2",
			},
			patchLevel: minorPatchLevel,
			expected:   "6.29.1",
		},
		{
			name:             "major_level_does_not_jump_majors_when_same_major_fixes_all",
			installedVersion: "6.28.0",
			fixedVersions:    []string{"6.28.1, 7.29.1, 8.10.2", "6.29.1, 7.30.1, 8.12.2"},
			patchLevel:       majorPatchLevel,
			expected:         "6.29.1",
		},
		{
			name:             "major_level_jumps_major_when_needed",
			installedVersion: "6.28.0",
			fixedVersions:    []string{"6.29.1, 7.30.1", "8.0.0"},
			patchLevel:       majorPatchLevel,
			expected:         "8.0.0",
		},
		{
			name:             "patch_level_picks_highest_patch_fixing_all_allowed_cves",
			installedVersion: "1.2.0",
			fixedVersions:    []string{"1.2.3", "1.2.5", "1.3.0"},
			patchLevel:       patchPatchLevel,
			expected:         "1.2.5",
		},
		{
			name:             "minor_level_fixes_what_it_can_when_a_cve_needs_a_major",
			installedVersion: "10.2.5",
			fixedVersions:    []string{"10.2.6", "10.3.0", "11.0.1"},
			patchLevel:       minorPatchLevel,
			expected:         "10.3.0",
		},
		{
			name:             "ties_keep_the_lowest_version",
			installedVersion: "1.0.0",
			fixedVersions:    []string{"1.0.2, 1.1.0", "1.0.2, 1.1.0"},
			patchLevel:       minorPatchLevel,
			expected:         "1.0.2",
		},
		{
			name:             "per_minor_fixes_use_the_fix_on_the_candidates_own_line",
			installedVersion: "1.29.0",
			fixedVersions:    []string{"1.29.10, 1.30.6", "1.30.0"},
			patchLevel:       minorPatchLevel,
			expected:         "1.30.6",
		},
		{
			name:             "empty_fixed_versions",
			installedVersion: "1.0.0",
			fixedVersions:    nil,
			patchLevel:       majorPatchLevel,
			expected:         "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, FindOptimalFixedVersionWithPatchLevel(tc.installedVersion, tc.fixedVersions, tc.patchLevel))
		})
	}
}

func TestVersionFixesVulnerability(t *testing.T) {
	testCases := []struct {
		version  string
		fixed    string
		expected bool
	}{
		{"10.7.4", "10.7.1", true},
		{"10.5.1", "10.7.1", false},
		{"6.29.1", "6.29.1, 7.30.1, 8.12.2", true},
		{"6.28.1", "6.29.1, 7.30.1, 8.12.2", false},
		{"7.31.0", "6.29.1, 7.30.1, 8.12.2", true},
		{"8.12.2", "6.29.1, 7.30.1, 8.12.2", true},
		{"9.0.0", "6.29.1, 7.30.1, 8.12.2", true},
		{"6.30.0", "7.30.1", false},
		{"8.0.0", "7.30.1", true},
		{"1.0.0", "", false},
		{"1.30.0", "1.29.10, 1.30.6", false},
		{"1.30.6", "1.29.10, 1.30.6", true},
		{"1.31.0", "1.29.10, 1.30.6", true},
		{"1.28.5", "1.29.10, 1.30.6", false},
		{"1.29.10", "1.29.10, 1.30.6", true},
		{"1.30.0", "1.30.0", true},
	}

	for _, tc := range testCases {
		t.Run(tc.version+"_vs_"+tc.fixed, func(t *testing.T) {
			assert.Equal(t, tc.expected, AdvisorySatisfiedByVersion(tc.fixed, tc.version))
		})
	}
}

// Test for certifi exception - should always get latest version regardless of patch level setting.
func TestCertifiExceptionWithMockData(t *testing.T) {
	// Test the core logic using direct function calls since we can't easily mock file parsing
	testCases := []struct {
		name             string
		installedVersion string
		fixedVersions    []string
		patchLevel       string
		packageName      string
		expected         string
		description      string
	}{
		{
			name:             "certifi_patch_level_gets_major",
			installedVersion: "2021.10.8",
			fixedVersions:    []string{"2022.12.7", "2023.5.7", "2024.2.2"},
			patchLevel:       patchPatchLevel,
			packageName:      "certifi",
			expected:         "2024.2.2",
			description:      "certifi should get latest version even with patch level",
		},
		{
			name:             "certifi_minor_level_gets_major",
			installedVersion: "2021.10.8",
			fixedVersions:    []string{"2022.12.7", "2023.5.7", "2024.2.2"},
			patchLevel:       minorPatchLevel,
			packageName:      "certifi",
			expected:         "2024.2.2",
			description:      "certifi should get latest version even with minor level",
		},
		{
			name:             "certifi_major_level_gets_major",
			installedVersion: "2021.10.8",
			fixedVersions:    []string{"2022.12.7", "2023.5.7", "2024.2.2"},
			patchLevel:       majorPatchLevel,
			packageName:      "certifi",
			expected:         "2024.2.2",
			description:      "certifi should get latest version with major level (no change)",
		},
		{
			name:             "other_package_respects_patch_level",
			installedVersion: "2.25.1",
			fixedVersions:    []string{"2.25.2", "2.26.0", "3.0.0"},
			patchLevel:       patchPatchLevel,
			packageName:      "requests",
			expected:         "2.25.2",
			description:      "non-certifi packages should respect patch level restrictions",
		},
		{
			name:             "other_package_respects_minor_level",
			installedVersion: "2.25.1",
			fixedVersions:    []string{"2.25.2, 2.26.0, 3.0.0"}, // alternative fixes for a single CVE
			patchLevel:       minorPatchLevel,
			packageName:      "requests",
			expected:         "2.25.2",
			description:      "non-certifi packages should prefer patch over minor with minor level",
		},
		{
			name:             "other_package_uses_minor_when_no_patch",
			installedVersion: "2.25.1",
			fixedVersions:    []string{"2.26.0", "2.27.0", "3.0.0"},
			patchLevel:       minorPatchLevel,
			packageName:      "requests",
			expected:         "2.27.0",
			description:      "non-certifi packages should use highest minor when no patch available",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Simulate the logic that would be used in ParseWithLibraryPatchLevel
			patchLevelToUse := tc.patchLevel
			if tc.packageName == "certifi" {
				patchLevelToUse = majorPatchLevel
			}

			result := FindOptimalFixedVersionWithPatchLevel(tc.installedVersion, tc.fixedVersions, patchLevelToUse)
			if result != tc.expected {
				t.Errorf("%s: got %s, want %s", tc.description, result, tc.expected)
			}
		})
	}
}

// TestPythonTargetFormatHandling tests that only python-pkg is recognized as a valid Python package identifier.
func TestPythonTargetFormatHandling(t *testing.T) {
	// Test cases for verifying that only python-pkg is considered a valid Python package
	testCases := []struct {
		name        string
		target      string
		resultType  string
		class       string
		shouldMatch bool
		description string
	}{
		{
			name:        "python_pkg_type",
			target:      "some/path/to/python/lib",
			resultType:  "python-pkg",
			class:       "lang-pkgs",
			shouldMatch: true,
			description: "Should match python-pkg type",
		},
		{
			name:        "python_in_target_but_not_python_pkg",
			target:      "Python",
			resultType:  "library",
			class:       "lang-pkgs",
			shouldMatch: false,
			description: "Should not match target containing 'Python' if type is not python-pkg",
		},
		{
			name:        "requirements_txt_not_python_pkg",
			target:      "requirements.txt",
			resultType:  "library",
			class:       "lang-pkgs",
			shouldMatch: false,
			description: "Should not match requirements.txt if type is not python-pkg",
		},
		{
			name:        "pipfile_lock_not_python_pkg",
			target:      "Pipfile.lock",
			resultType:  "library",
			class:       "lang-pkgs",
			shouldMatch: false,
			description: "Should not match Pipfile.lock if type is not python-pkg",
		},
		{
			name:        "pyproject_toml_not_python_pkg",
			target:      "pyproject.toml",
			resultType:  "library",
			class:       "lang-pkgs",
			shouldMatch: false,
			description: "Should not match pyproject.toml if type is not python-pkg",
		},
		{
			name:        "python_pkg_with_different_target",
			target:      "some/other/path",
			resultType:  "python-pkg",
			class:       "lang-pkgs",
			shouldMatch: true,
			description: "Should match python-pkg type regardless of target name",
		},
		{
			name:        "non_python_target",
			target:      "nodejs",
			resultType:  "npm",
			class:       "lang-pkgs",
			shouldMatch: false,
			description: "Should not match non-Python targets",
		},
		{
			name:        "os_package",
			target:      "ubuntu:20.04 (ubuntu 20.04)",
			resultType:  "ubuntu",
			class:       "os-pkgs",
			shouldMatch: false,
			description: "Should not match OS packages",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Test the logic that determines if a result is a Python target
			// Only python-pkg type should be considered valid for Python packages
			isPythonTarget := tc.resultType == "python-pkg"

			if isPythonTarget != tc.shouldMatch {
				t.Errorf("%s: expected isPythonTarget=%v, got %v", tc.description, tc.shouldMatch, isPythonTarget)
			}
		})
	}
}

func TestPkgTypesFiltering(t *testing.T) {
	// Use a test report file in testdata
	testFile := "testdata/pkg_types_test.json"

	testCases := []struct {
		name                   string
		pkgTypes               string
		expectedOSUpdates      int
		expectedLibraryUpdates int
		description            string
	}{
		{
			name:                   "include_library_and_os",
			pkgTypes:               "os,library",
			expectedOSUpdates:      1,
			expectedLibraryUpdates: 1,
			description:            "Should process both OS and library packages when both are included",
		},
		{
			name:                   "include_only_os",
			pkgTypes:               "os",
			expectedOSUpdates:      1,
			expectedLibraryUpdates: 0,
			description:            "Should only process OS packages when library is excluded",
		},
		{
			name:                   "include_only_library",
			pkgTypes:               "library",
			expectedOSUpdates:      0,
			expectedLibraryUpdates: 1,
			description:            "Should only process library packages when OS is excluded",
		},
		{
			name:                   "empty_means_os",
			pkgTypes:               "",
			expectedOSUpdates:      1,
			expectedLibraryUpdates: 0,
			description:            "Should process OS packages, the default, when no package types are given",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			manifest, err := TryParseScanReport(testFile, "trivy", tc.pkgTypes, utils.PatchTypeMajor)
			if err != nil {
				t.Fatalf("TryParseScanReport failed: %v", err)
			}

			// Count OS updates vs library updates
			osUpdates := len(manifest.OSUpdates)
			libraryUpdates := len(manifest.LangUpdates)

			if osUpdates != tc.expectedOSUpdates {
				t.Errorf("%s: expected %d OS updates, got %d", tc.description, tc.expectedOSUpdates, osUpdates)
			}

			if libraryUpdates != tc.expectedLibraryUpdates {
				t.Errorf("%s: expected %d library updates, got %d", tc.description, tc.expectedLibraryUpdates, libraryUpdates)
			}

			t.Logf("%s: OS updates=%d, Library updates=%d", tc.description, osUpdates, libraryUpdates)
		})
	}
}

// TestPatchLevelVersionSelection tests the FindOptimalFixedVersionWithPatchLevel function
// with comprehensive test cases covering patch level restrictions and various scenarios.
// The test cases include CVE tracking to verify that patch level settings correctly
// balance security fixes with version stability requirements.
func TestPatchLevelVersionSelection(t *testing.T) {
	testCases := []struct {
		name             string
		installedVersion string
		fixedVersions    []string
		patchLevel       string
		expected         string
		description      string
		cves             []string // CVEs that would be fixed by the selected version (for documentation/testing)
	}{
		// Major patch level tests - picks highest version when no comma-separated versions
		{
			name:             "major_patch_level_picks_highest_version",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"41.0.7", "42.0.0", "42.0.4", "42.0.2", "43.0.1"},
			patchLevel:       majorPatchLevel,
			expected:         "43.0.1", // Should pick highest version to fix all CVEs when no comma-separated versions
			description:      "should upgrade to highest version to fix all CVEs with major patch level when no comma-separated versions",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},
		{
			name:             "major_patch_level_no_patch_available",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"42.0.0", "42.0.4", "42.0.2", "43.0.1"},
			patchLevel:       majorPatchLevel,
			expected:         "43.0.1", // Should pick highest major version when no patch versions available
			description:      "should upgrade to highest major version when no patch versions available with major patch level",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},

		// Patch level restriction tests
		{
			name:             "patch_level_restriction_no_upgrade",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"42.0.0", "42.0.4", "42.0.2", "43.0.1"},
			patchLevel:       patchPatchLevel,
			expected:         "", // Should not upgrade when only major versions available
			description:      "should NOT upgrade with patch level when only major versions available",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},
		{
			name:             "patch_level_picks_highest_patch",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"41.0.7", "41.0.8", "42.0.0", "43.0.1"},
			patchLevel:       patchPatchLevel,
			expected:         "41.0.8", // Should pick highest patch version
			description:      "should upgrade to highest patch version when patch versions are available",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130"},
		},
		{
			name:             "patch_level_no_major_jump",
			installedVersion: "2.6.0",
			fixedVersions:    []string{"3.4.0"},
			patchLevel:       patchPatchLevel,
			expected:         "",
			description:      "should NOT upgrade to major version with patch level",
		},
		{
			name:             "patch_level_with_patch_available",
			installedVersion: "2.6.0",
			fixedVersions:    []string{"2.6.1", "3.4.0"},
			patchLevel:       patchPatchLevel,
			expected:         "2.6.1",
			description:      "should upgrade to patch version with patch level",
		},

		// Minor level restriction tests
		{
			name:             "minor_level_restriction_no_major",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"42.0.0", "42.0.4", "42.0.2", "43.0.1"},
			patchLevel:       minorPatchLevel,
			expected:         "", // Should not upgrade to major versions even with minor level
			description:      "should NOT upgrade to major versions with minor patch level",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},
		{
			name:             "minor_level_prefers_patch",
			installedVersion: "1.26.5",
			fixedVersions:    []string{"1.26.6, 1.27.0, 2.0.0"}, // alternative fixes for a single CVE
			patchLevel:       minorPatchLevel,
			expected:         "1.26.6",
			description:      "should prefer patch over minor with minor level",
		},
		{
			name:             "minor_level_uses_minor_when_no_patch",
			installedVersion: "1.26.5",
			fixedVersions:    []string{"1.27.0", "1.28.0", "2.0.0"},
			patchLevel:       minorPatchLevel,
			expected:         "1.28.0",
			description:      "should use highest minor when no patch available with minor level",
		},

		// Major level allows major upgrades
		{
			name:             "major_level_allows_major_upgrade",
			installedVersion: "2.6.0",
			fixedVersions:    []string{"3.4.0"},
			patchLevel:       majorPatchLevel,
			expected:         "3.4.0",
			description:      "should upgrade to major version with major level",
		},

		// Comma-separated version handling
		{
			name:             "comma_separated_prefers_patch_over_major",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"2.0.6, 1.26.17"},
			patchLevel:       majorPatchLevel,
			expected:         "1.26.17", // Should prefer patch version from comma-separated list
			description:      "should prefer patch version from comma-separated list with major patch level",
			cves:             []string{"CVE-2023-43804"},
		},
		{
			name:             "comma_separated_with_patch_preference",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"41.0.8, 42.0.4, 43.0.1"},
			patchLevel:       majorPatchLevel,
			expected:         "41.0.8", // Should prefer patch version from comma-separated list
			description:      "should prefer patch version from comma-separated list even with major patch level",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},
		{
			name:             "comma_separated_multiple_entries",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"2.0.7, 1.26.18", "1.26.19, 2.2.2"}, // Multiple comma-separated entries
			patchLevel:       majorPatchLevel,
			expected:         "1.26.19", // Should pick highest patch version across all comma-separated lists
			description:      "should prefer highest patch version across multiple comma-separated lists",
			cves:             []string{"CVE-2023-45803", "CVE-2024-37891"},
		},
		{
			name:             "comma_separated_no_patch_available",
			installedVersion: "41.0.6",
			fixedVersions:    []string{"42.0.0, 42.0.4", "43.0.1"},
			patchLevel:       majorPatchLevel,
			expected:         "43.0.1", // Should handle comma-separated and pick highest when comma-separated versions don't contain patches
			description:      "should handle comma-separated versions and pick highest with major patch level",
			cves:             []string{"CVE-2023-50782", "CVE-2024-26130", "CVE-2024-0727", "GHSA-h4gh-qq45-vh27"},
		},

		// Edge cases
		{
			name:             "no_valid_versions_available",
			installedVersion: "1.26.16",
			fixedVersions:    []string{"1.26.15", "1.25.0"}, // older versions
			patchLevel:       patchPatchLevel,
			expected:         "",
			description:      "should return empty when no valid patch versions available",
		},
		{
			name:             "minor_level_on_major_zero_stays_on_same_minor",
			installedVersion: "0.37.4",
			fixedVersions:    []string{"0.37.7", "0.59.1", "0.37.5"},
			patchLevel:       minorPatchLevel,
			expected:         "0.37.7",
			description:      "minor level on major 0 should behave like patch since a 0.x minor bump is breaking",
		},
		{
			name:             "minor_level_on_major_zero_no_same_minor_fix",
			installedVersion: "0.37.4",
			fixedVersions:    []string{"0.59.1"},
			patchLevel:       minorPatchLevel,
			expected:         "",
			description:      "minor level on major 0 should not jump to a different 0.x minor",
		},
		{
			name:             "major_level_on_major_zero_can_still_jump",
			installedVersion: "0.37.4",
			fixedVersions:    []string{"0.37.7", "0.59.1"},
			patchLevel:       majorPatchLevel,
			expected:         "0.59.1",
			description:      "major level may still jump across 0.x minors",
		},
		{
			name:             "certifi_special_handling_simulation",
			installedVersion: "2021.10.8",
			fixedVersions:    []string{"2022.12.7", "2023.5.7", "2024.2.2"},
			patchLevel:       majorPatchLevel,
			expected:         "2024.2.2",
			description:      "should get latest version with major level for date-based versioning",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := FindOptimalFixedVersionWithPatchLevel(tc.installedVersion, tc.fixedVersions, tc.patchLevel)

			assert.Equal(t, tc.expected, result, tc.description)

			// Log test results with CVE information if present
			if len(tc.cves) > 0 {
				t.Logf("%s: installedVersion=%s, fixedVersions=%v, patchLevel=%s, result=%s, CVEs=%v",
					tc.description, tc.installedVersion, tc.fixedVersions, tc.patchLevel, result, tc.cves)

				// Verify that when major patch level is used, we can fix CVEs
				if tc.patchLevel == majorPatchLevel && result != "" {
					t.Logf("✓ Major patch level successfully selected version %s to fix CVEs: %v", result, tc.cves)
					t.Logf("  (behavior: lowest allowed version that fixes the most CVEs)")
				} else if tc.patchLevel != majorPatchLevel && result == "" {
					t.Logf("✓ Patch level '%s' correctly restricted upgrade, CVEs remain unfixed: %v", tc.patchLevel, tc.cves)
				}
			} else {
				t.Logf("%s: installedVersion=%s, fixedVersions=%v, patchLevel=%s, result=%s",
					tc.description, tc.installedVersion, tc.fixedVersions, tc.patchLevel, result)
			}
		})
	}
}

// TestNewTrivyParser tests the NewTrivyParser constructor function.
func TestNewTrivyParser(t *testing.T) {
	parser := NewTrivyParser()
	assert.NotNil(t, parser)
	assert.IsType(t, &TrivyParser{}, parser)
}

// TestTrivyParserParseEdgeCases tests edge cases for TrivyParser.Parse.
func TestTrivyParserParseEdgeCases(t *testing.T) {
	testCases := []struct {
		name        string
		file        string
		wantErr     bool
		errContains string
	}{
		{
			name:        "non-existent file",
			file:        "non-existent-file.json",
			wantErr:     true,
			errContains: "no such file or directory",
		},
		{
			name:        "invalid JSON file",
			file:        "testdata/invalid.json",
			wantErr:     true,
			errContains: "",
		},
	}

	parser := NewTrivyParser()

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := parser.Parse(tc.file)

			if tc.wantErr {
				assert.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
				assert.Nil(t, result)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
			}
		})
	}
}

// TestTrivyParserParseWithNodeJS tests the TrivyParser.Parse method with Node.js packages.
func TestTrivyParserParseWithNodeJS(t *testing.T) {
	tests := []struct {
		name            string
		file            string
		wantOSUpdates   int
		wantLangUpdates int
		wantErr         bool
	}{
		{
			name:            "OS packages only",
			file:            "testdata/trivy_valid.json",
			wantOSUpdates:   1,
			wantLangUpdates: 0,
			wantErr:         false,
		},
		{
			name:            "OS and Node.js packages",
			file:            "testdata/trivy_node_valid.json",
			wantOSUpdates:   1,
			wantLangUpdates: 2,
			wantErr:         false,
		},
		{
			name:            "invalid file",
			file:            "testdata/invalid.json",
			wantOSUpdates:   0,
			wantLangUpdates: 0,
			wantErr:         true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parser := &TrivyParser{}
			manifest, err := parser.Parse(tc.file)

			if tc.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			assert.NotNil(t, manifest)
			assert.Equal(t, tc.wantOSUpdates, len(manifest.OSUpdates))
			assert.Equal(t, tc.wantLangUpdates, len(manifest.LangUpdates))

			// Validate specific content for Node.js test
			if tc.name == "OS and Node.js packages" {
				// Check OS package
				assert.Equal(t, "protobuf-c", manifest.OSUpdates[0].Name)

				// Check Node.js packages
				assert.Equal(t, "ansi-regex", manifest.LangUpdates[0].Name)
				assert.Equal(t, "3.0.0", manifest.LangUpdates[0].InstalledVersion)
				assert.Equal(t, "3.0.1", manifest.LangUpdates[0].FixedVersion)
				assert.Equal(t, utils.NodePackages, manifest.LangUpdates[0].Type)

				assert.Equal(t, "follow-redirects", manifest.LangUpdates[1].Name)
				assert.Equal(t, "1.14.7", manifest.LangUpdates[1].InstalledVersion)
				assert.Equal(t, "1.14.8", manifest.LangUpdates[1].FixedVersion)
				assert.Equal(t, utils.NodePackages, manifest.LangUpdates[1].Type)
			}
		})
	}
}

// TestTrivyParserParseNoHistory tests that the parser handles reports without ImageConfig.History gracefully.
func TestTrivyParserParseNoHistory(t *testing.T) {
	tests := []struct {
		name            string
		file            string
		wantOSUpdates   int
		wantLangUpdates int
		wantErr         bool
	}{
		{
			name:            "Trivy report without ImageConfig.History",
			file:            "testdata/trivy_no_history.json",
			wantOSUpdates:   1,
			wantLangUpdates: 0,
			wantErr:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parser := &TrivyParser{}
			manifest, err := parser.Parse(tc.file)

			if tc.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			assert.NotNil(t, manifest)
			assert.Equal(t, tc.wantOSUpdates, len(manifest.OSUpdates))
			assert.Equal(t, tc.wantLangUpdates, len(manifest.LangUpdates))

			// Validate that NodeVersion and YarnVersion are empty when no History is present
			assert.Empty(t, manifest.Metadata.NodeVersion, "NodeVersion should be empty when ImageConfig.History is nil")
			assert.Empty(t, manifest.Metadata.YarnVersion, "YarnVersion should be empty when ImageConfig.History is nil")

			// Validate the OS update
			if tc.wantOSUpdates > 0 {
				assert.Equal(t, "libssl3", manifest.OSUpdates[0].Name)
				assert.Equal(t, "3.3.2-r4", manifest.OSUpdates[0].InstalledVersion)
				assert.Equal(t, "3.3.2-r5", manifest.OSUpdates[0].FixedVersion)
			}
		})
	}
}

// TestTrivyParserParseWithPythonVenv tests that Python packages at different paths
// (e.g. system site-packages vs a venv) are treated as separate upgrade targets via
// the composite (PkgName + PkgPath) key, and that PkgPath is preserved in UpdatePackage.
func TestTrivyParserParseWithPythonVenv(t *testing.T) {
	parser := &TrivyParser{}
	manifest, err := parser.Parse("testdata/trivy_python_venv.json")

	assert.NoError(t, err)
	assert.NotNil(t, manifest)
	assert.Empty(t, manifest.OSUpdates)

	// requests at two different paths → 2 entries; urllib3 at one path → 1 entry = 3 total
	assert.Equal(t, 3, len(manifest.LangUpdates))

	// Build a lookup by (name, pkgPath) to verify composite-key separation.
	type key struct{ name, pkgPath string }
	byKey := make(map[key]struct{})
	for _, u := range manifest.LangUpdates {
		byKey[key{u.Name, u.PkgPath}] = struct{}{}
	}

	_, hasVenvRequests := byKey[key{"requests", "opt/venv/lib/python3.11/site-packages"}]
	_, hasSysRequests := byKey[key{"requests", "usr/local/lib/python3.11/site-packages"}]
	_, hasVenvUrllib3 := byKey[key{"urllib3", "opt/venv/lib/python3.11/site-packages"}]

	assert.True(t, hasVenvRequests, "expected requests entry for venv path")
	assert.True(t, hasSysRequests, "expected requests entry for system path")
	assert.True(t, hasVenvUrllib3, "expected urllib3 entry for venv path")

	// PkgPath must be preserved in each UpdatePackage.
	for _, u := range manifest.LangUpdates {
		assert.NotEmpty(t, u.PkgPath, "PkgPath should be preserved in UpdatePackage")
		assert.Equal(t, utils.PythonPackages, u.Type)
		assert.NotEmpty(t, u.FixedVersion)
	}
}

// TestTrivyParserParseWithDotNet tests that:
//   - dotnet-core packages are parsed and use the composite (PkgName + PkgPath) key
//   - Microsoft.Build.* packages are filtered out
//   - .NET runtime/platform packages (e.g. Microsoft.AspNetCore.App.Runtime.*) are filtered out
//   - same package at different paths becomes separate upgrade targets
func TestTrivyParserParseWithDotNet(t *testing.T) {
	parser := &TrivyParser{}
	manifest, err := parser.Parse("testdata/trivy_dotnet.json")

	assert.NoError(t, err)
	assert.NotNil(t, manifest)
	assert.Empty(t, manifest.OSUpdates)

	// Expected entries:
	//   - Microsoft.Identity.Web @ app/MyApp.deps.json  (1 entry)
	//   - Microsoft.Build.Framework → filtered out
	//   - Microsoft.AspNetCore.App.Runtime.linux-x64 → filtered out (DotnetPlatform package)
	//   - Microsoft.NETCore.App.Runtime.linux-x64 → filtered out (DotnetPlatform package)
	//   - System.Text.Json @ app/MyApp.deps.json        (1 entry)
	//   - System.Text.Json @ app/OtherLib.deps.json     (1 entry)
	assert.Equal(t, 3, len(manifest.LangUpdates))

	// Verify Microsoft.Build.* and runtime platform packages are absent.
	for _, u := range manifest.LangUpdates {
		assert.False(t, strings.HasPrefix(u.Name, "Microsoft.Build."),
			"Microsoft.Build.* packages should be filtered out")
		assert.False(t, isUnpatchableDotnetRuntimePackage(u.Name),
			".NET runtime/platform packages should be filtered out, but found: %s", u.Name)
		assert.Equal(t, utils.DotNetPackages, u.Type)
		assert.NotEmpty(t, u.PkgPath)
		assert.NotEmpty(t, u.FixedVersion)
	}

	// Verify System.Text.Json produces two separate entries (different PkgPath).
	var jsonEntries []string
	for _, u := range manifest.LangUpdates {
		if u.Name == "System.Text.Json" {
			jsonEntries = append(jsonEntries, u.PkgPath)
		}
	}
	assert.ElementsMatch(t, []string{
		"app/MyApp.deps.json",
		"app/OtherLib.deps.json",
	}, jsonEntries, "same package at different paths should be separate upgrade targets")
}

func TestIsUnpatchableDotnetRuntimePackage(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
	}{
		{"Microsoft.AspNetCore.App.Runtime.linux-x64", true},
		{"Microsoft.AspNetCore.App.Runtime.linux-arm64", true},
		{"Microsoft.AspNetCore.App.Runtime.win-x64", true},
		{"Microsoft.NETCore.App.Runtime.linux-x64", true},
		{"Microsoft.NETCore.App.Runtime.linux-arm64", true},
		{"Microsoft.WindowsDesktop.App.Runtime.win-x64", true},
		{"Microsoft.AspNetCore.App.Ref", true},
		{"Microsoft.NETCore.App.Ref", true},
		{"Microsoft.NETCore.App.Host.linux-x64", true},
		// These should NOT be filtered
		{"Newtonsoft.Json", false},
		{"System.Text.Json", false},
		{"Microsoft.Identity.Web", false},
		{"Microsoft.Extensions.Logging", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isUnpatchableDotnetRuntimePackage(tt.name)
			assert.Equal(t, tt.expected, result, "isUnpatchableDotnetRuntimePackage(%q)", tt.name)
		})
	}
}

func TestPatchSummary_MixedReport(t *testing.T) {
	parser := &TrivyParser{}
	manifest, err := parser.ParseWithLibraryPatchLevel("testdata/trivy_valid.json", patchPatchLevel)
	assert.NoError(t, err)
	assert.NotNil(t, manifest.OSSummary)

	// trivy_valid.json has 1 OS vuln with a fix
	assert.Equal(t, 1, manifest.OSSummary.Total)
	assert.Equal(t, 1, manifest.OSSummary.Patched)
	assert.Equal(t, 0, manifest.OSSummary.Skipped)

	combined := manifest.CombinedSummary()
	assert.NotNil(t, combined)
	assert.Equal(t, combined.Total, combined.Patched+combined.Skipped)
}

func TestPatchSummary_NoneFixable(t *testing.T) {
	// Build an in-memory Trivy report where no vulns have a fix
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: trivyTypes.ClassOSPkg,
				Type:  "alpine",
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{VulnerabilityID: "CVE-2099-0001", PkgName: "musl", InstalledVersion: "1.2.2-r0", FixedVersion: ""},
					{VulnerabilityID: "CVE-2099-0002", PkgName: "busybox", InstalledVersion: "1.33.1-r0", FixedVersion: ""},
				},
			},
		},
	}
	manifest := parseReportToManifest(t, report, patchPatchLevel)

	assert.Equal(t, 2, manifest.OSSummary.Total)
	assert.Equal(t, 0, manifest.OSSummary.Patched)
	assert.Equal(t, 2, manifest.OSSummary.Skipped)
}

func TestPatchSummary_AllFixable(t *testing.T) {
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: trivyTypes.ClassOSPkg,
				Type:  "alpine",
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{VulnerabilityID: "CVE-2099-0001", PkgName: "musl", InstalledVersion: "1.2.2-r0", FixedVersion: "1.2.3-r0"},
					{VulnerabilityID: "CVE-2099-0002", PkgName: "busybox", InstalledVersion: "1.33.1-r0", FixedVersion: "1.33.2-r0"},
				},
			},
		},
	}
	manifest := parseReportToManifest(t, report, patchPatchLevel)

	assert.Equal(t, 2, manifest.OSSummary.Total)
	assert.Equal(t, 2, manifest.OSSummary.Patched)
	assert.Equal(t, 0, manifest.OSSummary.Skipped)
}

func TestPatchSummary_EmptyReport(t *testing.T) {
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{},
	}
	manifest := parseReportToManifest(t, report, patchPatchLevel)

	assert.Equal(t, 0, manifest.OSSummary.Total)
	assert.Equal(t, 0, manifest.LibrarySummary.Total)

	combined := manifest.CombinedSummary()
	assert.NotNil(t, combined)
	assert.Equal(t, 0, combined.Total)
}

func TestPatchSummary_PatchLevelSkipsLibrary(t *testing.T) {
	// Library vuln whose fix requires a major version bump.
	// With libraryPatchLevel="patch", the optimal version resolves to ""
	// so the vuln should count as skipped.
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: utils.LangPackages,
				Type:  utils.PythonPackages,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2099-0003",
						PkgName:          "requests",
						InstalledVersion: "2.25.0",
						FixedVersion:     "3.0.0", // major bump
					},
				},
			},
		},
	}
	manifest := parseReportToManifest(t, report, patchPatchLevel)

	assert.Equal(t, 1, manifest.LibrarySummary.Total)
	assert.Equal(t, 0, manifest.LibrarySummary.Patched)
	assert.Equal(t, 1, manifest.LibrarySummary.Skipped)
}

func TestPatchSummary_LibraryCountsOnlyCVEsFixedBySelectedVersion(t *testing.T) {
	// ip-address 10.5.0 has CVEs fixed in 10.5.1, 10.7.1 and 10.7.4.
	// Whether a CVE is reported as patched depends on the version selected for the package.
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: utils.LangPackages,
				Type:  utils.NodePackages,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{VulnerabilityID: "CVE-2099-0001", PkgName: "ip-address", PkgPath: "node_modules/ip-address/package.json", InstalledVersion: "10.5.0", FixedVersion: "10.5.1"},
					{VulnerabilityID: "CVE-2099-0002", PkgName: "ip-address", PkgPath: "node_modules/ip-address/package.json", InstalledVersion: "10.5.0", FixedVersion: "10.7.1"},
					{VulnerabilityID: "CVE-2099-0003", PkgName: "ip-address", PkgPath: "node_modules/ip-address/package.json", InstalledVersion: "10.5.0", FixedVersion: "10.7.4"},
					{VulnerabilityID: "CVE-2099-0004", PkgName: "ip-address", PkgPath: "node_modules/ip-address/package.json", InstalledVersion: "10.5.0", FixedVersion: "11.0.1"},
				},
			},
		},
	}

	testCases := []struct {
		patchLevel      string
		expectedVersion map[string]string // vulnerability ID -> FixedVersion in the manifest
		patched         int
		skipped         int
	}{
		{
			patchLevel:      patchPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": "10.5.1", "CVE-2099-0002": "", "CVE-2099-0003": "", "CVE-2099-0004": ""},
			patched:         1,
			skipped:         3,
		},
		{
			patchLevel:      minorPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": "10.7.4", "CVE-2099-0002": "10.7.4", "CVE-2099-0003": "10.7.4", "CVE-2099-0004": ""},
			patched:         3,
			skipped:         1,
		},
		{
			patchLevel:      majorPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": "11.0.1", "CVE-2099-0002": "11.0.1", "CVE-2099-0003": "11.0.1", "CVE-2099-0004": "11.0.1"},
			patched:         4,
			skipped:         0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.patchLevel, func(t *testing.T) {
			manifest := parseReportToManifest(t, report, tc.patchLevel)

			assert.Equal(t, 4, manifest.LibrarySummary.Total)
			assert.Equal(t, tc.patched, manifest.LibrarySummary.Patched)
			assert.Equal(t, tc.skipped, manifest.LibrarySummary.Skipped)

			got := map[string]string{}
			for _, u := range manifest.LangUpdates {
				got[u.VulnerabilityID] = u.FixedVersion
			}
			assert.Equal(t, tc.expectedVersion, got)
		})
	}
}

func TestPatchSummary_GoBinaryMajorZeroModules(t *testing.T) {
	// golang.org/x/crypto v0.43.0 in a Go binary, as in prom/pushgateway. All fixes are
	// on a later 0.minor line, so "minor" must leave the module alone (a 0.x minor bump is
	// breaking) and the Go manager receives no fixed version, while "major" selects the
	// lowest version that fixes the most CVEs.
	const (
		pkgPath      = "bin/pushgateway"
		highestFixed = "0.56.0"
	)
	vuln := func(id, fixed string) trivyTypes.DetectedVulnerability {
		return trivyTypes.DetectedVulnerability{
			VulnerabilityID: id, PkgName: "golang.org/x/crypto", PkgPath: pkgPath,
			InstalledVersion: "v0.43.0", FixedVersion: fixed,
		}
	}
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: utils.LangPackages,
				Type:  utils.GoBinary,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					vuln("CVE-2099-0001", "0.45.0"),
					vuln("CVE-2099-0002", "0.52.0"),
					vuln("CVE-2099-0003", "0.52.0"),
					vuln("CVE-2099-0004", highestFixed),
				},
			},
		},
	}

	testCases := []struct {
		patchLevel      string
		expectedVersion map[string]string // vulnerability ID -> FixedVersion in the manifest
		patched         int
		skipped         int
	}{
		{
			patchLevel:      patchPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": "", "CVE-2099-0002": "", "CVE-2099-0003": "", "CVE-2099-0004": ""},
			patched:         0,
			skipped:         4,
		},
		{
			patchLevel:      minorPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": "", "CVE-2099-0002": "", "CVE-2099-0003": "", "CVE-2099-0004": ""},
			patched:         0,
			skipped:         4,
		},
		{
			patchLevel:      majorPatchLevel,
			expectedVersion: map[string]string{"CVE-2099-0001": highestFixed, "CVE-2099-0002": highestFixed, "CVE-2099-0003": highestFixed, "CVE-2099-0004": highestFixed},
			patched:         4,
			skipped:         0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.patchLevel, func(t *testing.T) {
			manifest := parseReportToManifest(t, report, tc.patchLevel)

			assert.Equal(t, 4, manifest.LibrarySummary.Total)
			assert.Equal(t, tc.patched, manifest.LibrarySummary.Patched)
			assert.Equal(t, tc.skipped, manifest.LibrarySummary.Skipped)

			got := map[string]string{}
			for _, u := range manifest.LangUpdates {
				assert.Equal(t, utils.GoBinary, u.Type)
				assert.Equal(t, "golang.org/x/crypto", u.Name)
				got[u.VulnerabilityID] = u.FixedVersion
			}
			assert.Equal(t, tc.expectedVersion, got)
		})
	}
}

func TestPatchSummary_PkgTypesFiltering(t *testing.T) {
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "alpine", Name: "3.14.0"},
		},
		Results: []trivyTypes.Result{
			{
				Class: trivyTypes.ClassOSPkg,
				Type:  "alpine",
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{VulnerabilityID: "CVE-2099-0001", PkgName: "musl", InstalledVersion: "1.2.2-r0", FixedVersion: "1.2.3-r0"},
				},
			},
			{
				Class: utils.LangPackages,
				Type:  utils.PythonPackages,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{VulnerabilityID: "CVE-2099-0002", PkgName: "jinja2", InstalledVersion: "3.1.0", FixedVersion: "3.1.6"},
				},
			},
		},
	}

	// Write report to temp file so we can call defaultParseScanReport
	tmpFile := writeTempReport(t, report)

	// Filter to OS only
	manifest, err := defaultParseScanReport(tmpFile, utils.PkgTypeOS, patchPatchLevel)
	assert.NoError(t, err)
	assert.NotNil(t, manifest.OSSummary)
	assert.Nil(t, manifest.LibrarySummary)

	combined := manifest.CombinedSummary()
	assert.Equal(t, 1, combined.Total)
	assert.Equal(t, 1, combined.Patched)
}

func TestPatchSummary_DotNetUnpatchableSkipped(t *testing.T) {
	report := &trivyTypes.Report{
		SchemaVersion: 2,
		Metadata: trivyTypes.Metadata{
			OS: &ftypes.OS{Family: "debian", Name: "12"},
		},
		Results: []trivyTypes.Result{
			{
				Class: utils.LangPackages,
				Type:  utils.DotNetPackages,
				Vulnerabilities: []trivyTypes.DetectedVulnerability{
					{
						VulnerabilityID:  "CVE-2099-0010",
						PkgName:          "Microsoft.Build.Tasks.Core",
						InstalledVersion: "17.0.0",
						FixedVersion:     "17.0.1",
					},
					{
						VulnerabilityID:  "CVE-2099-0011",
						PkgName:          "Microsoft.AspNetCore.App.Runtime.linux-x64",
						InstalledVersion: "8.0.0",
						FixedVersion:     "8.0.1",
					},
					{
						VulnerabilityID:  "CVE-2099-0012",
						PkgName:          "Newtonsoft.Json",
						InstalledVersion: "13.0.1",
						FixedVersion:     "13.0.3",
					},
				},
			},
		},
	}
	manifest := parseReportToManifest(t, report, patchPatchLevel)

	// Microsoft.Build.* and runtime packages are skipped (2 vulns)
	// Newtonsoft.Json is patchable (1 vuln)
	assert.Equal(t, 3, manifest.LibrarySummary.Total)
	assert.Equal(t, 1, manifest.LibrarySummary.Patched)
	assert.Equal(t, 2, manifest.LibrarySummary.Skipped)
}

// parseReportToManifest is a test helper that serializes a trivyTypes.Report to a
// temp file and parses it via TrivyParser, returning the resulting manifest.
func parseReportToManifest(t *testing.T, report *trivyTypes.Report, libraryPatchLevel string) *unversioned.UpdateManifest {
	t.Helper()
	tmpFile := writeTempReport(t, report)
	parser := &TrivyParser{}
	manifest, err := parser.ParseWithLibraryPatchLevel(tmpFile, libraryPatchLevel)
	assert.NoError(t, err)
	assert.NotNil(t, manifest)
	return manifest
}

// writeTempReport serializes a trivyTypes.Report to a temp JSON file and returns the path.
func writeTempReport(t *testing.T, report *trivyTypes.Report) string {
	t.Helper()
	data, err := json.Marshal(report)
	assert.NoError(t, err)
	f, err := os.CreateTemp(t.TempDir(), "trivy-*.json")
	assert.NoError(t, err)
	_, err = f.Write(data)
	assert.NoError(t, err)
	assert.NoError(t, f.Close())
	return f.Name()
}

func TestTrivyParserNodeVersion(t *testing.T) {
	history := []v1.History{
		{CreatedBy: "ENV NODE_VERSION=18.20.3"},
		{CreatedBy: "ENV YARN_VERSION=1.22.19"},
		{CreatedBy: "/bin/sh -c #(nop)  ENV NODE_VERSION=20.11.1"},
		{CreatedBy: "CMD [\"node\"]"},
	}
	tests := []struct {
		name     string
		env      []string
		history  []v1.History
		wantNode string
		wantYarn string
	}{
		{"config wins over history", []string{"PATH=/bin", "NODE_VERSION=22.1.0"}, history, "22.1.0", "1.22.19"},
		{"last config value wins", []string{"NODE_VERSION=18.20.3", "NODE_VERSION=22.1.0"}, nil, "22.1.0", ""},
		{"newest history entry without config", nil, history, "20.11.1", "1.22.19"},
		{"partial config value is not replaced by an older one", []string{"NODE_VERSION=22"}, history, "", "1.22.19"},
		{"prerelease in history", nil, append(slices.Clone(history), v1.History{CreatedBy: "ENV NODE_VERSION=22.0.0-rc.1"}), "", "1.22.19"},
		{"partial history entry is not replaced by an older one", nil, append(slices.Clone(history), v1.History{CreatedBy: "ENV YARN_VERSION=4"}), "20.11.1", ""},
		{"neither", nil, nil, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := &trivyTypes.Report{}
			rep.Metadata.ImageConfig.Config.Env = tt.env
			rep.Metadata.ImageConfig.History = tt.history
			manifest := parseReportToManifest(t, rep, utils.PatchTypePatch)
			assert.Equal(t, tt.wantNode, manifest.Metadata.NodeVersion)
			assert.Equal(t, tt.wantYarn, manifest.Metadata.YarnVersion)
		})
	}
}

// Packages that share a name but not the ecosystem or the installed version have their
// own advisories, and get their own fixes.
func TestPackageInstancesStayApart(t *testing.T) {
	result := func(pkgType ftypes.LangType, installed, fixed, vulnID string) trivyTypes.Result {
		return trivyTypes.Result{
			Class: utils.LangPackages, Type: pkgType,
			Vulnerabilities: []trivyTypes.DetectedVulnerability{{
				VulnerabilityID: vulnID, PkgName: "shared", InstalledVersion: installed, FixedVersion: fixed,
			}},
		}
	}
	manifest := parseReportToManifest(t, &trivyTypes.Report{Results: []trivyTypes.Result{
		result(utils.NodePackages, "1.2.3", "1.2.4", "CVE-1"),
		result(utils.PythonPackages, "1.2.3", "1.2.9", "CVE-2"),
		result(utils.NodePackages, "2.0.0", "2.0.7", "CVE-3"),
	}}, utils.PatchTypePatch)
	got := map[string][4]string{}
	for i := range manifest.LangUpdates {
		u := &manifest.LangUpdates[i]
		got[u.VulnerabilityID] = [4]string{u.Type, u.InstalledVersion, u.FixedVersion, u.AdvisoryFixedVersions}
	}
	assert.Equal(t, map[string][4]string{
		"CVE-1": {utils.NodePackages, "1.2.3", "1.2.4", "1.2.4"},
		"CVE-2": {utils.PythonPackages, "1.2.3", "1.2.9", "1.2.9"},
		"CVE-3": {utils.NodePackages, "2.0.0", "2.0.7", "2.0.7"},
	}, got)
}

// An installed version without a fix matters to an update that could replace it, but it
// is no reason to patch.
func TestOtherInstalledVersionsWithoutFixAreKept(t *testing.T) {
	result := func(target string, pkgType ftypes.LangType, name, installed, fixed string) trivyTypes.Result {
		return trivyTypes.Result{
			Target: target, Class: utils.LangPackages, Type: pkgType,
			Vulnerabilities: []trivyTypes.DetectedVulnerability{
				{VulnerabilityID: "CVE-1", PkgName: name, InstalledVersion: installed, FixedVersion: fixed},
				{VulnerabilityID: "CVE-2", PkgName: name, InstalledVersion: installed, FixedVersion: fixed},
			},
		}
	}
	rows := func(results ...trivyTypes.Result) (got []string) {
		manifest := parseReportToManifest(t, &trivyTypes.Report{Results: results}, utils.PatchTypePatch)
		for i := range manifest.LangUpdates {
			u := &manifest.LangUpdates[i]
			got = append(got, strings.Join([]string{u.Name, u.InstalledVersion, u.FixedVersion, u.PkgPath}, " "))
		}
		require.Equal(t, 2*len(results), manifest.LibrarySummary.Total)
		return got
	}
	assert.ElementsMatch(t, []string{"my-lib 1.2.3 1.2.4 ", "my-lib 1.2.3 1.2.4 ", "My__Lib 2.0.0  "},
		rows(result("Python", utils.PythonPackages, "my-lib", "1.2.3", "1.2.4"), result("Python", utils.PythonPackages, "My__Lib", "2.0.0", "")))
	assert.Contains(t, rows(result("a", utils.DotNetPackages, "lib", "1.2.3", "1.2.4"), result("a", utils.DotNetPackages, "lib", "2.0.0", ""),
		result("b", utils.DotNetPackages, "lib", "2.0.0", "2.0.7")), "lib 2.0.0  a", "another place has a fix for the same version")
	assert.ElementsMatch(t, []string{"Lib 1.2.3 1.2.4 app/App.deps.json", "Lib 1.2.3 1.2.4 app/App.deps.json", "Lib 2.0.0  app/App.deps.json"},
		rows(result("app/App.deps.json", utils.DotNetPackages, "Lib", "1.2.3", "1.2.4"), result("app/App.deps.json", utils.DotNetPackages, "Lib", "2.0.0", "")))
	assert.Empty(t, rows(result("Python", utils.PythonPackages, "lib", "1.0.0", ""), result("Python", utils.PythonPackages, "lib", "2.0.0", "")), "no attempt without a fix")
	assert.Len(t, rows(result("Python", utils.PythonPackages, "lib", "1.0.0", "1.0.1"), result("Node.js", utils.NodePackages, "lib", "2.0.0", "")), 2, "another ecosystem")
}

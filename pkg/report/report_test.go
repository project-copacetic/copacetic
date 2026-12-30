package report

import (
	"fmt"
	"os"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTryParseScanReport tests the TryParseScanReport function with different scan report files.
func TestTryParseScanReport(t *testing.T) {
	// Define test cases with input file and expected output manifest and error
	testCases := []struct {
		file     string
		manifest *unversioned.UpdateManifest
		err      error
	}{
		{
			file: "testdata/trivy_valid.json",
			manifest: &unversioned.UpdateManifest{
				Metadata: unversioned.Metadata{
					OS: unversioned.OS{
						Type:    "alpine",
						Version: "3.14.0",
					},
					Config: unversioned.Config{
						Arch: "amd64",
					},
				},
				OSUpdates: []unversioned.UpdatePackage{
					{
						Name:             "apk-tools",
						VulnerabilityID:  "CVE-2021-36159",
						FixedVersion:     "2.12.6-r0",
						InstalledVersion: "2.12.5-r1",
						Type:             "alpine",
						Class:            "os-pkgs",
					},
				},
				LangUpdates: []unversioned.UpdatePackage{},
				OSSummary:   &unversioned.PatchSummary{Total: 1, Patched: 1, Skipped: 0},
			},
			err: nil,
		},
		{
			file:     "testdata/invalid.json",
			manifest: nil,
			err:      fmt.Errorf("testdata/invalid.json is not a supported scan report format"),
		},
	}

	// Loop over test cases and run TryParseScanReport function with each input file
	for _, tc := range testCases {
		t.Run(tc.file, func(t *testing.T) {
			manifest, err := TryParseScanReport(tc.file, "trivy", utils.PkgTypeOS, utils.PatchTypePatch)

			// Use testify package to assert that the output manifest and error match the expected ones
			assert.Equal(t, tc.manifest, manifest)
			assert.Equal(t, tc.err, err)
		})
	}
}

// TestErrorUnsupported tests the ErrorUnsupported error type.
func TestErrorUnsupported(t *testing.T) {
	originalErr := fmt.Errorf("original error message")
	errUnsupported := &ErrorUnsupported{err: originalErr}

	assert.Equal(t, "original error message", errUnsupported.Error())
	assert.Contains(t, errUnsupported.Error(), "original error message")
}

// TestConvertToUnversionedAPI tests the convertToUnversionedAPI function.
func TestConvertToUnversionedAPI(t *testing.T) {
	testCases := []struct {
		name          string
		scannerOutput []byte
		jsonMap       map[string]interface{}
		wantErr       bool
		errContains   string
	}{
		{
			name:          "valid v1alpha1 format",
			scannerOutput: []byte(`{"apiVersion":"v1alpha1","metadata":{"os":{"type":"alpine","version":"3.14.0"}},"updates":[]}`),
			jsonMap: map[string]interface{}{
				"apiVersion": "v1alpha1",
			},
			wantErr: false,
		},
		{
			name:          "unsupported apiVersion string",
			scannerOutput: []byte(`{"apiVersion":"v2"}`),
			jsonMap: map[string]interface{}{
				"apiVersion": "v2",
			},
			wantErr:     true,
			errContains: "unsupported apiVersion: v2",
		},
		{
			name:          "unsupported apiVersion type",
			scannerOutput: []byte(`{"apiVersion":123}`),
			jsonMap: map[string]interface{}{
				"apiVersion": 123,
			},
			wantErr:     true,
			errContains: "unsupported apiVersion type",
		},
		{
			name:          "missing apiVersion",
			scannerOutput: []byte(`{}`),
			jsonMap:       map[string]interface{}{},
			wantErr:       true,
			errContains:   "unsupported apiVersion type",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := convertToUnversionedAPI(tc.scannerOutput, tc.jsonMap)

			if tc.wantErr {
				assert.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
				// Check that error is of type ErrorUnsupported
				var errUnsupported *ErrorUnsupported
				assert.ErrorAs(t, err, &errUnsupported)
				assert.Nil(t, result)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
			}
		})
	}
}

// TestCustomParseScanReport tests customParseScanReport function.
func TestCustomParseScanReport(t *testing.T) {
	testCases := []struct {
		name        string
		file        string
		scanner     string
		wantErr     bool
		errContains string
	}{
		{
			name:        "native scanner with non-existent file",
			file:        "non-existent-file.json",
			scanner:     "native",
			wantErr:     true,
			errContains: "error reading file",
		},
		{
			name:        "custom scanner not found",
			file:        "testdata/trivy_valid.json",
			scanner:     "nonexistent",
			wantErr:     true,
			errContains: "error running scanner nonexistent",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := customParseScanReport(tc.file, tc.scanner)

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

// TestTryParseScanReportWithNativeScanner tests TryParseScanReport with native scanner.
func TestTryParseScanReportWithNativeScanner(t *testing.T) {
	// Create a valid v1alpha1 format test file content
	validV1Alpha1Content := `{
		"apiVersion": "v1alpha1",
		"metadata": {
			"os": {
				"type": "alpine",
				"version": "3.14.0"
			},
			"config": {
				"arch": "amd64"
			}
		},
		"updates": [
			{
				"name": "test-pkg",
				"installedVersion": "1.0.0",
				"fixedVersion": "1.0.1",
				"vulnerabilityID": "CVE-2023-0001"
			}
		]
	}`

	// Write test file
	tmpFile := "testdata/native_test.json"
	err := os.WriteFile(tmpFile, []byte(validV1Alpha1Content), 0o600)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}
	defer os.Remove(tmpFile)

	result, err := TryParseScanReport(tmpFile, "native", utils.PkgTypeOS, utils.PatchTypePatch)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, utils.OSTypeAlpine, result.Metadata.OS.Type)
	assert.Equal(t, "3.14.0", result.Metadata.OS.Version)
	assert.Len(t, result.OSUpdates, 1)
	assert.Equal(t, "test-pkg", result.OSUpdates[0].Name)
}

func TestValidScannerNamePattern(t *testing.T) {
	tests := []struct {
		name    string
		scanner string
		wantErr bool
	}{
		{"valid simple name", "grype", false},
		{"valid with hyphen", "my-scanner", false},
		{"valid with underscore", "my_scanner", false},
		{"valid with numbers", "scanner2", false},
		{"invalid semicolon injection", "foo;curl evil.com", true},
		{"invalid pipe injection", "foo|sh", true},
		{"invalid path traversal", "../../bin/sh", true},
		{"invalid space", "foo bar", true},
		{"invalid backtick", "foo`id`", true},
		{"invalid dollar", "foo$(id)", true},
		{"empty string", "", true},
		{"starts with hyphen", "-badname", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := customParseScanReport("testdata/trivy_valid.json", tt.scanner)
			if tt.wantErr {
				assert.Error(t, err)
				if !validScannerNamePattern.MatchString(tt.scanner) {
					assert.Contains(t, err.Error(), "invalid scanner name")
				}
			} else if err != nil {
				// Valid scanner names pass validation but fail on exec (binary not found).
				// Assert they are NOT rejected by validation.
				assert.NotContains(t, err.Error(), "invalid scanner name")
			}
		})
	}
}

// writeV1alpha2Report writes a native v1alpha2 report with the given OS and language updates.
func writeV1alpha2Report(t *testing.T, osUpdates, langUpdates string) string {
	t.Helper()
	content := fmt.Sprintf(`{
		"apiVersion": "v1alpha2",
		"metadata": {"os": {"type": "debian", "version": "12"}, "config": {"arch": "amd64"}},
		"osupdates": [%s],
		"langupdates": [%s]
	}`, osUpdates, langUpdates)
	file := t.TempDir() + "/report.json"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}
	return file
}

// TestTryParseScanReportPluginPkgTypes checks that plugin reports honor pkg-types like Trivy reports do.
func TestTryParseScanReportPluginPkgTypes(t *testing.T) {
	file := writeV1alpha2Report(t,
		`{"name": "openssl", "installedVersion": "3.0.1", "fixedVersion": "3.0.2", "vulnerabilityID": "CVE-2024-0001", "type": "debian", "class": "os-pkgs"}`,
		`{"name": "requests", "installedVersion": "2.31.0", "fixedVersion": "2.31.1", "vulnerabilityID": "CVE-2024-0002", "type": "python-pkg", "class": "lang-pkgs"}`)

	tests := []struct {
		pkgTypes string
		wantOS   int
		wantLang int
	}{
		{utils.PkgTypeOS, 1, 0},
		{utils.PkgTypeLibrary, 0, 1},
		{utils.PkgTypeOS + "," + utils.PkgTypeLibrary, 1, 1},
	}
	for _, tc := range tests {
		t.Run(tc.pkgTypes, func(t *testing.T) {
			manifest, err := TryParseScanReport(file, "native", tc.pkgTypes, utils.PatchTypePatch)
			assert.NoError(t, err)
			assert.Len(t, manifest.OSUpdates, tc.wantOS)
			assert.Len(t, manifest.LangUpdates, tc.wantLang)
			if tc.wantLang > 0 {
				require.Equal(t, utils.PatchTypePatch, manifest.LibraryPatchLevel)
			}
		})
	}
}

// TestTryParseScanReportPluginLibraryPatchLevel checks how plugin library updates get their fixed version.
func TestTryParseScanReportPluginLibraryPatchLevel(t *testing.T) {
	row := func(name, fixed, vuln string) string {
		return fmt.Sprintf(`{"name": %q, "installedVersion": "2.31.0", "fixedVersion": %q, "vulnerabilityID": %q, "type": "python-pkg", "class": "lang-pkgs"}`,
			name, fixed, vuln)
	}
	tests := []struct {
		name      string
		rows      string
		level     string
		wantFixed []string // per row, in report order
	}{
		{"split fixes for one advisory credit both rows", row("requests", "2.31.1", "CVE-1") + "," + row("requests", "3.0.0", "CVE-1"), utils.PatchTypeMajor, []string{"2.31.1", "2.31.1"}},
		{"unset level preserves separate plugin pins for the same advisory", row("requests", "2.32.0", "CVE-1") + "," + row("requests", "3.0.0", "CVE-1"), "", []string{"2.32.0", "3.0.0"}},
		{"flag unset keeps the plugin's minor bump", row("requests", "2.32.0", "CVE-1"), "", []string{"2.32.0"}},
		{"flag unset picks a patch from several candidates", row("requests", "2.31.1, 2.32.0", "CVE-1"), "", []string{"2.31.1"}},
		{"explicit patch skips a minor-only fix", row("requests", "2.32.0", "CVE-1"), utils.PatchTypePatch, []string{""}},
		{
			"explicit patch only credits advisories satisfied by selected patch version",
			row("requests", "2.31.1", "CVE-1") + "," + row("requests", "2.32.0", "CVE-2"), utils.PatchTypePatch,
			[]string{"2.31.1", ""},
		},
		{
			"explicit minor groups rows of one package",
			row("requests", "2.32.0", "CVE-1") + "," + row("requests", "2.33.0", "CVE-2"), utils.PatchTypeMinor,
			[]string{"2.33.0", "2.33.0"},
		},
		{
			"explicit major chooses highest version when all advisories are single linear fixes",
			row("requests", "2.31.1", "CVE-1") + "," + row("requests", "3.0.0", "CVE-2"), utils.PatchTypeMajor,
			[]string{"3.0.0", "3.0.0"},
		},
		{
			"explicit major credits both rows when 2.x advisory also lists a 3.x fix",
			row("requests", "2.31.1, 3.0.0", "CVE-1") + "," + row("requests", "3.0.0", "CVE-2"), utils.PatchTypeMajor,
			[]string{"3.0.0", "3.0.0"},
		},
		{
			"packages are not grouped together",
			row("requests", "2.31.1", "CVE-1") + "," + row("urllib3", "2.32.0", "CVE-2"), utils.PatchTypeMinor,
			[]string{"2.31.1", "2.32.0"},
		},
		{
			"a row without a fix stays unfixed",
			row("requests", "2.31.1", "CVE-1") + "," + row("requests", "", "CVE-2"), utils.PatchTypePatch,
			[]string{"2.31.1", ""},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file := writeV1alpha2Report(t, "", tc.rows)
			manifest, err := TryParseScanReport(file, "native", utils.PkgTypeLibrary, tc.level)
			assert.NoError(t, err)
			var got []string
			for _, u := range manifest.LangUpdates {
				got = append(got, u.FixedVersion)
			}
			assert.Equal(t, tc.wantFixed, got)
		})
	}
}

// TestTryParseScanReportTrivyDefaultsToPatch checks that Trivy reports still use the "patch" level
// when --library-patch-level isn't set (an empty level).
func TestTryParseScanReportTrivyDefaultsToPatch(t *testing.T) {
	file := "testdata/pkg_types_test.json"
	parse := func(level string) []unversioned.UpdatePackage {
		manifest, err := TryParseScanReport(file, "trivy", utils.PkgTypeLibrary, level)
		require.NoError(t, err)
		if level == "" {
			require.Equal(t, utils.PatchTypePatch, manifest.LibraryPatchLevel)
		} else {
			require.Equal(t, level, manifest.LibraryPatchLevel)
		}
		return manifest.LangUpdates
	}

	unset := parse("")
	assert.Equal(t, parse(utils.PatchTypePatch), unset)
	// The fixture's only fix is a minor bump, so the levels disagree and the check above means something.
	assert.NotEqual(t, parse(utils.PatchTypeMajor), unset)
}

func TestPluginAdvisoryAlternativesForVEX(t *testing.T) {
	rows := []unversioned.UpdatePackage{
		{Name: "requests", InstalledVersion: "2.31.0", FixedVersion: "2.31.1", VulnerabilityID: "CVE-1"},
		{Name: "requests", InstalledVersion: "2.31.0", FixedVersion: "3.0.0", VulnerabilityID: "CVE-1"},
	}
	applyLibraryPatchLevel(rows, utils.PatchTypeMajor, "")
	for _, u := range rows {
		assert.Equal(t, "2.31.1, 3.0.0", u.AdvisoryFixedVersions)
		assert.True(t, AdvisorySatisfiedByVersion(u.AdvisoryFixedVersions, u.FixedVersion))
	}
}

func TestPluginToolchainPolicy(t *testing.T) {
	rows := unversioned.LangUpdatePackages{{Type: utils.GoBinary, Name: "stdlib", InstalledVersion: "v1.23.0", FixedVersion: "v1.24.1, v1.25.2"}}
	applyLibraryPatchLevel(rows, utils.PatchTypePatch, utils.PatchTypeMinor)
	require.Equal(t, "v1.24.1", rows[0].FixedVersion)
	require.Equal(t, "v1.24.1, v1.25.2", rows[0].AdvisoryFixedVersions)
}

package pkgmgr

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/stretchr/testify/mock"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRpmDBTypeString tests the String method of rpmDBType.
func TestRpmDBTypeString(t *testing.T) {
	// Define test cases with input rpmDBType and expected output string
	testCases := []struct {
		rpmDBType rpmDBType
		str       string
	}{
		{
			rpmDBType: RPMDBNone,
			str:       "RPMDBNone",
		},
		{
			rpmDBType: RPMDBBerkley,
			str:       "RPMDBBerkley",
		},
		{
			rpmDBType: RPMDBNative,
			str:       "RPMDBNative",
		},
		{
			rpmDBType: RPMDBSqlLite,
			str:       "RPMDBSqlLite",
		},
		{
			rpmDBType: RPMDBManifests,
			str:       "RPMDBManifests",
		},
		{
			rpmDBType: RPMDBMixed,
			str:       "RPMDBMixed",
		},
		{
			rpmDBType: 99,
			str:       "Undefined rpmDBType",
		},
	}

	// Loop over test cases and run String method with each input rpmDbtype
	for _, tc := range testCases {
		t.Run(tc.str, func(t *testing.T) {
			str := tc.rpmDBType.String()
			// Use testify package to assert that the output string matches the expected one
			assert.Equal(t, tc.str, str)
		})
	}
}

func TestIsLessThanRPMVersion(t *testing.T) {
	type args struct {
		v1 string
		v2 string
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{"less than with suffix", args{"1.0-r0", "1.0-r1"}, true},
		{"equal with suffix", args{"1.0-r0", "1.0-r0"}, false},
		{"greater than with suffix", args{"1.0-r2", "1.0-r1"}, false},
		{"equal without suffix", args{"2.0", "2.0"}, false},
		{"snapshot follows base", args{"1.0", "1.0^20260101"}, true},
		{"snapshot precedes next release", args{"1.0^20260101", "1.0.1"}, true},
		{"release follows snapshot", args{"1.0.1", "1.0^20260101"}, false},
		{"snapshot revisions", args{"0^20250110git2dd8134-6.fc45", "0^20250110git2dd8134-7.fc45"}, true},
		{"snapshot equality", args{"1.0^git1", "1.0^git1"}, false},
		{"prerelease precedes snapshot", args{"1.0~rc1", "1.0^git1"}, true},
		{"caret in release", args{"1.0-1^git1", "1.0-1.1"}, true},
		{"epoch takes precedence", args{"2:1.0^git1", "1:2.0"}, false},
		{"greater than without suffix", args{"3.0", "2.0"}, false},
		{"less than mixed suffixes", args{"1a_rc4_p5_b7-6-x86_64", "3a_rc4_p5_b7-6-x86_64"}, true},
		{"equal mixed suffixes", args{"3a_rc4_p5_b7-6-x86_64", "3a_rc4_p5_b7-6-x86_64"}, false},
		{"greater than mixed suffixes", args{"5a_rc4_p5_b7-6-x86_64", "3a_rc4_p5_b7-6-x86_64"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLessThanRPMVersion(tt.args.v1, tt.args.v2); got != tt.want {
				t.Errorf("isLessThanRPMVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestGetRPMImageName tests the getRPMImageName function with different manifest inputs.
func TestGetRPMImageName(t *testing.T) {
	testCases := []struct {
		name      string // Adding name for better test identification
		manifest  *unversioned.UpdateManifest
		osType    string
		osVersion string
		image     string
	}{
		{
			name: "CBL-Mariner 2.0",
			manifest: &unversioned.UpdateManifest{
				Metadata: unversioned.Metadata{
					OS: unversioned.OS{
						Type:    "cbl-mariner",
						Version: "2.0.0",
					},
				},
			},
			osType:    "cbl-mariner",
			osVersion: "2.0.0",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:2.0",
		},
		{
			name: "CBL-Mariner 1.5",
			manifest: &unversioned.UpdateManifest{
				Metadata: unversioned.Metadata{
					OS: unversioned.OS{
						Type:    "cbl-mariner",
						Version: "1.5",
					},
				},
			},
			osType:    "cbl-mariner",
			osVersion: "1.5",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:1.5",
		},
		{
			name: "CBL-Mariner 3 (default minor version)",
			manifest: &unversioned.UpdateManifest{
				Metadata: unversioned.Metadata{
					OS: unversioned.OS{
						Type:    "cbl-mariner",
						Version: "3",
					},
				},
			},
			osType:    "cbl-mariner",
			osVersion: "3",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:3.0",
		},
		{
			name: "Azure Linux 3.0",
			manifest: &unversioned.UpdateManifest{
				Metadata: unversioned.Metadata{
					OS: unversioned.OS{
						Type:    "azurelinux",
						Version: "3.0",
					},
				},
			},
			osType:    "azurelinux",
			osVersion: "3.0",
			image:     "ghcr.io/project-copacetic/copacetic/azurelinux/base/core:3.0",
		},
		{
			name:      "Azure Linux 3.0 without update manifest",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "azurelinux",
			osVersion: "3.0",
			image:     "ghcr.io/project-copacetic/copacetic/azurelinux/base/core:3.0",
		},
		{
			name:      "Azure Linux future version",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "azurelinux",
			osVersion: "999.0",
			image:     "ghcr.io/project-copacetic/copacetic/azurelinux/base/core:999.0",
		},
		{
			name:      "RedHat (defaults to Azure Linux)",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "redhat",
			osVersion: "8.4",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:2.0", // uses default CBL-Mariner image
		},
		{
			name:      "Fedora 45",
			manifest:  &unversioned.UpdateManifest{},
			osType:    utils.OSTypeFedora,
			osVersion: "45",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:2.0",
		},
		{
			name:      "SUSE (SLES and BCI)",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "sles",
			osVersion: "15.7",
			image:     "ghcr.io/project-copacetic/copacetic/bci/bci-base:15.7",
		},
		{
			name:      "SUSE SLES 16 (BCI)",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "sles",
			osVersion: "16.0",
			image:     "ghcr.io/project-copacetic/copacetic/bci/bci-base:16.0",
		},
		{
			name:      "openSUSE Leap",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "opensuse-leap",
			osVersion: "latest",
			image:     "ghcr.io/project-copacetic/copacetic/opensuse/leap:latest",
		},
		{
			name:      "openSUSE Tumbleweed",
			manifest:  &unversioned.UpdateManifest{},
			osType:    "opensuse-tumbleweed",
			osVersion: "latest",
			image:     "ghcr.io/project-copacetic/copacetic/opensuse/tumbleweed:latest",
		},
		{
			name:      "Nil manifest",
			manifest:  nil,
			osType:    "",
			osVersion: "",
			image:     "ghcr.io/project-copacetic/copacetic/cbl-mariner/base/core:2.0", // uses default CBL-Mariner image
		},
	}

	// Loop over test cases and run getRPMImageName function with each input
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			image := getRPMImageName(tc.manifest, tc.osType, tc.osVersion, true)
			assert.Equal(t, tc.image, image)
		})
	}
}

// TestParseRPMTools tests the parseRPMTools function with a sample file.
func TestParseRPMTools(t *testing.T) {
	// Create a temporary file with some sample data
	var tmpfile bytes.Buffer

	tmpfile.WriteString("tool1:/path/to/tool1\n")
	tmpfile.WriteString("tool2:notfound\n")
	tmpfile.WriteString("tool3:/path/to/tool3\n")

	// Call the parseRPMTools function with the temporary file name
	rpmTools, err := parseRPMTools(tmpfile.Bytes())
	if err != nil {
		t.Errorf("parseRPMTools failed: %v", err)
	}

	// Check if the returned map matches the expected values
	expected := rpmToolPaths{
		"tool1": "/path/to/tool1",
		"tool3": "/path/to/tool3",
	}
	for k, v := range expected {
		if rpmTools[k] != v {
			t.Errorf("expected %s to be %s but got %s", k, v, rpmTools[k])
		}
	}
}

// TestGetRPMDBType tests the getRPMDBType function with different input directories.
func TestGetRPMDBType(t *testing.T) {
	// Define some test cases with expected output
	testCases := []struct {
		name     string
		input    []byte
		expected rpmDBType
	}{
		{"empty dir", []byte{}, RPMDBNone},
		{"dir with berkeley db", []byte(fmt.Sprintf("%s\n", rpmBDB)), RPMDBBerkley},
		{"dir with mixed db", []byte(fmt.Sprintf("%s\n%s\n", rpmBDB, rpmNDB)), RPMDBMixed},
		{"dir with manifests", []byte(fmt.Sprintf("%s\n%s\n", rpmManifest1, rpmManifest2)), RPMDBManifests},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := getRPMDBType(tc.input)
			if output != tc.expected {
				t.Errorf("expected %v but got %v", tc.expected, output)
			}
		})
	}
}

//go:embed testdata/rpm_valid.txt
var rpmValidManifest []byte

func TestRpmReadResultsManifest(t *testing.T) {
	// Test cases
	tests := []struct {
		name    string
		input   []byte
		want    []string
		wantErr bool
	}{
		{
			name:    "valid path",
			input:   rpmValidManifest,
			want:    []string{"openssl	2.1.1k-21.cm2	x86_64", "openssl-libs	2.1.1k-21.cm2	x86_64"},
			wantErr: false,
		},
		{
			name:    "invalid path",
			input:   nonExistingManifest,
			want:    nil,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rpmReadResultsManifest(tc.input)
			if (err != nil) != tc.wantErr {
				t.Errorf("rpmReadResultsManifest(%v) error = %v, wantErr %v", tc.input, err, tc.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("rpmReadResultsManifest(%v) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestValidateRPMPackageVersions(t *testing.T) {
	rpmComparer := VersionComparer{isValidRPMVersion, isLessThanRPMVersion}

	testCases := []struct {
		name            string
		updates         unversioned.UpdatePackages
		cmp             VersionComparer
		resultsBytes    []byte
		ignoreErrors    bool
		expectedError   string
		expectedErrPkgs []string
	}{
		{
			name: "successful validation",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "1.1.1k-21.cm2"},
				{Name: "openssl-libs", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:          rpmComparer,
			resultsBytes: rpmValidManifest,
			ignoreErrors: false,
		},
		{
			name: "downloaded package version lower than required",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "3.1.1k-21.cm2"},
				{Name: "openssl-libs", FixedVersion: "3.1.1k-21.cm2"},
			},
			cmp:          rpmComparer,
			resultsBytes: rpmValidManifest,
			ignoreErrors: false,
			expectedError: `2 errors occurred:
	* downloaded package openssl version 2.1.1k-21.cm2 lower than required 3.1.1k-21.cm2 for update
	* downloaded package openssl-libs version 2.1.1k-21.cm2 lower than required 3.1.1k-21.cm2 for update`,
			expectedErrPkgs: []string{"openssl", "openssl-libs"},
		},
		{
			name: "downloaded package version lower than required with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "3.1.1k-21.cm2"},
				{Name: "openssl-libs", FixedVersion: "3.1.1k-21.cm2"},
			},
			cmp:          rpmComparer,
			resultsBytes: rpmValidManifest,
			ignoreErrors: true,
		},
		{
			name:         "caret version meets requested snapshot",
			updates:      unversioned.UpdatePackages{{Name: "caliper", FixedVersion: "0^20260703git5fa5c15-3.fc45"}},
			cmp:          rpmComparer,
			resultsBytes: []byte("caliper\t0^20260703git5fa5c15-4.fc45\tx86_64\n"),
		},
		{
			name:         "caret version meets ordinary lower bound",
			updates:      unversioned.UpdatePackages{{Name: "caliper", FixedVersion: "0"}},
			cmp:          rpmComparer,
			resultsBytes: []byte("caliper\t0^20260703git5fa5c15-4.fc45\tx86_64\n"),
		},
		{
			name:            "snapshot does not meet next release",
			updates:         unversioned.UpdatePackages{{Name: "caliper", FixedVersion: "1.0.1"}},
			cmp:             rpmComparer,
			resultsBytes:    []byte("caliper\t1.0^20260101\tx86_64\n"),
			expectedError:   "downloaded package caliper version 1.0^20260101 lower than required 1.0.1 for update",
			expectedErrPkgs: []string{"caliper"},
		},
		{
			name: "unexpected number of installed packages",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:           rpmComparer,
			resultsBytes:  rpmValidManifest,
			expectedError: `expected 1 updates, installed 2`,
		},
		{
			name: "result missing architecture",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte("openssl\t2.1.1k-21.cm2\n"),
			expectedError:   `unexpected result manifest entry "openssl\t2.1.1k-21.cm2" for package openssl: missing architecture`,
			expectedErrPkgs: []string{"openssl"},
		},
		{
			name: "installed package missing from results",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", InstalledVersion: "1.1.1k-20.cm2", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte(""),
			expectedError:   "installed package openssl was not present in the patch result",
			expectedErrPkgs: []string{"openssl"},
		},
		{
			name: "installed package missing while a later package validates",
			updates: unversioned.UpdatePackages{
				{Name: "curl", InstalledVersion: "7.76.0-1.cm2", FixedVersion: "7.76.1-1.cm2"},
				{Name: "openssl", InstalledVersion: "1.1.1k-20.cm2", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte("openssl\t1.1.1k-21.cm2\tx86_64\n"),
			expectedError:   "installed package curl was not present in the patch result",
			expectedErrPkgs: []string{"curl"},
		},
		{
			name: "installed package missing from results with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", InstalledVersion: "1.1.1k-20.cm2", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte(""),
			ignoreErrors:    true,
			expectedErrPkgs: []string{"openssl"},
		},
		{
			name: "package the scanner never saw installed may be absent",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:          rpmComparer,
			resultsBytes: []byte(""),
		},
		{
			name: "every architecture meets the fixed version",
			updates: unversioned.UpdatePackages{
				{Name: "glibc", InstalledVersion: "2.34-1.el9", FixedVersion: "2.34-2.el9"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte("glibc\t(none):2.34-2.el9\ti686\nglibc\t(none):2.34-2.el9\tx86_64\n"),
			expectedErrPkgs: []string(nil),
		},
		{
			name: "one architecture is still below the fixed version",
			updates: unversioned.UpdatePackages{
				{Name: "glibc", InstalledVersion: "2.34-1.el9", FixedVersion: "2.34-2.el9"},
				{Name: "openssl", InstalledVersion: "3.0-1.el9", FixedVersion: "3.0-2.el9"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte("glibc\t(none):2.34-2.el9\ti686\nglibc\t(none):2.34-1.el9\tx86_64\nopenssl\t1:3.0-2.el9\tx86_64\n"),
			expectedError:   "downloaded package glibc version 2.34-1.el9 lower than required 2.34-2.el9 for update",
			expectedErrPkgs: []string{"glibc"},
		},
		{
			name: "several architectures do not affect later packages",
			updates: unversioned.UpdatePackages{
				{Name: "glibc", InstalledVersion: "2.34-1.el9", FixedVersion: "2.34-2.el9"},
				{Name: "openssl", InstalledVersion: "3.0-1.el9", FixedVersion: "3.0-2.el9"},
				{Name: "zlib", InstalledVersion: "1.2-1.el9", FixedVersion: "1.2-2.el9"},
			},
			cmp:             rpmComparer,
			resultsBytes:    []byte("glibc\t(none):2.34-2.el9\ti686\nglibc\t(none):2.34-2.el9\tx86_64\nopenssl\t1:3.0-2.el9\tx86_64\n"),
			ignoreErrors:    true,
			expectedErrPkgs: []string{"zlib"},
		},
		{
			name: "already current package needs no archive despite an epoch",
			updates: unversioned.UpdatePackages{
				{Name: "openssl", InstalledVersion: "1:1.1.1k-21.cm2", FixedVersion: "1.1.1k-21.cm2"},
			},
			cmp:          rpmComparer,
			resultsBytes: []byte(""),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			errorPkgs, err := validateRPMPackageVersions(tc.updates, tc.cmp, tc.resultsBytes, tc.ignoreErrors)
			if tc.expectedError != "" {
				if err == nil {
					t.Errorf("expected error %v, got nil", tc.expectedError)
				} else if !strings.Contains(err.Error(), tc.expectedError) {
					t.Errorf("expected error %v, got %v", tc.expectedError, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			}

			if tc.expectedErrPkgs != nil {
				if !reflect.DeepEqual(tc.expectedErrPkgs, errorPkgs) {
					t.Errorf("expected error packages %v, got %v", tc.expectedErrPkgs, errorPkgs)
				}
			}
		})
	}
}

func Test_rpmManager_GetPackageType(t *testing.T) {
	type fields struct {
		config         *buildkit.Config
		workingFolder  string
		rpmTools       rpmToolPaths
		isDistroless   bool
		isMissingTools bool
	}
	tests := []struct {
		name   string
		fields fields
		want   string
	}{
		{
			name: "rpm manager",
			fields: fields{
				config:        &buildkit.Config{},
				workingFolder: utils.DefaultTempWorkingFolder,
				rpmTools:      rpmToolPaths{},
				isDistroless:  false,
			},
			want: "rpm",
		},
		{
			name: "rpm manager with missing tools",
			fields: fields{
				config:         &buildkit.Config{},
				workingFolder:  utils.DefaultTempWorkingFolder,
				rpmTools:       rpmToolPaths{},
				isDistroless:   false,
				isMissingTools: true,
			},
			want: "rpm",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rm := &rpmManager{
				config:         tt.fields.config,
				workingFolder:  tt.fields.workingFolder,
				rpmTools:       tt.fields.rpmTools,
				isDistroless:   tt.fields.isDistroless,
				isMissingTools: tt.fields.isMissingTools,
			}
			if got := rm.GetPackageType(); got != tt.want {
				t.Errorf("rpmManager.GetPackageType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsValidVersion(t *testing.T) {
	tests := []struct {
		testName    string
		pkgVersion  string
		expectedErr string
	}{
		{
			testName:    "Valid version, numbers and dot",
			pkgVersion:  "1.2.3.4",
			expectedErr: "",
		},
		{
			testName:    "Valid version, with hyphen",
			pkgVersion:  "1.2.3-beta",
			expectedErr: "",
		},
		{
			testName:    "Valid version, with underscore",
			pkgVersion:  "2_0_0",
			expectedErr: "",
		},
		{
			testName:    "Valid version, with tilde",
			pkgVersion:  "3.0.1~rc1",
			expectedErr: "",
		},
		{
			testName:   "Valid version, with caret",
			pkgVersion: "0^20250110git2dd8134-7.fc45",
		},
		{
			testName:    "Valid version, with colon",
			pkgVersion:  "2:9.0.1314-1.amzn2.0.1",
			expectedErr: "",
		},
		{
			testName:    "Invalid version, empty",
			expectedErr: "upstream_version is empty",
		},
		{
			testName:    "Invalid version, starts with letter",
			pkgVersion:  "a1.2.3",
			expectedErr: "upstream_version must start with digit",
		},
		{
			testName:    "Invalid version, has spaces",
			pkgVersion:  "1.2.3 with fix",
			expectedErr: "upstream_version 1.2.3 with fix includes invalid character ' '",
		},
		{
			testName:    "Invalid version, has special character",
			pkgVersion:  "1.2.3@",
			expectedErr: "upstream_version 1.2.3@ includes invalid character '@'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.testName, func(t *testing.T) {
			err := isValidVersion(tt.pkgVersion)
			if (err != nil && err.Error() != tt.expectedErr) || (err == nil && tt.expectedErr != "") {
				t.Errorf("isValidPackage(%q) error = %v, want %v", tt.pkgVersion, err, tt.expectedErr)
			}
		})
	}
}

func TestParseManifestFile(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected map[string]string
		wantErr  bool
	}{
		{
			name:  "Valid input",
			input: "package1\t1.0.0.cm2\npackage2\t2.3.4.cm2\n",
			expected: map[string]string{
				"package1": "1.0.0.cm2",
				"package2": "2.3.4.cm2",
			},
			wantErr: false,
		},
		{
			name:     "Empty input",
			input:    "",
			expected: nil,
			wantErr:  true,
		},
		{
			name:     "Input with extra newline",
			input:    "package1\t1.0.0.cm2\npackage2\t2.3.4.cm2\n\n",
			expected: nil,
			wantErr:  true,
		},
		{
			name:     "Invalid format - missing version",
			input:    "package1\t1.0.0.cm2\npackage2\n",
			expected: nil,
			wantErr:  true,
		},
		{
			name:     "Several architectures",
			input:    "glibc\t2.38-1\t1\t1\tv\t(none)\t1\tx86_64\nglibc\t2.38-1\t1\t1\tv\t(none)\t1\ti686\n",
			expected: nil,
			wantErr:  true,
		},
		{
			name:     "Epochs",
			input:    "zlib\t1.3-1\t1\t1\tv\t(none)\t1\tx86_64\t0\tz.src.rpm\nca\t3.0-2\t1\t1\tv\t(none)\t1\tnoarch\t1\tc.src.rpm\n",
			expected: map[string]string{"zlib": "1.3-1", "ca": "1:3.0-2"},
		},
		{
			name:     "Several instances of one architecture",
			input:    "gpg-pubkey\t1-1\t1\t1\tv\t(none)\t0\t(none)\ngpg-pubkey\t2-1\t1\t1\tv\t(none)\t0\t(none)\n",
			expected: map[string]string{"gpg-pubkey": "2-1"},
		},
		{
			name:  "Input with extra tabs",
			input: "package1\t1.0.0.cm2\textra\npackage2\t2.3.4.cm2\n",
			expected: map[string]string{
				"package1": "1.0.0.cm2",
				"package2": "2.3.4.cm2",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseManifestFile(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseManifestFile() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("parseManifestFile() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func Test_installUpdates_RPM(t *testing.T) {
	const updatesMarker = "/updates.txt"
	tests := []struct {
		name                  string
		updates               unversioned.UpdatePackages
		ignoreErrors          bool
		mockSetup             func(reference *mocks.MockReference)
		rpmTools              rpmToolPaths
		expectedResult        []byte
		expectNoUpdates       bool
		expectedErrorContains string
	}{
		{
			name: "DNF update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)
			},
			rpmTools: rpmToolPaths{
				"dnf": "/usr/bin/dnf",
			},
			expectedResult: nil,
		},
		{
			name: "DNF update all packages missing updates marker",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.MatchedBy(func(req gwclient.ReadRequest) bool {
					return req.Filename == updatesMarker
				})).Return([]byte(nil), fmt.Errorf("failed to stat /updates.txt: no such file or directory"))
			},
			rpmTools: rpmToolPaths{
				"dnf": "/usr/bin/dnf",
			},
			expectNoUpdates: true,
		},
		{
			name: "DNF update all packages unrelated marker read failure",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.MatchedBy(func(req gwclient.ReadRequest) bool {
					return req.Filename == updatesMarker
				})).Return([]byte(nil), fmt.Errorf("repository not found"))
			},
			rpmTools: rpmToolPaths{
				"dnf": "/usr/bin/dnf",
			},
			expectedErrorContains: "failed while checking for available rpm updates: repository not found",
		},
		{
			name: "YUM update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)
			},
			rpmTools: rpmToolPaths{
				"yum": "/usr/bin/yum",
				"rpm": "/usr/bin/rpm",
			},
			expectedResult: nil,
		},
		{
			name: "MicroDNF update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)
			},
			rpmTools: rpmToolPaths{
				"microdnf": "/usr/bin/microdnf",
				"rpm":      "/usr/bin/rpm",
			},
			ignoreErrors:   false,
			expectedResult: nil,
		},
		{
			name: "Update specific packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1-1.0.1\npackage2-2.0.2\n"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.0.1"},
				{Name: "package2", FixedVersion: "2.0.1"},
			},
			rpmTools: rpmToolPaths{
				"dnf": "/usr/bin/dnf",
			},
			ignoreErrors:   false,
			expectedResult: []byte("package1-1.0.1\npackage2-2.0.2\n"),
		},
		{
			name:                  "No package manager available",
			rpmTools:              rpmToolPaths{},
			expectedErrorContains: "unexpected: no package manager tools were found for patching",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := new(mocks.MockGWClient)
			mockRef := new(mocks.MockReference)

			mockResult := &gwclient.Result{}
			mockResult.SetRef(mockRef)

			if tt.mockSetup != nil {
				mockClient.On("Solve", mock.Anything, mock.Anything).Return(mockResult, nil)
			}

			if tt.mockSetup != nil {
				tt.mockSetup(mockRef)
			}

			rm := &rpmManager{
				config: &buildkit.Config{
					Client:     mockClient,
					ImageState: llb.Scratch(),
				},
				rpmTools: tt.rpmTools,
			}

			updatedState, resultBytes, err := rm.installUpdates(context.TODO(), tt.updates, tt.ignoreErrors)

			switch {
			case tt.expectNoUpdates:
				assert.ErrorIs(t, err, types.ErrNoUpdatesFound)
				assert.Nil(t, updatedState)
				assert.Nil(t, resultBytes)
			case tt.expectedErrorContains != "":
				assert.Error(t, err)
				if err != nil {
					assert.Contains(t, err.Error(), tt.expectedErrorContains)
				}
				assert.False(t, errors.Is(err, types.ErrNoUpdatesFound))
				assert.Nil(t, updatedState)
				assert.Nil(t, resultBytes)
			default:
				assert.NoError(t, err)
				assert.NotNil(t, updatedState)
				assert.Equal(t, tt.expectedResult, resultBytes)
			}

			mockClient.AssertExpectations(t)
			mockRef.AssertExpectations(t)
		})
	}
}

func Test_unpackAndMergeUpdates_RPM(t *testing.T) {
	// Due to the generateToolInstallCmd function, we need to pass in a package manager as well
	// Without a package manager passed in, these tests all fail
	tests := []struct {
		name           string
		updates        unversioned.UpdatePackages
		mockSetup      func(reference *mocks.MockReference)
		toolImage      string
		ignoreErrors   bool
		expectedError  bool
		expectedResult []byte
	}{
		{
			name: "Successful update with specific packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\ntdnf"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.2.3"},
				{Name: "package2", FixedVersion: "2.3.4"},
			},
			toolImage:      "test-tool-image:latest",
			ignoreErrors:   false,
			expectedError:  false,
			expectedResult: []byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\ntdnf"),
		},
		{
			name: "Successful update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("tdnf"), nil)
			},
			updates:        nil,
			toolImage:      "test-tool-image:latest",
			ignoreErrors:   false,
			expectedResult: []byte("tdnf"),
			expectedError:  false,
		},
		{
			name: "Ignore errors during update",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.0.1\ntdnf"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "2.0.0"},
			},
			toolImage:      "test-tool-image:latest",
			ignoreErrors:   true,
			expectedError:  false,
			expectedResult: []byte("package1\t1.0.1\ntdnf"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := new(mocks.MockGWClient)
			mockRef := new(mocks.MockReference)

			mockResult := &gwclient.Result{}
			mockResult.SetRef(mockRef)

			mockClient.On("Solve", mock.Anything, mock.Anything).Return(mockResult, nil)

			if tt.mockSetup != nil {
				tt.mockSetup(mockRef)
			}

			rm := &rpmManager{
				config: &buildkit.Config{
					Client:     mockClient,
					ImageState: llb.Scratch(),
				},
			}

			// Create a test platform
			testPlatform := &ocispecs.Platform{
				OS:           "linux",
				Architecture: "amd64",
			}

			result, resultBytes, err := rm.unpackAndMergeUpdates(context.TODO(), tt.updates, tt.toolImage, testPlatform, tt.ignoreErrors)

			// Assert
			if tt.expectedError {
				assert.Error(t, err)
				assert.Nil(t, result)
				assert.Nil(t, resultBytes)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
				assert.Equal(t, tt.expectedResult, resultBytes)
			}

			mockClient.AssertExpectations(t)
			mockRef.AssertExpectations(t)
		})
	}
}

func Test_zypperChrootInstallUpdates(t *testing.T) {
	tests := []struct {
		name           string
		updates        unversioned.UpdatePackages
		mockSetup      func(reference *mocks.MockReference)
		toolImage      string
		ignoreErrors   bool
		expectedError  bool
		expectedResult []byte
	}{
		{
			name: "zypper - Successful update with specific packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\n"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.2.3"},
				{Name: "package2", FixedVersion: "2.3.4"},
			},
			toolImage:      "test-tool-image:latest",
			ignoreErrors:   false,
			expectedError:  false,
			expectedResult: []byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\n"),
		},
		{
			name: "zypper - Successful update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)
			},
			updates:        nil,
			toolImage:      "test-tool-image:latest",
			ignoreErrors:   false,
			expectedResult: []byte(""),
			expectedError:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := new(mocks.MockGWClient)
			mockRef := new(mocks.MockReference)

			mockResult := &gwclient.Result{}
			mockResult.SetRef(mockRef)

			mockClient.On("Solve", mock.Anything, mock.Anything).Return(mockResult, nil)

			if tt.mockSetup != nil {
				tt.mockSetup(mockRef)
			}

			rm := &rpmManager{
				config: &buildkit.Config{
					Client:     mockClient,
					ImageState: llb.Scratch(),
				},
			}

			// Create a test platform
			testPlatform := &ocispecs.Platform{
				OS:           "linux",
				Architecture: "amd64",
			}

			result, resultBytes, err := rm.zypperChrootInstallUpdates(context.TODO(), tt.updates, tt.toolImage, testPlatform, tt.ignoreErrors)

			// Assert
			if tt.expectedError {
				assert.Error(t, err)
				assert.Nil(t, result)
				assert.Nil(t, resultBytes)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
				assert.Equal(t, tt.expectedResult, resultBytes)
			}

			mockClient.AssertExpectations(t)
			mockRef.AssertExpectations(t)
		})
	}
}

func Test_getJSONPackageData_RPM(t *testing.T) {
	tests := []struct {
		name           string
		packageInfo    map[string]string
		wantErr        bool
		expectedResult []byte
	}{
		{
			name:           "Successful parsing of rm.PackageInfo",
			wantErr:        false,
			expectedResult: []byte("{\"filesystem\":\"1.1-19.cm2\",\"mariner-release\":\"2.0-56.cm2\"}"),
			packageInfo: map[string]string{
				"filesystem":      "1.1-19.cm2",
				"mariner-release": "2.0-56.cm2",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := getJSONPackageData(tt.packageInfo)

			if (err != nil) != tt.wantErr {
				t.Errorf("getJSONPackageData(%v) error = %v, wantErr %v", err, err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(result, tt.expectedResult) {
				t.Errorf("getJSONPackageData() = %v, want %v", result, tt.expectedResult)
			}
		})
	}
}

func TestGetChrootToolImage(t *testing.T) {
	testCases := []struct {
		name      string
		osType    string
		osVersion string
		expected  string
	}{
		{
			name:      "Red Hat 8",
			osType:    utils.OSTypeRedHat,
			osVersion: "8.9",
			expected:  "almalinux:8",
		},
		{
			name:      "Red Hat 9",
			osType:    utils.OSTypeRedHat,
			osVersion: "9.3",
			expected:  "almalinux:9",
		},
		{
			name:      "CentOS Stream 9",
			osType:    utils.OSTypeCentOS,
			osVersion: "9",
			expected:  "quay.io/centos/centos:stream9",
		},
		{
			name:      "Rocky Linux 9",
			osType:    utils.OSTypeRocky,
			osVersion: "9.3",
			expected:  "rockylinux:9",
		},
		{
			name:      "AlmaLinux 9",
			osType:    utils.OSTypeAlmaLinux,
			osVersion: "9.3",
			expected:  "almalinux:9",
		},
		{
			name:      "Alma (short name) 8",
			osType:    utils.OSTypeAlma,
			osVersion: "8.9",
			expected:  "almalinux:8",
		},
		{
			name:      "Amazon Linux 2",
			osType:    utils.OSTypeAmazon,
			osVersion: "2",
			expected:  "amazonlinux:2",
		},
		{
			name:      "Amazon Linux 2023",
			osType:    utils.OSTypeAmazon,
			osVersion: "2023",
			expected:  "amazonlinux:2023",
		},
		{
			name:      "Amazon Linux 2 as reported by Trivy",
			osType:    utils.OSTypeAmazon,
			osVersion: "2 (Karoo)",
			expected:  "amazonlinux:2",
		},
		{
			name:      "Amazon Linux 2023 as reported by Trivy",
			osType:    utils.OSTypeAmazon,
			osVersion: "2023.6.20241010 (Amazon Linux)",
			expected:  "amazonlinux:2023",
		},
		{
			name:      "Amazon Linux 1",
			osType:    utils.OSTypeAmazon,
			osVersion: "2018.03",
			expected:  "amazonlinux:1",
		},
		{
			name:      "Oracle Linux 8",
			osType:    utils.OSTypeOracle,
			osVersion: "8.9",
			expected:  "oraclelinux:8",
		},
		{
			name:      "Fedora 45",
			osType:    utils.OSTypeFedora,
			osVersion: "45",
			expected:  "fedora:45",
		},
		{
			name:      "Unknown RPM distro defaults to almalinux:9",
			osType:    utils.OSTypeCBLMariner,
			osVersion: "2.0",
			expected:  "almalinux:9",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := getChrootToolImage(tc.osType, tc.osVersion)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func Test_dnfChrootInstallUpdates(t *testing.T) {
	tests := []struct {
		name           string
		osType         string
		updates        unversioned.UpdatePackages
		mockSetup      func(reference *mocks.MockReference)
		toolImage      string
		ignoreErrors   bool
		usePatchedCfg  bool
		expectedError  bool
		expectedResult []byte
	}{
		{
			name: "dnf chroot - Successful update with specific packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\n"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.2.3"},
				{Name: "package2", FixedVersion: "2.3.4"},
			},
			toolImage:      "almalinux:9",
			ignoreErrors:   false,
			expectedError:  false,
			expectedResult: []byte("package1\t1.2.3\tx86_64\npackage2\t2.3.4\tx86_64\n"),
		},
		{
			name:   "Fedora vendor repositories",
			osType: utils.OSTypeFedora,
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.2.3\tx86_64\n"), nil)
			},
			updates:        unversioned.UpdatePackages{{Name: "package1", FixedVersion: "1.2.3"}},
			toolImage:      "fedora:45",
			expectedResult: []byte("package1\t1.2.3\tx86_64\n"),
		},
		{
			name: "dnf chroot - Successful update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)
			},
			updates:        nil,
			toolImage:      "almalinux:9",
			ignoreErrors:   false,
			expectedResult: []byte(""),
			expectedError:  false,
		},
		{
			name: "dnf chroot - Ignore errors during update",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.0.1\tx86_64\n"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "2.0.0"},
			},
			toolImage:      "almalinux:9",
			ignoreErrors:   true,
			usePatchedCfg:  false,
			expectedError:  false,
			expectedResult: []byte("package1\t1.0.1\tx86_64\n"),
		},
		{
			name: "dnf chroot - re-patching path uses PatchedConfigData",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("package1\t1.2.3\tx86_64\n"), nil)
			},
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.2.3"},
			},
			toolImage:      "almalinux:9",
			ignoreErrors:   false,
			usePatchedCfg:  true,
			expectedError:  false,
			expectedResult: []byte("package1\t1.2.3\tx86_64\n"),
		},
		{
			name:      "dnf chroot - Solve error propagates",
			mockSetup: nil,
			updates: unversioned.UpdatePackages{
				{Name: "package1", FixedVersion: "1.0.1"},
			},
			toolImage:      "almalinux:9",
			ignoreErrors:   false,
			usePatchedCfg:  false,
			expectedError:  true,
			expectedResult: nil,
		},
		{
			name:      "dnf chroot - invalid package name is rejected",
			mockSetup: nil,
			updates: unversioned.UpdatePackages{
				{Name: "curl; touch /tmp/pwned", FixedVersion: "1.0.1"},
			},
			toolImage:      "almalinux:9",
			ignoreErrors:   false,
			usePatchedCfg:  false,
			expectedError:  true,
			expectedResult: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := new(mocks.MockGWClient)
			mockRef := new(mocks.MockReference)

			switch {
			case tt.mockSetup != nil:
				mockResult := &gwclient.Result{}
				mockResult.SetRef(mockRef)
				mockClient.On("Solve", mock.Anything, mock.Anything).Return(mockResult, nil)
				tt.mockSetup(mockRef)
			case tt.name != "dnf chroot - invalid package name is rejected":
				mockClient.On("Solve", mock.Anything, mock.Anything).Return(nil, errors.New("solve failed"))
			}

			cfg := &buildkit.Config{
				Client:     mockClient,
				ImageState: llb.Scratch(),
			}
			if tt.usePatchedCfg {
				cfg.PatchedConfigData = []byte(`{"previous":"patched"}`)
				cfg.PatchedImageState = llb.Scratch()
			}

			rm := &rpmManager{
				config:         cfg,
				isMissingTools: true,
				osType:         utils.OSTypeRedHat,
				osVersion:      "9.3",
			}

			if tt.osType != "" {
				rm.osType = tt.osType
			}

			testPlatform := &ocispecs.Platform{
				OS:           "linux",
				Architecture: "amd64",
			}

			result, resultBytes, err := rm.dnfChrootInstallUpdates(context.TODO(), tt.updates, tt.toolImage, testPlatform, tt.ignoreErrors)

			if tt.expectedError {
				assert.Error(t, err)
				assert.Nil(t, result)
				assert.Nil(t, resultBytes)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
				assert.Equal(t, tt.expectedResult, resultBytes)
			}

			if !tt.expectedError {
				expectedRepos := "COPA_REPOS_DIR=/tmp/rootfs/etc/yum.repos.d"
				if rm.osType == utils.OSTypeFedora {
					expectedRepos += ",/tmp/rootfs/usr/share/dnf5/repos.d"
				}
				foundRepos := false
				for _, call := range mockClient.Calls {
					if call.Method != "Solve" {
						continue
					}
					request, ok := call.Arguments.Get(1).(gwclient.SolveRequest)
					require.True(t, ok)
					for _, raw := range request.Definition.Def {
						var op pb.Op
						require.NoError(t, op.Unmarshal(raw))
						if exec := op.GetExec(); exec != nil {
							for _, env := range exec.Meta.Env {
								if env == expectedRepos {
									foundRepos = true
								}
							}
						}
					}
				}
				assert.True(t, foundRepos, "chroot command must use the target's repository directories")
			}

			mockClient.AssertExpectations(t)
			mockRef.AssertExpectations(t)
		})
	}
}

func TestRPMCaretUpdateSelection(t *testing.T) {
	updates := unversioned.UpdatePackages{{Name: "caliper", FixedVersion: "0^20260703git5fa5c15-3.fc45"}}
	for _, ignoreErrors := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignoreErrors=%v", ignoreErrors), func(t *testing.T) {
			selected, err := GetUniqueLatestUpdates(updates, VersionComparer{isValidRPMVersion, isLessThanRPMVersion}, ignoreErrors)
			require.NoError(t, err)
			assert.Equal(t, updates, selected, "valid caret versions must not be silently skipped")
		})
	}
}

// TestRPMUpdateAllUpgradesOnTopOfCheck checks that update-all mode runs the
// upgrade on the check step's state, so the repository metadata the check
// downloaded is reused instead of fetched again.
func TestRPMUpdateAllUpgradesOnTopOfCheck(t *testing.T) {
	tests := []struct {
		name       string
		rpmTools   rpmToolPaths
		checkCmd   string
		upgradeCmd string
	}{
		{
			name:       "dnf",
			rpmTools:   rpmToolPaths{"dnf": "/usr/bin/dnf"},
			checkCmd:   "/usr/bin/dnf makecache --refresh -y",
			upgradeCmd: "/usr/bin/dnf upgrade --refresh",
		},
		{
			name:       "tdnf",
			rpmTools:   rpmToolPaths{"tdnf": "/usr/bin/tdnf"},
			checkCmd:   "/usr/bin/tdnf makecache --refresh -y",
			upgradeCmd: "/usr/bin/tdnf upgrade --refresh",
		},
		{
			name:       "yum",
			rpmTools:   rpmToolPaths{"yum": "/usr/bin/yum"},
			checkCmd:   "/usr/bin/yum makecache fast",
			upgradeCmd: "/usr/bin/yum upgrade",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := new(mocks.MockGWClient)
			mockRef := new(mocks.MockReference)
			mockResult := &gwclient.Result{}
			mockResult.SetRef(mockRef)
			mockClient.On("Solve", mock.Anything, mock.Anything).Return(mockResult, nil)
			mockRef.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(""), nil)

			rm := &rpmManager{
				config: &buildkit.Config{
					Client:     mockClient,
					ImageState: llb.Image("example.com/rpm-image:latest"),
				},
				rpmTools: tt.rpmTools,
			}

			state, _, err := rm.installUpdates(t.Context(), nil, true)
			require.NoError(t, err)
			require.NotNil(t, state)

			def, err := state.Marshal(t.Context())
			require.NoError(t, err)

			ops := map[string]*pb.Op{}
			var checkDigest, upgradeDigest, upgradeCmd string
			for _, raw := range def.Def {
				var op pb.Op
				require.NoError(t, op.Unmarshal(raw))
				dgst := digest.FromBytes(raw).String()
				ops[dgst] = &op
				exec := op.GetExec()
				if exec == nil {
					continue
				}
				cmd := strings.Join(exec.GetMeta().GetArgs(), " ")
				if strings.Contains(cmd, tt.checkCmd) {
					checkDigest = dgst
				}
				if strings.Contains(cmd, tt.upgradeCmd) {
					upgradeDigest = dgst
					upgradeCmd = cmd
				}
			}
			require.NotEmpty(t, checkDigest, "check step not found in the patch graph")
			require.NotEmpty(t, upgradeDigest, "upgrade step not found in the patch graph")

			upgradeInputs := ops[upgradeDigest].GetInputs()
			require.NotEmpty(t, upgradeInputs)
			assert.Equal(t, checkDigest, upgradeInputs[0].GetDigest(),
				"the upgrade should run on the check step's root filesystem so it reuses the metadata cache")
			assert.Contains(t, upgradeCmd, "clean all")

			// The patch is diffed against the check step, so the check's marker and
			// metadata cache stay out of the patch layer.
			var diffLower string
			for _, op := range ops {
				if op.GetDiff() != nil {
					diffLower = op.GetInputs()[op.GetDiff().GetLower().GetInput()].GetDigest()
				}
			}
			assert.Equal(t, checkDigest, diffLower, "the patch should be diffed against the check step")
		})
	}
}

// The mirrors of Amazon Linux 2023 only know dated releases and "latest".
func TestDNFChrootReleaseVersion(t *testing.T) {
	for _, tt := range []struct{ osType, osVersion, want string }{
		{utils.OSTypeRocky, "9.3", "9.3"},
		{utils.OSTypeFedora, "45", "45"},
		{utils.OSTypeAmazon, "2 (Karoo)", "2"},
		{utils.OSTypeAmazon, "2023", "latest"},
		{utils.OSTypeAmazon, "2023.6.20241010 (Amazon Linux)", "latest"},
	} {
		t.Run(tt.osType+" "+tt.osVersion, func(t *testing.T) {
			client := updateAllClient(testUpdatesAppliedMarker, rpmIgnoredFailureLogPath, "")
			rm := &rpmManager{config: &buildkit.Config{Client: client, ImageState: llb.Scratch()}, osType: tt.osType, osVersion: tt.osVersion}
			_, _, err := rm.dnfChrootInstallUpdates(t.Context(), nil, "tool:image", testLinuxPlatform(), false)
			require.NoError(t, err)
			command := findCommand(t, solvedCommands(t, client), "COPA_CHROOT_DIR")
			assert.Contains(t, command.Meta.Env, "COPA_RELEASE_VER="+tt.want)
		})
	}
}

package pkgmgr

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const finalizeMarkerEnv = "FINALIZE_MARKER"

func TestStateFileExistsUsesStatOnly(t *testing.T) {
	const path = "/var/lib/chisel/manifest.wall"
	tests := []struct {
		name      string
		stat      *fstypes.Stat
		statErr   error
		solveErr  error
		want      bool
		wantError string
	}{
		{name: "exists regardless of size", stat: &fstypes.Stat{Size: 1 << 40}, want: true},
		{name: "directory is rejected", stat: &fstypes.Stat{Mode: uint32(os.ModeDir | 0o755)}, wantError: "not a regular file"},
		{name: "missing", stat: &fstypes.Stat{}, statErr: fs.ErrNotExist},
		{name: "stat failure", stat: &fstypes.Stat{}, statErr: errors.New("permission denied"), wantError: "stating"},
		{name: "solve failure is not absence", solveErr: errors.New("solve failed while mentioning manifest.wall"), wantError: "solving state"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &mocks.MockGWClient{}
			if test.solveErr != nil {
				client.On("Solve", mock.Anything, mock.Anything).Return((*gwclient.Result)(nil), test.solveErr).Once()
			} else {
				ref := &mocks.MockReference{}
				ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).Return(test.stat, test.statErr).Once()
				result := gwclient.NewResult()
				result.SetRef(ref)
				client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Once()
				defer ref.AssertNotCalled(t, "ReadFile", mock.Anything, mock.Anything)
			}

			state := llb.Scratch()
			got, err := stateFileExists(t.Context(), client, &state, path)
			if test.wantError != "" {
				require.ErrorContains(t, err, test.wantError)
			} else {
				require.NoError(t, err)
				assert.Equal(t, test.want, got)
			}
			client.AssertExpectations(t)
		})
	}
}

func TestExternalDPKGPatchedStateAvoidsNestedMergeGraph(t *testing.T) {
	current := llb.Scratch().
		File(llb.Mkdir(dpkgLibPath, 0o755, llb.WithParents(true))).
		File(llb.Mkfile(dpkgStatusPath, 0o644, []byte("Package: base-files\nVersion: 1\n")))
	updated := current.File(llb.Mkfile(dpkgStatusPath, 0o644, []byte("Package: base-files\nVersion: 2\n")))

	state := externalDPKGPatchedState(&updated)
	def, err := state.Marshal(t.Context())
	require.NoError(t, err)

	mergeOps := 0
	diffOps := 0
	for _, raw := range def.Def {
		var op pb.Op
		require.NoError(t, op.Unmarshal(raw))
		if op.GetMerge() != nil {
			mergeOps++
		}
		if op.GetDiff() != nil {
			diffOps++
		}
	}

	assert.Zero(t, mergeOps, "external dpkg output must remain a linear state so an exported image can be used as the next BuildKit source")
	assert.Zero(t, diffOps, "the updated mount already contains the complete current filesystem")
}

func TestDPKGInstallationModeString(t *testing.T) {
	tests := []struct {
		name string
		mode dpkgInstallationMode
		want string
	}{
		{name: "unknown", mode: dpkgInstallationModeUnknown, want: "unknown"},
		{name: "target tools", mode: dpkgInstallationModeTargetTools, want: "target-dpkg-tools"},
		{name: "external full status", mode: dpkgInstallationModeExternalFullStatus, want: "external-full-status"},
		{name: "external status directory", mode: dpkgInstallationModeExternalStatusDirectory, want: "external-status-directory"},
		{name: "native Chisel", mode: dpkgInstallationModeNativeChisel, want: "native-chisel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.mode.String())
		})
	}
}

func TestClassifyDPKGInstallationMode(t *testing.T) {
	tests := []struct {
		name        string
		probe       dpkgProbeResult
		want        dpkgInstallationMode
		wantErr     bool
		errContains []string
	}{
		{
			name: "native manifest wins over full status and tools",
			probe: dpkgProbeResult{
				hasManifest: true,
				hasStatus:   true,
			},
			want: dpkgInstallationModeNativeChisel,
		},
		{
			name: "native manifest wins over every other format",
			probe: dpkgProbeResult{
				hasManifest:            true,
				hasStatus:              true,
				hasStatusDirectory:     true,
				hasAdministrativeState: true,
				missingTools:           []string{"apt-get", "sh"},
			},
			want: dpkgInstallationModeNativeChisel,
		},
		{
			name: "full status with all tools uses target",
			probe: dpkgProbeResult{
				hasStatus: true,
			},
			want: dpkgInstallationModeTargetTools,
		},
		{
			name: "full status with tools wins over status directory",
			probe: dpkgProbeResult{
				hasStatus:              true,
				hasStatusDirectory:     true,
				hasAdministrativeState: true,
			},
			want: dpkgInstallationModeTargetTools,
		},
		{
			name: "full status missing any tool uses external tooling",
			probe: dpkgProbeResult{
				hasStatus:    true,
				missingTools: []string{"tee"},
			},
			want: dpkgInstallationModeExternalFullStatus,
		},
		{
			name: "full status missing tools wins over status directory",
			probe: dpkgProbeResult{
				hasStatus:          true,
				hasStatusDirectory: true,
				missingTools:       []string{"apt-get", "dpkg"},
			},
			want: dpkgInstallationModeExternalFullStatus,
		},
		{
			name: "full status missing tools rejects administrative state",
			probe: dpkgProbeResult{
				hasStatus:              true,
				hasStatusDirectory:     true,
				hasAdministrativeState: true,
				missingTools:           []string{"tee"},
			},
			want:    dpkgInstallationModeUnknown,
			wantErr: true,
			errContains: []string{
				"external-full-status",
				"tee",
				dpkgStatusPath,
				filepath.Join(dpkgLibPath, "info"),
				filepath.Join(dpkgLibPath, "triggers"),
				filepath.Join(dpkgLibPath, "updates"),
				filepath.Join(dpkgLibPath, "alternatives"),
			},
		},
		{
			name: "status directory behavior ignores administrative state without full status",
			probe: dpkgProbeResult{
				hasStatusDirectory:     true,
				hasAdministrativeState: true,
			},
			want: dpkgInstallationModeExternalStatusDirectory,
		},
		{
			name:        "unsupported metadata names every checked path",
			want:        dpkgInstallationModeUnknown,
			wantErr:     true,
			errContains: []string{chiselManifestPath, dpkgStatusPath, dpkgStatusFolder},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := classifyDPKGInstallationMode(tt.probe)
			assert.Equal(t, tt.want, got)
			if tt.wantErr {
				assert.Error(t, err)
				for _, expected := range tt.errContains {
					assert.ErrorContains(t, err, expected)
				}
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestIsValidDebianVersion(t *testing.T) {
	type args struct {
		v string
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{"valid version", args{"1.0"}, true},
		{"invalid version", args{"a.b"}, false},
		{"valid version with suffix", args{"1.0-r0"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isValidDebianVersion(tt.args.v); got != tt.want {
				t.Errorf("isValidDebianVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDebianVersionOrdering(t *testing.T) {
	tests := []struct {
		name  string
		older string
		newer string
	}{
		{name: "revision", older: "1.0-1", newer: "1.0-2"},
		{name: "tilde sorts before release", older: "1.0~rc1-1", newer: "1.0-1"},
		{name: "epoch", older: "1:99.0-1", newer: "2:1.0-1"},
		{name: "Ubuntu revision", older: "2.39-0ubuntu8.4", newer: "2.39-0ubuntu8.5"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, isLessThanDebianVersion(tt.older, tt.newer))
			assert.False(t, isLessThanDebianVersion(tt.newer, tt.older))
			assert.False(t, isLessThanDebianVersion(tt.older, tt.older))
		})
	}
}

func TestMarshalDPKGPackageVersions(t *testing.T) {
	data, err := marshalDPKGPackageVersions(map[string]string{
		"zlib1g:amd64":     "1:1.3.dfsg+really1.3.1-1ubuntu1",
		"base-files:amd64": "13ubuntu10.2",
	}, map[string]struct{}{"zlib1g:amd64": {}})
	assert.NoError(t, err)
	assert.Equal(t, "base-files:amd64|13ubuntu10.2|install\nzlib1g:amd64|1:1.3.dfsg+really1.3.1-1ubuntu1|hold\n", string(data))

	_, err = marshalDPKGPackageVersions(map[string]string{"bad;touch": "1.0"}, nil)
	assert.ErrorContains(t, err, "invalid package name")

	_, err = marshalDPKGPackageVersions(map[string]string{"base-files": "$(touch /tmp/pwned)"}, nil)
	assert.ErrorContains(t, err, "invalid installed version")
}

func TestMarshalDPKGVersionFloorsProtectsDependencyClosure(t *testing.T) {
	const (
		appFixedVersion          = "2.0"
		dependencyCurrentVersion = "3.0"
	)

	data, err := marshalDPKGVersionFloors(
		unversioned.UpdatePackages{{Name: "app", FixedVersion: appFixedVersion}},
		map[string]string{
			"app:amd64":                 "1.0",
			"app:i386":                  "0.9",
			"existing-dependency:amd64": dependencyCurrentVersion,
		},
	)
	require.NoError(t, err)
	assert.Equal(t, "app:amd64|1.0|"+appFixedVersion+"\napp:i386|0.9|"+appFixedVersion+"\nexisting-dependency:amd64|"+dependencyCurrentVersion+"|\n", string(data))

	packages, err := marshalDPKGUpdatePackageNames(
		unversioned.UpdatePackages{{Name: "app"}},
		map[string]string{"app:amd64": "1.0", "app:i386": "0.9"},
		nil,
	)
	require.NoError(t, err)
	assert.Equal(t, "app:amd64\napp:i386\n", string(packages))

	_, err = marshalDPKGUpdatePackageNames(
		unversioned.UpdatePackages{{Name: "missing"}},
		map[string]string{"app:amd64": "1.0"},
		nil,
	)
	require.ErrorContains(t, err, "is not installed in the target dpkg inventory")

	_, err = marshalDPKGUpdatePackageNames(
		unversioned.UpdatePackages{{Name: "app"}},
		map[string]string{"app:amd64": "1.0"},
		map[string]struct{}{"app:amd64": {}},
	)
	require.ErrorContains(t, err, "requested package identities are held and cannot be patched: app:amd64")
}

func TestRejectExternalFullStatusLifecyclePackages(t *testing.T) {
	tests := []struct {
		name        string
		packages    string
		wantErr     string
		wantNoError bool
	}{
		{
			name:        "ordinary packages are accepted",
			packages:    "base-files:amd64\nlibssl3:amd64\n",
			wantNoError: true,
		},
		{
			name:     "qualified lifecycle packages are rejected and sorted",
			packages: "dpkg:amd64\nbash:amd64\ndpkg:amd64\n",
			wantErr:  "lifecycle package(s) bash, dpkg",
		},
		{
			name:     "unqualified lifecycle package is rejected",
			packages: "perl-base\n",
			wantErr:  "lifecycle package(s) perl-base",
		},
		{
			name:     "malformed package identity fails closed",
			packages: "bad;package:amd64\n",
			wantErr:  "invalid selected package identity",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rejectExternalFullStatusLifecyclePackages([]byte(tt.packages))
			if tt.wantNoError {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestUnpackAndMergeUpdatesRejectsLifecyclePackageBeforeBuildKit(t *testing.T) {
	const lifecyclePackageFixedVersion = "2.0"
	manager := dpkgManager{
		installationMode: dpkgInstallationModeExternalFullStatus,
		packageInfo: map[string]string{
			"dpkg:amd64": "1.0",
		},
	}

	// A nil BuildKit config is intentional: lifecycle validation must return
	// before resolving a platform, tooling image, or target mutation state.
	_, _, err := manager.unpackAndMergeUpdates(
		context.Background(),
		unversioned.UpdatePackages{{Name: "dpkg", FixedVersion: lifecyclePackageFixedVersion}},
		"unused-tool-image",
		true,
	)
	require.ErrorContains(t, err, "cannot safely update lifecycle package(s) dpkg")
	require.ErrorContains(t, err, "complete /var/lib/dpkg database")
}

func TestMarshalStatusdFileMap(t *testing.T) {
	const basePackage = "base"
	data, err := marshalStatusdFileMap(map[string]string{
		"foo.bar":   "encoded-dot",
		basePackage: "encoded-base",
	})
	require.NoError(t, err)
	assert.Equal(t, "base\tencoded-base\nfoo.bar\tencoded-dot\n", string(data))

	_, err = marshalStatusdFileMap(map[string]string{"bad;package": "encoded"})
	require.ErrorContains(t, err, "invalid package name")
	_, err = marshalStatusdFileMap(map[string]string{basePackage: "nested/name"})
	require.ErrorContains(t, err, "invalid status.d filename")
	_, err = marshalStatusdFileMap(map[string]string{basePackage: "bad\tname"})
	require.ErrorContains(t, err, "invalid status.d filename")
}

func TestGetAPTImageName(t *testing.T) {
	tests := []struct {
		name           string
		osType         string
		osVersion      string
		useCachePrefix bool
		want           string
	}{
		{
			name:           "no-report Ubuntu uses detected Ubuntu release",
			osType:         utils.OSTypeUbuntu,
			osVersion:      "24.04",
			useCachePrefix: true,
			want:           "ghcr.io/project-copacetic/copacetic/ubuntu:24.04",
		},
		{
			name:           "Debian point release uses major slim tag",
			osType:         utils.OSTypeDebian,
			osVersion:      "11.1",
			useCachePrefix: true,
			want:           "ghcr.io/project-copacetic/copacetic/debian:11-slim",
		},
		{
			name:      "Debian unstable from os-release uses its codename",
			osType:    utils.OSTypeDebian,
			osVersion: "forky",
			want:      "debian:forky-slim",
		},
		{
			name:      "Debian unstable from a scan report uses its codename",
			osType:    utils.OSTypeDebian,
			osVersion: "forky/sid",
			want:      "debian:forky-slim",
		},
		{
			name:      "newer Debian uses stable slim",
			osType:    utils.OSTypeDebian,
			osVersion: "13",
			want:      "debian:stable-slim",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getAPTImageName(tt.osType, tt.osVersion, tt.useCachePrefix))
		})
	}
}

func TestDPKGInstallUpdatesRejectsUnknownRelease(t *testing.T) {
	ref := new(mocks.MockReference)
	ref.On("StatFile", mock.Anything, mock.Anything).Return((*fstypes.Stat)(nil), os.ErrNotExist)
	result := gwclient.NewResult()
	result.SetRef(ref)
	client := new(mocks.MockGWClient)
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil)

	dm := &dpkgManager{osType: utils.OSTypeDebian, config: &buildkit.Config{Client: client, ImageState: llb.Scratch().Platform(ocispecs.Platform{OS: "linux", Architecture: "amd64"})}}
	_, _, err := dm.InstallUpdates(t.Context(), nil, false)
	require.ErrorContains(t, err, "the debian release of the image is unknown")
}

func TestParseDPKGProbeResult(t *testing.T) {
	got, err := parseDPKGProbeResult([]byte("manifest=0\nstatus=1\nstatus_directory=1\nadministrative_state=1\nmissing_tools=apt-get tee\n"))
	assert.NoError(t, err)
	assert.Equal(t, dpkgProbeResult{
		hasStatus:              true,
		hasStatusDirectory:     true,
		hasAdministrativeState: true,
		missingTools:           []string{"apt-get", "tee"},
	}, got)

	_, err = parseDPKGProbeResult([]byte("manifest=maybe\nstatus=1\nstatus_directory=0\nadministrative_state=0\nmissing_tools=\n"))
	assert.ErrorContains(t, err, "invalid value")
}

func TestLoadFullStatusRejectsOversizedMetadata(t *testing.T) {
	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: dpkgStatusOutputFilename}).
		Return(&fstypes.Stat{Size: maxDPKGStatusBytes + 1}, nil).
		Once()

	result := gwclient.NewResult()
	result.SetRef(ref)
	client := &mocks.MockGWClient{}
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Once()

	dm := &dpkgManager{config: &buildkit.Config{Client: client}}
	state := llb.Scratch()
	_, err := dm.loadFullStatus(t.Context(), &state)
	require.Error(t, err)
	assert.ErrorContains(t, err, dpkgStatusPath)
	assert.ErrorContains(t, err, fmt.Sprintf("maximum size of %d bytes", maxDPKGStatusBytes))
	assert.ErrorContains(t, err, fmt.Sprintf("exceeding the maximum allowed size of %d bytes", maxDPKGStatusBytes))

	client.AssertExpectations(t)
	ref.AssertExpectations(t)
	ref.AssertNotCalled(t, "ReadFile", mock.Anything, mock.Anything)
}

func TestValidateExternalDPKGInlineStatusSize(t *testing.T) {
	require.NoError(t, validateExternalDPKGInlineStatusSize(
		make([]byte, maxExternalDPKGInlineStatusBytes/2),
		make([]byte, maxExternalDPKGInlineStatusBytes/2),
	))

	err := validateExternalDPKGInlineStatusSize(
		make([]byte, maxExternalDPKGInlineStatusBytes),
		[]byte{0},
	)
	require.Error(t, err)
	assert.ErrorContains(t, err, dpkgStatusPath)
	assert.ErrorContains(t, err, "BuildKit definition limit")
	assert.ErrorContains(t, err, fmt.Sprintf("%d bytes", maxExternalDPKGInlineStatusBytes))
}

func TestLoadStatusDirectoryRejectsOversizedPackageList(t *testing.T) {
	const maxBytes int64 = 8

	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: dpkgStatusdListFilename}).
		Return(&fstypes.Stat{Size: maxBytes + 1}, nil).
		Once()

	result := gwclient.NewResult()
	result.SetRef(ref)
	client := &mocks.MockGWClient{}
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Once()

	dm := &dpkgManager{config: &buildkit.Config{Client: client}}
	state := llb.Scratch()
	err := dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes)
	require.Error(t, err)
	assert.ErrorContains(t, err, dpkgStatusFolder)
	assert.ErrorContains(t, err, fmt.Sprintf("aggregate maximum of %d bytes", maxBytes))
	assert.ErrorContains(t, err, fmt.Sprintf("exceeding the maximum allowed size of %d bytes", maxBytes))

	client.AssertExpectations(t)
	ref.AssertExpectations(t)
	ref.AssertNotCalled(t, "ReadFile", mock.Anything, mock.Anything)
}

func TestParseStatusDirectoryFilenames(t *testing.T) {
	t.Run("sorts names without losing spaces or dot prefixes", func(t *testing.T) {
		got, err := parseStatusDirectoryFilenames(nulTerminatedStatusDirectoryNames("z-last", ".hidden", "space name"))
		require.NoError(t, err)
		assert.Equal(t, []string{".hidden", "space name", "z-last"}, got)
	})

	t.Run("accepts an empty directory", func(t *testing.T) {
		got, err := parseStatusDirectoryFilenames(nil)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	tests := []struct {
		name        string
		contents    []byte
		errContains string
	}{
		{name: "missing NUL terminator", contents: []byte("package"), errContains: "not NUL-terminated"},
		{name: "empty filename", contents: []byte{0}, errContains: "invalid filename"},
		{name: "duplicate filename", contents: nulTerminatedStatusDirectoryNames("package", "package"), errContains: "duplicate filename"},
		{name: "dot filename", contents: nulTerminatedStatusDirectoryNames("."), errContains: "invalid filename"},
		{name: "dot-dot filename", contents: nulTerminatedStatusDirectoryNames(".."), errContains: "invalid filename"},
		{name: "slash", contents: nulTerminatedStatusDirectoryNames("nested/package"), errContains: "invalid filename"},
		{name: "newline", contents: nulTerminatedStatusDirectoryNames("line\nbreak"), errContains: "control characters"},
		{name: "tab", contents: nulTerminatedStatusDirectoryNames("tab\tname"), errContains: "control characters"},
		{name: "escape", contents: nulTerminatedStatusDirectoryNames("escape\x1bname"), errContains: "control characters"},
		{name: "delete", contents: nulTerminatedStatusDirectoryNames("delete\x7fname"), errContains: "control characters"},
		{name: "invalid UTF-8", contents: []byte{'b', 'a', 'd', 0xff, 0}, errContains: "UTF-8"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseStatusDirectoryFilenames(tt.contents)
			require.ErrorContains(t, err, tt.errContains)
		})
	}
}

func TestLoadStatusDirectoryRejectsControlCharactersInFilenamesAtomically(t *testing.T) {
	const maxBytes int64 = 1 << 20
	tests := []struct {
		name     string
		filename string
	}{
		{name: "newline", filename: "visible\nhidden"},
		{name: "control character", filename: "visible\x01hidden"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := statusDirectoryTestConfig(
				t,
				maxBytes,
				nulTerminatedStatusDirectoryNames("valid", tt.filename),
				nil,
			)
			dm := &dpkgManager{
				config:         config,
				statusdNames:   "existing-names",
				packageInfo:    map[string]string{"existing": "0"},
				statusdFileMap: map[string]string{"existing": "existing-file"},
				tempStatusFile: []byte("existing status"),
			}

			state := llb.Scratch()
			err := dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes)
			require.ErrorContains(t, err, "control characters are not allowed")
			assert.Equal(t, "existing-names", dm.statusdNames)
			assert.Equal(t, map[string]string{"existing": "0"}, dm.packageInfo)
			assert.Equal(t, map[string]string{"existing": "existing-file"}, dm.statusdFileMap)
			assert.Equal(t, []byte("existing status"), dm.tempStatusFile)
		})
	}
}

func TestLoadStatusDirectoryRejectsInvalidPackageFilesAtomically(t *testing.T) {
	const maxBytes int64 = 1 << 20
	tests := []struct {
		name        string
		contents    []byte
		errContains string
	}{
		{
			name: "multiple paragraphs",
			contents: []byte(strings.Join([]string{
				"Package: visible",
				"Version: 1",
				"",
				"Package: hidden",
				"Version: 2",
				"",
			}, "\n")),
			errContains: "contains multiple paragraphs",
		},
		{
			name: "duplicate Package field",
			contents: []byte(strings.Join([]string{
				"Package: first",
				"Package: second",
				"Version: 1",
				"",
			}, "\n")),
			errContains: "duplicate Package fields",
		},
		{
			name: "duplicate Version field",
			contents: []byte(strings.Join([]string{
				"Package: duplicate-version",
				"Version: 1",
				"Version: 2",
				"",
			}, "\n")),
			errContains: "duplicate Version fields",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			statusdNames := nulTerminatedStatusDirectoryNames("a-valid", "z-invalid")
			validStatus := []byte("Package: valid\nVersion: 1\nArchitecture: amd64\n")
			config := statusDirectoryTestConfig(t, maxBytes, statusdNames, map[string][]byte{
				"a-valid":   validStatus,
				"z-invalid": tt.contents,
			})

			dm := &dpkgManager{
				config:         config,
				statusdNames:   "existing-names",
				packageInfo:    map[string]string{"existing": "0"},
				statusdFileMap: map[string]string{"existing": "existing-file"},
				tempStatusFile: []byte("existing status"),
			}

			state := llb.Scratch()
			err := dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes)
			require.ErrorContains(t, err, filepath.Join(dpkgStatusFolder, "z-invalid"))
			assert.ErrorContains(t, err, tt.errContains)
			assert.Equal(t, "existing-names", dm.statusdNames)
			assert.Equal(t, map[string]string{"existing": "0"}, dm.packageInfo)
			assert.Equal(t, map[string]string{"existing": "existing-file"}, dm.statusdFileMap)
			assert.Equal(t, []byte("existing status"), dm.tempStatusFile)
		})
	}
}

func TestLoadStatusDirectoryRejectsDuplicatePackages(t *testing.T) {
	const maxBytes int64 = 1 << 20
	statusdNames := nulTerminatedStatusDirectoryNames("first", "second")
	firstStatus := []byte("Package: duplicate\nVersion: 1\n")
	secondStatus := []byte("Package: duplicate\nVersion: 2\n")
	config := statusDirectoryTestConfig(t, maxBytes, statusdNames, map[string][]byte{
		"first":  firstStatus,
		"second": secondStatus,
	})
	dm := &dpkgManager{
		config:         config,
		statusdNames:   "existing-names",
		packageInfo:    map[string]string{"existing": "0"},
		statusdFileMap: map[string]string{"existing": "existing-file"},
		tempStatusFile: []byte("existing status"),
	}
	state := llb.Scratch()
	err := dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes)
	require.ErrorContains(t, err, `duplicate package "duplicate"`)
	assert.ErrorContains(t, err, `"first" and "second"`)
	assert.Equal(t, "existing-names", dm.statusdNames)
	assert.Equal(t, map[string]string{"existing": "0"}, dm.packageInfo)
	assert.Equal(t, map[string]string{"existing": "existing-file"}, dm.statusdFileMap)
	assert.Equal(t, []byte("existing status"), dm.tempStatusFile)
}

func TestLoadStatusDirectorySortsFilenamesDeterministically(t *testing.T) {
	const maxBytes int64 = 1 << 20
	aStatus := []byte("Package: a\nVersion: 1\n")
	zStatus := []byte("Package: z\nVersion: 2\n")
	config := statusDirectoryTestConfig(
		t,
		maxBytes,
		nulTerminatedStatusDirectoryNames("z-file", "a-file"),
		map[string][]byte{
			"a-file": aStatus,
			"z-file": zStatus,
		},
	)
	dm := &dpkgManager{config: config}
	state := llb.Scratch()
	require.NoError(t, dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes))

	assert.Equal(t, "a-file z-file", dm.statusdNames)
	assert.Equal(t, map[string]string{"a": "1", "z": "2"}, dm.packageInfo)
	assert.Equal(t, map[string]string{"a": "a-file", "z": "z-file"}, dm.statusdFileMap)
	wantStatus := []byte(strings.Join([]string{
		"Package: a",
		"Status: install ok installed",
		"Version: 1",
		"",
		"Package: z",
		"Status: install ok installed",
		"Version: 2",
		"",
		"",
	}, "\n"))
	assert.Equal(t, wantStatus, dm.tempStatusFile)
}

func nulTerminatedStatusDirectoryNames(names ...string) []byte {
	var contents bytes.Buffer
	for _, name := range names {
		contents.WriteString(name)
		contents.WriteByte(0)
	}
	return contents.Bytes()
}

func statusDirectoryTestConfig(t *testing.T, maxBytes int64, statusdNames []byte, files map[string][]byte) *buildkit.Config {
	t.Helper()

	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: dpkgStatusdListFilename}).
		Return(&fstypes.Stat{Size: int64(len(statusdNames))}, nil).Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: dpkgStatusdListFilename,
		Range:    &gwclient.FileRange{Offset: 0, Length: int(maxBytes + 1)},
	}).Return(statusdNames, nil).Once()
	remainingBytes := maxBytes - int64(len(statusdNames))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		contents := files[name]
		path := filepath.Join(dpkgStatusdFilesFolder, name)
		ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).
			Return(&fstypes.Stat{Size: int64(len(contents))}, nil).Once()
		ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
			Filename: path,
			Range:    &gwclient.FileRange{Offset: 0, Length: int(remainingBytes + 1)},
		}).Return(contents, nil).Once()
		remainingBytes -= int64(len(contents))
	}

	result := gwclient.NewResult()
	result.SetRef(ref)
	client := &mocks.MockGWClient{}
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Times(1 + len(files))
	t.Cleanup(func() {
		client.AssertExpectations(t)
		ref.AssertExpectations(t)
	})

	return &buildkit.Config{Client: client}
}

func TestLoadStatusDirectoryEnforcesAggregateSizeLimit(t *testing.T) {
	const maxBytes int64 = 64

	statusdNames := nulTerminatedStatusDirectoryNames("first", "second")
	firstStatus := []byte("Package: first\nVersion: 1\n")
	remainingBytes := maxBytes - int64(len(statusdNames)) - int64(len(firstStatus))
	require.Positive(t, remainingBytes)

	firstPath := filepath.Join(dpkgStatusdFilesFolder, "first")
	secondPath := filepath.Join(dpkgStatusdFilesFolder, "second")
	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: dpkgStatusdListFilename}).
		Return(&fstypes.Stat{Size: int64(len(statusdNames))}, nil).
		Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: dpkgStatusdListFilename,
		Range:    &gwclient.FileRange{Offset: 0, Length: int(maxBytes + 1)},
	}).Return(statusdNames, nil).Once()
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: firstPath}).
		Return(&fstypes.Stat{Size: int64(len(firstStatus))}, nil).
		Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: firstPath,
		Range:    &gwclient.FileRange{Offset: 0, Length: int(maxBytes - int64(len(statusdNames)) + 1)},
	}).Return(firstStatus, nil).Once()
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: secondPath}).
		Return(&fstypes.Stat{Size: remainingBytes + 1}, nil).
		Once()

	result := gwclient.NewResult()
	result.SetRef(ref)
	client := &mocks.MockGWClient{}
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Times(3)

	dm := &dpkgManager{config: &buildkit.Config{Client: client}}
	state := llb.Scratch()
	err := dm.loadStatusDirectoryWithLimit(t.Context(), &state, maxBytes)
	require.Error(t, err)
	assert.ErrorContains(t, err, filepath.Join(dpkgStatusFolder, "second"))
	assert.ErrorContains(t, err, fmt.Sprintf("with %d of %d aggregate bytes remaining", remainingBytes, maxBytes))
	assert.ErrorContains(t, err, fmt.Sprintf("exceeding the maximum allowed size of %d bytes", remainingBytes))

	client.AssertExpectations(t)
	ref.AssertExpectations(t)
	ref.AssertNotCalled(t, "ReadFile", mock.Anything, mock.MatchedBy(func(req gwclient.ReadRequest) bool {
		return req.Filename == secondPath
	}))
}

var (
	//go:embed testdata/dpkg_valid.txt
	validDPKGManifest []byte

	// initialized to `nil`; tests error handling.
	nonExistingManifest []byte

	//go:embed testdata/empty.txt
	emptyManifest []byte

	//go:embed testdata/invalid.txt
	invalidDPKGManifest []byte

	//go:embed testdata/dpkg_full_status.txt
	fullDPKGStatus []byte
)

func TestParseDPKGStatus(t *testing.T) {
	input := bytes.Clone(fullDPKGStatus)
	parsed, err := parseDPKGStatus(input)
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{
		"base-files:amd64": "13ubuntu10.2",
		"libc6:amd64":      "2.39-0ubuntu8.5",
		"tzdata:all":       "2025b-0ubuntu0.24.04.1",
	}, parsed.packages)
	assert.Equal(t, map[string]struct{}{"tzdata:all": {}}, parsed.heldPackages)
	assert.Equal(t, fullDPKGStatus, parsed.contents)
	assert.Contains(t, string(parsed.databaseContents), "Status: install ok installed")

	// The retained status must not alias the extraction buffer because it is
	// used later to reconstruct the temporary dpkg database verbatim.
	input[0] = 'X'
	assert.Equal(t, fullDPKGStatus, parsed.contents)
}

func TestParseDPKGStatusExcludesRemovedPackages(t *testing.T) {
	status := []byte("Package: installed\nStatus: install ok installed\nVersion: 1.0\n\nPackage: removed\nStatus: deinstall ok config-files\nVersion: 2.0\n")
	parsed, err := parseDPKGStatus(status)
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{"installed": "1.0"}, parsed.packages)
	assert.Equal(t, status, parsed.contents)
}

func TestParseDPKGStatusAllowsNotInstalledPackageWithoutVersion(t *testing.T) {
	status := []byte("Package: installed\nStatus: install ok installed\nVersion: 1.0\n\nPackage: gnupg\nStatus: purge ok not-installed\n")
	parsed, err := parseDPKGStatus(status)
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{"installed": "1.0"}, parsed.packages)
	assert.Empty(t, parsed.heldPackages)
	assert.Equal(t, status, parsed.contents)
}

func TestParseDPKGStatusAcceptsInventoryWithoutStatusFields(t *testing.T) {
	status := []byte("Package: base-files\nVersion: 13ubuntu10.2\nArchitecture: amd64\n\nPackage: libc6\nVersion: 2.39-0ubuntu8.4\nArchitecture: amd64\n")
	parsed, err := parseDPKGStatus(status)
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{
		"base-files:amd64": "13ubuntu10.2",
		"libc6:amd64":      "2.39-0ubuntu8.4",
	}, parsed.packages)
	assert.Equal(t, status, parsed.contents)
	expectedDatabase := strings.Join([]string{
		"Package: base-files",
		"Status: install ok installed",
		"Version: 13ubuntu10.2",
		"Architecture: amd64",
		"",
		"Package: libc6",
		"Status: install ok installed",
		"Version: 2.39-0ubuntu8.4",
		"Architecture: amd64",
		"",
		"",
	}, "\n")
	assert.Equal(t, expectedDatabase, string(parsed.databaseContents))
}

func TestParseDPKGStatusNormalizesCaseInsensitiveFieldsForDatabase(t *testing.T) {
	status := []byte("package: lower\nversion: 1.0\n\nPackage: existing\nstatus: install ok installed\nVersion: 2.0\n")
	parsed, err := parseDPKGStatus(status)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"existing": "2.0",
		"lower":    "1.0",
	}, parsed.packages)
	expectedDatabase := strings.Join([]string{
		"package: lower",
		"Status: install ok installed",
		"version: 1.0",
		"",
		"Package: existing",
		"status: install ok installed",
		"Version: 2.0",
		"",
		"",
	}, "\n")
	assert.Equal(t, expectedDatabase, string(parsed.databaseContents))
}

func TestFilterDPKGStatusDependenciesPreservesInstalledRelationships(t *testing.T) {
	status := []byte(strings.Join([]string{
		"Package: app",
		"Version: 1.0",
		"Architecture: amd64",
		"Depends: libfoo (= 1.0),",
		" missing-a | missing-b",
		"",
		"Package: libfoo",
		"Version: 1.0",
		"Architecture: amd64",
		"",
		"Package: provider",
		"Version: 1.0",
		"Architecture: amd64",
		"Provides: virtual-feature (= 1.0)",
		"",
		"Package: consumer",
		"Version: 1.0",
		"Architecture: amd64",
		"Pre-Depends: virtual-feature, missing-c",
		"",
	}, "\n"))
	installed := map[string]string{
		"app:amd64":      "1.0",
		"libfoo:amd64":   "1.0",
		"provider:amd64": "1.0",
		"consumer:amd64": "1.0",
	}

	filtered, err := filterDPKGStatusDependencies(status, installed, "amd64")
	require.NoError(t, err)
	text := string(filtered)
	assert.Contains(t, text, "Depends: libfoo (= 1.0)\n")
	assert.NotContains(t, text, "missing-a")
	assert.NotContains(t, text, "missing-b")
	assert.Contains(t, text, "Pre-Depends: virtual-feature\n")
	assert.NotContains(t, text, "missing-c")
}

func TestFilterDPKGStatusDependenciesCanonicalizesFieldNames(t *testing.T) {
	status := []byte(strings.Join([]string{
		"package: app",
		"version: 1.0",
		"architecture: amd64",
		"depends: virtual-feature, missing",
		"",
		"PACKAGE: provider",
		"VERSION: 1.0",
		"ARCHITECTURE: amd64",
		"PROVIDES: virtual-feature",
		"",
	}, "\n"))
	installed := map[string]string{
		"app:amd64":      "1.0",
		"provider:amd64": "1.0",
	}

	filtered, err := filterDPKGStatusDependencies(status, installed, "amd64")
	require.NoError(t, err)
	assert.Contains(t, string(filtered), "Depends: virtual-feature\n")
	assert.NotContains(t, string(filtered), "missing")
}

func TestFilterDPKGStatusDependenciesDropsUnsatisfiedVersion(t *testing.T) {
	status := []byte(strings.Join([]string{
		"Package: app", "Version: 1.0", "Architecture: amd64", "Depends: libfoo (>= 2.0)", "",
		"Package: libfoo", "Version: 1.0", "Architecture: amd64", "",
	}, "\n"))
	filtered, err := filterDPKGStatusDependencies(
		status, map[string]string{"app:amd64": "1.0", "libfoo:amd64": "1.0"}, "amd64",
	)
	require.NoError(t, err)
	assert.NotContains(t, string(filtered), "Depends: libfoo")
}

func TestFilterDPKGStatusDependenciesRejectsMalformedRelationship(t *testing.T) {
	status := []byte("Package: app\nVersion: 1.0\nArchitecture: amd64\nDepends: libfoo (>= 1.0\n")
	_, err := filterDPKGStatusDependencies(status, map[string]string{"app:amd64": "1.0", "libfoo:amd64": "1.0"}, "amd64")
	require.ErrorContains(t, err, "unbalanced relationship delimiters")
}

func TestParseDPKGStatusRetainsSameNameMultiarchInstances(t *testing.T) {
	status := []byte("Package: libc6\nStatus: install ok installed\nVersion: 2.35-1\nArchitecture: amd64\n\nPackage: libc6\nStatus: hold ok installed\nVersion: 2.35-2\nArchitecture: i386\n")
	parsed, err := parseDPKGStatus(status)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"libc6:amd64": "2.35-1",
		"libc6:i386":  "2.35-2",
	}, parsed.packages)
	assert.Equal(t, map[string]struct{}{"libc6:i386": {}}, parsed.heldPackages)
}

func TestForeignDPKGArchitectures(t *testing.T) {
	tests := []struct {
		name      string
		platform  *ocispecs.Platform
		packages  map[string]string
		want      []string
		wantError string
	}{
		{
			name:     "native and architecture independent packages",
			platform: &ocispecs.Platform{OS: "linux", Architecture: "amd64"},
			packages: map[string]string{"libc6:amd64": "1", "tzdata:all": "1"},
			want:     []string{},
		},
		{
			name:     "sorted foreign architectures",
			platform: &ocispecs.Platform{OS: "linux", Architecture: "amd64"},
			packages: map[string]string{"libc6:i386": "1", "libc6:arm64": "1", "base-files:amd64": "1"},
			want:     []string{"arm64", "i386"},
		},
		{
			name:      "unsupported target architecture",
			platform:  &ocispecs.Platform{OS: "linux", Architecture: "mips64"},
			packages:  map[string]string{"base-files:mips64": "1"},
			wantError: "unsupported target architecture",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := foreignDPKGArchitectures(tt.packages, tt.platform)
			if tt.wantError != "" {
				require.ErrorContains(t, err, tt.wantError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNormalizeParsedDPKGArchitectures(t *testing.T) {
	parsed, err := parseDPKGStatus([]byte("Package: libc6\nVersion: 2.35-1\n"))
	require.NoError(t, err)
	normalized, err := normalizeParsedDPKGArchitectures(parsed, "amd64")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"libc6:amd64": "2.35-1"}, normalized.packages)
}

func TestParseDPKGStatusErrors(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		wantErr string
	}{
		{name: "empty", status: "", wantErr: "no package paragraphs"},
		{name: "missing package", status: "Status: install ok installed\nVersion: 1.0\n", wantErr: "no Package field"},
		{name: "missing version", status: "Package: base-files\nStatus: install ok installed\n", wantErr: "no Version field"},
		{name: "invalid package", status: "Package: -option\nStatus: install ok installed\nVersion: 1.0\n", wantErr: "invalid package name"},
		{name: "invalid version", status: "Package: base-files\nStatus: install ok installed\nVersion: invalid version\n", wantErr: "invalid version"},
		{name: "invalid status", status: "Package: base-files\nStatus: installed\nVersion: 1.0\n", wantErr: "invalid status"},
		{name: "invalid architecture any", status: "Package: base-files\nVersion: 1.0\nArchitecture: any\n", wantErr: "invalid architecture"},
		{name: "invalid architecture native", status: "Package: base-files\nVersion: 1.0\nArchitecture: native\n", wantErr: "invalid architecture"},
		{name: "malformed field", status: "Package: base-files\nStatus: install ok installed\nnot-a-field\nVersion: 1.0\n", wantErr: "malformed field"},
		{name: "duplicate package", status: "Package: base-files\npackage: libc6\nVersion: 1.0\n", wantErr: "duplicate Package fields"},
		{name: "duplicate version", status: "Package: base-files\nVersion: 1.0\nVersion: 2.0\n", wantErr: "duplicate Version fields"},
		{name: "duplicate architecture", status: "Package: base-files\nVersion: 1.0\nArchitecture: amd64\nArchitecture: i386\n", wantErr: "duplicate Architecture fields"},
		{name: "duplicate status", status: "Package: base-files\nStatus: install ok installed\nStatus: hold ok installed\nVersion: 1.0\n", wantErr: "duplicate Status fields"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseDPKGStatus([]byte(tt.status))
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestParseDPKGStatusAcceptsCRLFAndNoFinalNewline(t *testing.T) {
	status := []byte("Package: base-files\r\nStatus: install ok installed\r\nVersion: 1.0")
	parsed, err := parseDPKGStatus(status)
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{"base-files": "1.0"}, parsed.packages)
	assert.Equal(t, status, parsed.contents)
}

func executeEmbeddedShellScript(t *testing.T, script []byte, env map[string]string) ([]byte, error) {
	t.Helper()

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is required for script tests")
	}
	scriptPath := filepath.Join(t.TempDir(), "script.sh")
	require.NoError(t, os.WriteFile(scriptPath, script, 0o600))
	require.NoError(t, os.Chmod(scriptPath, 0o700))

	cmd := exec.Command(sh, scriptPath)
	cmd.Env = os.Environ()
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	return cmd.CombinedOutput()
}

func runEmbeddedShellScript(t *testing.T, script []byte, env map[string]string) []byte {
	t.Helper()

	output, err := executeEmbeddedShellScript(t, script, env)
	if !assert.NoError(t, err, "script output: %s", output) {
		t.FailNow()
	}
	return output
}

func writeTestExecutable(t *testing.T, dir, name, contents string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	assert.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	assert.NoError(t, os.Chmod(path, 0o700))
	return path
}

func assertFileContent(t *testing.T, path, expected string) {
	t.Helper()
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, expected, string(contents))
}

func TestSelectDPKGUpdatesScriptOnlySelectsStrictlyNewerCandidates(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	installedPath := filepath.Join(workDir, "installed-packages")
	packagesPath := filepath.Join(workDir, "packages.txt")
	markerPath := filepath.Join(workDir, "updates.txt")
	compareLog := filepath.Join(workDir, "compare.log")

	installedData, err := marshalDPKGPackageVersions(map[string]string{
		"epoch":   "1:99.0-1",
		"equal":   "1.0-1",
		"held":    "1.0-1",
		"missing": "1.0-1",
		"newer":   "1.0~rc1-1",
		"older":   "2.0-1",
	}, map[string]struct{}{"held": {}})
	assert.NoError(t, err)
	assert.NoError(t, os.WriteFile(installedPath, installedData, 0o600))

	writeTestExecutable(t, binDir, "apt-cache", `#!/bin/sh
case "$2" in
    epoch) candidate='2:1.0-1' ;;
    equal) candidate='1.0-1' ;;
    missing) candidate='(none)' ;;
    newer) candidate='1.0-1' ;;
    older) candidate='1.9-1' ;;
    *) exit 2 ;;
esac
printf '  Candidate: %s\n' "$candidate"
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
printf '%s|%s|%s\n' "$2" "$3" "$4" >> "$COMPARE_LOG"
case "$2|$3|$4" in
    '2:1.0-1|gt|1:99.0-1'|'1.0-1|gt|1.0~rc1-1') exit 0 ;;
    '1.0-1|gt|1.0-1'|'1.9-1|gt|2.0-1') exit 1 ;;
    *) exit 2 ;;
esac
`)

	runEmbeddedShellScript(t, selectDPKGUpdatesScript, map[string]string{
		"PATH":                    binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"COMPARE_LOG":             compareLog,
		"INSTALLED_PACKAGES_FILE": installedPath,
		"UPDATE_PACKAGES_FILE":    packagesPath,
		"UPDATES_MARKER_FILE":     markerPath,
	})

	selected, err := os.ReadFile(packagesPath)
	assert.NoError(t, err)
	assert.Equal(t, "epoch\nnewer\n", string(selected))
	assert.FileExists(t, markerPath)

	comparisons, err := os.ReadFile(compareLog)
	assert.NoError(t, err)
	assert.Equal(t, strings.Join([]string{
		"2:1.0-1|gt|1:99.0-1",
		"1.0-1|gt|1.0-1",
		"1.0-1|gt|1.0~rc1-1",
		"1.9-1|gt|2.0-1",
	}, "\n")+"\n", string(comparisons))
}

func TestAptGetDownloadScriptResolvesClosureAndSkipsUnsafeVersions(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	finalizePath := filepath.Join(workDir, "finalize_dpkg_status.sh")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	aptLog := filepath.Join(workDir, "apt.log")
	installLog := filepath.Join(workDir, "install.log")

	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "usr", "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "app"), 0o755))
	statusWithDependencies := append(bytes.Clone(fullDPKGStatus), []byte(strings.Join([]string{
		"",
		"Package: tightened-dependency",
		"Status: install ok installed",
		"Version: 1.0",
		"Architecture: amd64",
	}, "\n"))...)
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), statusWithDependencies, 0o600))
	writeDPKGResolverStatusTestFile(t, resolverPath, statusWithDependencies)
	writeTestExecutable(t, filepath.Join(dpkgRoot, "bin"), "sh", "application-owned-shell")
	writeTestExecutable(t, filepath.Join(dpkgRoot, "usr", "bin"), "apt-get", "application-owned-apt")
	writeTestExecutable(t, filepath.Join(dpkgRoot, "usr", "bin"), "dpkg", "application-owned-dpkg")
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "app", "sentinel"), []byte("preserve"), 0o600))
	require.NoError(t, os.WriteFile(packagesPath, []byte("safe\ndowngrade\nbelow-fixed\n"), 0o600))
	require.NoError(t, os.WriteFile(floorsPath, []byte(strings.Join([]string{
		"base-files:amd64|13ubuntu10.2|",
		"libc6:amd64|2.39-0ubuntu8.5|",
		"tzdata:all|2025b-0ubuntu0.24.04.1|",
		"below-fixed|1.0|3.0",
		"downgrade|3.0|2.0",
		"safe|1.0|2.0",
		"tightened-dependency:amd64|1.0|",
		"",
	}, "\n")), 0o600))
	require.NoError(t, os.WriteFile(finalizePath, finalizeDPKGStatusScript, 0o600))
	require.NoError(t, os.Chmod(finalizePath, 0o700))

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
printf '%s\n' "$*" >> "$APT_LOG"
command=''
after_separator=false
download_request=''
for arg in "$@"; do
    case "$arg" in
        update|download|install) command=$arg ;;
        --) after_separator=true ;;
        *)
            if [ "$command" = install ] && [ "$after_separator" = true ]; then
                : > "$DOWNLOAD_DIR/$arg.deb"
            elif [ "$command" = download ] && [ "$after_separator" = true ]; then
                download_request=$arg
            fi
            ;;
    esac
done
case "$command" in
    update) exit 0 ;;
    download)
        package=${download_request%%:*}
        package=${package%%=*}
        : > "$PWD/$package-old.deb"
        ;;
    install)
        case " $* " in
            *" -o Dir::State::status=$DOWNLOAD_DIR/resolver-status "*) ;;
            *) echo 'missing resolver status option' >&2; exit 91 ;;
        esac
        case " $* " in
            *" -o Dir::Cache::archives=$DOWNLOAD_DIR "*) ;;
            *) echo 'missing archive directory option' >&2; exit 92 ;;
        esac
        case " $* " in *" --download-only "*) ;; *) echo 'missing --download-only' >&2; exit 93 ;; esac
        case " $* " in *" --fix-broken "*) echo 'must not repair unrelated installed dependencies' >&2; exit 94 ;; esac
        case " $* " in *" --no-install-recommends "*) ;; *) echo 'missing --no-install-recommends' >&2; exit 95 ;; esac
        case " $* " in
            *" install -- safe downgrade below-fixed "*)
                : > "$DOWNLOAD_DIR/new-dependency.deb"
                : > "$DOWNLOAD_DIR/tightened-dependency.deb"
                : > "$DOWNLOAD_DIR/rejected-only-dependency.deb"
                ;;
            *" install -- safe "*)
                : > "$DOWNLOAD_DIR/new-dependency.deb"
                : > "$DOWNLOAD_DIR/tightened-dependency.deb"
                ;;
            *) echo "unexpected selected packages: $*" >&2; exit 96 ;;
        esac
        grep -q '^Status: hold ok installed$' "$DPKG_ROOT/var/lib/dpkg/status"
        ! grep -q '^Depends:' "$DOWNLOAD_DIR/resolver-status"
        ;;
    *) echo "unexpected apt-get command: $*" >&2; exit 94 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
case "$1" in
    -R)
        mkdir -p "$3/DEBIAN"
        exit 0
        ;;
    -b)
        : > "$3"
        exit 0
        ;;
    -f)
        package=${2##*/}
        package=${package%.deb}
        package=${package%-old}
        old=false
        case "$2" in */original-archives/*) old=true ;; esac
        case "$3" in
            Package) printf '%s\n' "$package" ;;
            Architecture) printf 'amd64\n' ;;
            Version)
                if [ "$old" = true ]; then
                    case "$package" in safe|tightened-dependency) printf '1.0\n' ;; *) exit 2 ;; esac
                    exit 0
                fi
                case "$package" in
                    safe) printf '2.1\n' ;;
                    downgrade) printf '2.5\n' ;;
                    below-fixed) printf '2.0\n' ;;
                    new-dependency) printf '1.0\n' ;;
                    rejected-only-dependency) printf '1.0\n' ;;
                    tightened-dependency) printf '2.0\n' ;;
                    *) exit 2 ;;
                esac
                ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.1|ge|1.0'|'2.1|ge|2.0'|'2.5|ge|2.0'|'2.0|ge|1.0') exit 0 ;;
        '2.5|ge|3.0'|'2.0|ge|3.0') exit 1 ;;
        *) exit 2 ;;
    esac
fi
case " $* " in
    *" --unpack "*)
        root=''
        archive=''
        for arg in "$@"; do
            case "$arg" in --root=*) root=${arg#--root=} ;; *.deb) archive=$arg ;; esac
        done
        package=${archive##*/}
        package=${package%-amd64.deb}
        mkdir -p "$root/var/lib/dpkg/info"
        : > "$root/var/lib/dpkg/info/$package.list"
        exit 0
        ;;
esac
printf '%s\n' "$*" >> "$INSTALL_LOG"
`)
	writeTestExecutable(t, binDir, "busybox", "#!/bin/sh\n[ \"$1\" = --list ] && printf 'sh\\nsed\\ngrep\\nawk\\n'\n")

	runEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                 "true",
		"UPDATE_ALL":                    "false",
		"DPKG_ROOT":                     dpkgRoot,
		"DOWNLOAD_DIR":                  downloadDir,
		"PACKAGES_FILE":                 packagesPath,
		"RESOLVER_STATUS_FILE":          resolverPath,
		"VERSION_FLOORS_FILE":           floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":   finalizePath,
		"DPKG_INSTALLATION_MODE":        dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":            "",
		"ALLOW_BUSYBOX_LIFECYCLE_SHELL": "true",
		"ALLOW_REGULAR_DEV_NULL":        "true",
		"TARGET_DPKG_ARCH":              "amd64",
		"STATUSD_FILE_MAP":              "{}",
		"APT_LOG":                       aptLog,
		"INSTALL_LOG":                   installLog,
		"BUSYBOX":                       filepath.Join(binDir, "busybox"),
	})

	aptCalls, err := os.ReadFile(aptLog)
	require.NoError(t, err)
	assert.Contains(t, string(aptCalls), "install -- safe downgrade below-fixed")
	assert.Contains(t, string(aptCalls), "install -- safe")
	assert.Contains(t, string(aptCalls), "download -- safe:amd64=1.0")
	assert.Contains(t, string(aptCalls), "download -- tightened-dependency:amd64=1.0")

	installArgs, err := os.ReadFile(installLog)
	require.NoError(t, err)
	assert.Contains(t, string(installArgs), "safe.deb")
	assert.Contains(t, string(installArgs), "new-dependency.deb")
	assert.Contains(t, string(installArgs), "tightened-dependency.deb")
	assert.NotContains(t, string(installArgs), "rejected-only-dependency.deb")
	assert.NotContains(t, string(installArgs), "downgrade.deb")
	assert.NotContains(t, string(installArgs), "below-fixed.deb")
	assert.FileExists(t, filepath.Join(downloadDir, "safe.deb"))
	assert.FileExists(t, filepath.Join(downloadDir, "new-dependency.deb"))
	assert.FileExists(t, filepath.Join(downloadDir, "tightened-dependency.deb"))
	assert.NoFileExists(t, filepath.Join(downloadDir, "rejected-only-dependency.deb"))
	assert.NoFileExists(t, filepath.Join(downloadDir, "downgrade.deb"))
	assert.NoFileExists(t, filepath.Join(downloadDir, "below-fixed.deb"))

	manifest, err := os.ReadFile(filepath.Join(dpkgRoot, "manifest"))
	require.NoError(t, err)
	manifestPackages, err := dpkgParseResultsManifest(manifest)
	require.NoError(t, err)
	assert.Equal(t, "1.0", manifestPackages["new-dependency:amd64"])
	assert.Equal(t, "2.0", manifestPackages["tightened-dependency:amd64"])
	errorPkgs, err := validateDebianPackageVersions(
		unversioned.UpdatePackages{
			{Name: "safe", FixedVersion: "2.0"},
			{Name: "downgrade", FixedVersion: "2.0"},
			{Name: "below-fixed", FixedVersion: "3.0"},
		},
		map[string]string{"safe:amd64": "1.0", "downgrade:amd64": "3.0", "below-fixed:amd64": "1.0"},
		VersionComparer{isValidDebianVersion, isLessThanDebianVersion},
		manifest,
		true,
		"amd64",
	)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"downgrade", "below-fixed"}, errorPkgs)

	status, err := os.ReadFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"))
	require.NoError(t, err)
	assert.Equal(t, bytes.TrimSpace(statusWithDependencies), bytes.TrimSpace(status))
	assert.Contains(t, string(status), "Status: hold ok installed")
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status.d"))
	assert.FileExists(t, filepath.Join(dpkgRoot, "bin", "sh"))
	assert.FileExists(t, filepath.Join(dpkgRoot, "usr", "bin", "apt-get"))
	assert.FileExists(t, filepath.Join(dpkgRoot, "usr", "bin", "dpkg"))
	assertFileContent(t, filepath.Join(dpkgRoot, "bin", "sh"), "application-owned-shell")
	assertFileContent(t, filepath.Join(dpkgRoot, "usr", "bin", "apt-get"), "application-owned-apt")
	assertFileContent(t, filepath.Join(dpkgRoot, "usr", "bin", "dpkg"), "application-owned-dpkg")
	assert.FileExists(t, filepath.Join(dpkgRoot, "app", "sentinel"))
}

func TestAptGetDownloadScriptRemovesFilesMissingFromUpdatedPackage(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	finalizePath := filepath.Join(workDir, "finalize_dpkg_status.sh")
	statusPath := filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status")
	oldKeptPath := filepath.Join(dpkgRoot, "usr", "lib", "app", "kept")
	obsoletePath := filepath.Join(dpkgRoot, "usr", "lib", "app", "obsolete")
	introducedToolPath := filepath.Join(dpkgRoot, "usr", "bin", "tee")
	placeholderToolPath := filepath.Join(dpkgRoot, "usr", "local", "bin", "tee")

	status := []byte("Package: app\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n")
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "triggers"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(oldKeptPath), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(introducedToolPath), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(placeholderToolPath), 0o755))
	require.NoError(t, os.Symlink("/usr/bin", filepath.Join(dpkgRoot, "bin")))
	writeDPKGTestFile(t, statusPath, status, 0o600)
	writeDPKGResolverStatusTestFile(t, resolverPath, status)
	writeDPKGTestFile(t, oldKeptPath, []byte("old-kept"), 0o644)
	writeDPKGTestFile(t, obsoletePath, []byte("obsolete"), 0o644)
	require.NoError(t, os.Symlink("/bin/sh", placeholderToolPath))
	writeDPKGTestFile(t, packagesPath, []byte("app:amd64\n"), 0o600)
	writeDPKGTestFile(t, floorsPath, []byte("app:amd64|1.0|2.0\n"), 0o600)
	writeDPKGTestFile(t, finalizePath, finalizeDPKGStatusScript, 0o700)

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
for arg in "$@"; do
    case "$arg" in update|download|install) command=$arg ;; esac
done
case "$command" in
    update) exit 0 ;;
    install) : > "$DOWNLOAD_DIR/app.deb" ;;
    download) : > "$PWD/app-old.deb" ;;
    *) exit 91 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
archive=$2
case "$1" in
    -R)
        mkdir -p "$3/DEBIAN" "$3/usr/lib/app" "$3/usr/bin" "$3/usr/local/bin"
        case "$archive" in
            */original-archives/*)
                printf old-kept > "$3/usr/lib/app/kept"
                printf obsolete > "$3/usr/lib/app/obsolete"
                ;;
            *)
                printf new-kept > "$3/usr/lib/app/kept"
                ;;
        esac
        printf packaged-tool > "$3/usr/bin/tee"
        printf packaged-tool > "$3/usr/local/bin/tee"
        chmod 755 "$3/usr/bin/tee" "$3/usr/local/bin/tee"
        ;;
    -b)
        mkdir -p "$3.contents"
        cp -R "$2/." "$3.contents/"
        : > "$3"
        ;;
    -f)
        case "$3" in
            Package) printf 'app\n' ;;
            Architecture) printf 'amd64\n' ;;
            Version)
                case "$archive" in */original-archives/*) printf '1.0\n' ;; *) printf '2.0\n' ;; esac
                ;;
            Depends|Pre-Depends|Breaks|Conflicts|Multi-Arch|Provides) exit 0 ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.0|ge|1.0'|'2.0|ge|2.0') exit 0 ;;
        *) exit 2 ;;
    esac
fi

root=''
action=''
archive=''
for arg in "$@"; do
    case "$arg" in
        --root=*) root=${arg#--root=} ;;
        --unpack|--install) action=$arg ;;
        *.deb) archive=$arg ;;
    esac
done
payload=$archive.contents
case "$action" in
    --unpack)
        mkdir -p "$root/var/lib/dpkg/info"
        (
            cd "$payload"
            find . -mindepth 1 ! -path './DEBIAN' ! -path './DEBIAN/*' -print | sed 's#^\.##'
        ) > "$root/var/lib/dpkg/info/app.list"
        ;;
    --install)
        new_paths=$(mktemp)
        (
            cd "$payload"
            find . -mindepth 1 ! -path './DEBIAN' ! -path './DEBIAN/*' -print | sed 's#^\.##'
        ) > "$new_paths"
        while IFS= read -r old_path || [ -n "$old_path" ]; do
            [ -n "$old_path" ] || continue
            if grep -Fxq "$old_path" "$new_paths"; then continue; fi
            target=$root$old_path
            if [ -d "$target" ] && [ ! -L "$target" ]; then rmdir "$target" 2>/dev/null || true
            else rm -f "$target"
            fi
        done < "$root/var/lib/dpkg/info/app.list"
        cp -R "$payload/usr/." "$root/usr/"
        cat > "$root/var/lib/dpkg/status" <<'EOF'
Package: app
Status: install ok installed
Version: 2.0
Architecture: amd64
EOF
        ;;
    *) exit 92 ;;
esac
`)

	runEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                 "false",
		"UPDATE_ALL":                    "false",
		"DPKG_ROOT":                     dpkgRoot,
		"DOWNLOAD_DIR":                  downloadDir,
		"PACKAGES_FILE":                 packagesPath,
		"RESOLVER_STATUS_FILE":          resolverPath,
		"VERSION_FLOORS_FILE":           floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":   finalizePath,
		"DPKG_INSTALLATION_MODE":        dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":            "",
		"MISSING_DPKG_TOOLS":            "tee",
		"TARGET_TOOL_PATHS":             "/bin:/usr/local/bin",
		"ALLOW_BUSYBOX_LIFECYCLE_SHELL": "true",
		"ALLOW_REGULAR_DEV_NULL":        "true",
		"TARGET_DPKG_ARCH":              "amd64",
		"STATUSD_FILE_MAP":              "{}",
	})

	assertFileContent(t, oldKeptPath, "new-kept")
	assert.NoFileExists(t, obsoletePath)
	assert.NoFileExists(t, introducedToolPath)
	placeholderInfo, err := os.Lstat(placeholderToolPath)
	require.NoError(t, err)
	assert.True(t, placeholderInfo.Mode()&fs.ModeSymlink != 0)
	placeholderTarget, err := os.Readlink(placeholderToolPath)
	require.NoError(t, err)
	assert.Equal(t, "/bin/sh", placeholderTarget)
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"))
	updatedStatus, err := os.ReadFile(statusPath)
	require.NoError(t, err)
	assert.Equal(t, "Package: app\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64", strings.TrimSpace(string(updatedStatus)))
}

func TestAptGetDownloadScriptRejectsDirectLifecyclePackageBeforeTargetMutation(t *testing.T) {
	tests := []struct {
		name      string
		selection string
		updateAll string
	}{
		{name: "targeted qualified selection", selection: "dpkg:amd64\n", updateAll: "false"},
		{name: "comprehensive unqualified selection", selection: "dpkg\n", updateAll: "true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binDir := t.TempDir()
			workDir := t.TempDir()
			downloadDir := filepath.Join(workDir, "downloads")
			dpkgRoot := filepath.Join(workDir, "rootfs")
			packagesPath := filepath.Join(workDir, "packages.txt")
			toolMarker := filepath.Join(workDir, "tool-ran")
			finalizeMarker := filepath.Join(workDir, "finalize-ran")
			statusPath := filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status")
			manifestPath := filepath.Join(dpkgRoot, "manifest")
			sentinelPath := filepath.Join(dpkgRoot, "app", "sentinel")

			require.NoError(t, os.MkdirAll(filepath.Dir(statusPath), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Dir(sentinelPath), 0o755))
			writeDPKGTestFile(t, statusPath, []byte("Package: dpkg\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n"), 0o640)
			writeDPKGTestFile(t, manifestPath, []byte("original-manifest"), 0o600)
			writeDPKGTestFile(t, sentinelPath, []byte("application-data"), 0o640)
			require.NoError(t, os.WriteFile(packagesPath, []byte(tt.selection), 0o600))

			toolScript := "#!/bin/sh\n: > \"$TOOL_MARKER\"\nexit 97\n"
			for _, tool := range []string{"apt-get", "dpkg", "dpkg-deb"} {
				writeTestExecutable(t, binDir, tool, toolScript)
			}
			finalizePath := writeTestExecutable(t, workDir, "finalize.sh", "#!/bin/sh\n: > \"$FINALIZE_MARKER\"\n")

			output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
				"PATH":                        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"IGNORE_ERRORS":               "true",
				"UPDATE_ALL":                  tt.updateAll,
				"DPKG_ROOT":                   dpkgRoot,
				"DOWNLOAD_DIR":                downloadDir,
				"PACKAGES_FILE":               packagesPath,
				"FINALIZE_DPKG_STATUS_SCRIPT": finalizePath,
				"DPKG_INSTALLATION_MODE":      dpkgInstallationModeExternalFullStatus.String(),
				"LIFECYCLE_PACKAGES":          externalFullStatusLifecyclePackageList,
				"TOOL_MARKER":                 toolMarker,
				finalizeMarkerEnv:             finalizeMarker,
			})
			require.Error(t, err)
			assert.Contains(t, string(output), "cannot safely update lifecycle package dpkg")
			assertFileContent(t, manifestPath, "original-manifest")
			assertFileContent(t, statusPath, "Package: dpkg\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n")
			assertFileContent(t, sentinelPath, "application-data")
			assert.NoFileExists(t, toolMarker)
			assert.NoFileExists(t, finalizeMarker)

			manifestInfo, statErr := os.Stat(manifestPath)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o600), manifestInfo.Mode().Perm())
			statusInfo, statErr := os.Stat(statusPath)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o640), statusInfo.Mode().Perm())
		})
	}
}

//nolint:goconst // Shell environment names intentionally mirror the script contract across tests.
func TestAptGetDownloadScriptRestoresTransientLifecycleDependency(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	statusPath := filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status")

	originalStatus := []byte(strings.Join([]string{
		"Package: app",
		"Status: install ok installed",
		"Version: 1.0",
		"Architecture: amd64",
		"Depends: dash (>= 1.0)",
		"",
		"Package: dash",
		"Status: install ok installed",
		"Version: 1.0",
		"Architecture: amd64",
		"",
	}, "\n"))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "triggers"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "usr", "lib"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "bin"), 0o755))
	writeDPKGTestFile(t, statusPath, originalStatus, 0o600)
	writeDPKGResolverStatusTestFile(t, resolverPath, originalStatus)
	writeDPKGTestFile(t, filepath.Join(dpkgRoot, "usr", "lib", "app"), []byte("old-app"), 0o644)
	writeDPKGTestFile(t, filepath.Join(dpkgRoot, "bin", "sh"), []byte("application-owned-shell"), 0o700)
	require.NoError(t, os.WriteFile(packagesPath, []byte("app:amd64\n"), 0o600))
	require.NoError(t, os.WriteFile(floorsPath, []byte("app:amd64|1.0|2.0\ndash:amd64|1.0|\n"), 0o600))

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
for arg in "$@"; do
    case "$arg" in update|download|install) command=$arg ;; esac
done
case "$command" in
    update) exit 0 ;;
    install)
        : > "$DOWNLOAD_DIR/app.deb"
        : > "$DOWNLOAD_DIR/dash.deb"
        ;;
    download) : > "$PWD/app-old.deb" ;;
    *) exit 91 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
package=${2##*/}
package=${package%.deb}
package=${package%-old}
old=false
case "$2" in */original-archives/*) old=true ;; esac
case "$1" in
    -R)
        mkdir -p "$3/DEBIAN"
        case "$package" in
            app)
                mkdir -p "$3/usr/lib"
                printf 'new-app' > "$3/usr/lib/app"
                ;;
            dash)
                mkdir -p "$3/bin"
                printf 'transient-dash' > "$3/bin/dash"
                printf 'transient-shell' > "$3/bin/sh"
                ;;
            *) exit 2 ;;
        esac
        ;;
    -b)
        rm -rf "$3.contents"
        mkdir -p "$3.contents"
        cp -R "$2/." "$3.contents/"
        : > "$3"
        ;;
    -f)
        case "$3" in
            Package) printf '%s\n' "$package" ;;
            Architecture) printf 'amd64\n' ;;
            Version) if [ "$old" = true ]; then printf '1.0\n'; else printf '2.0\n'; fi ;;
            Depends) [ "$package" = app ] && printf 'dash (>= 1.0)\n' ;;
            Pre-Depends|Multi-Arch|Provides) exit 0 ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.0|ge|1.0'|'2.0|ge|2.0'|'1.0|ge|1.0'|'1.0|lt|2.0') exit 0 ;;
        '1.0|lt|1.0') exit 1 ;;
        *) exit 2 ;;
    esac
fi
case " $* " in
    *" --unpack "*)
        root=''
        for arg in "$@"; do case "$arg" in --root=*) root=${arg#--root=} ;; esac; done
        mkdir -p "$root/var/lib/dpkg/info"
        : > "$root/var/lib/dpkg/info/app.list"
        exit 0
        ;;
esac
for arg in "$@"; do
    case "$arg" in
        *.deb)
            payload=$arg.contents
            [ -d "$payload" ] || exit 92
            (
                cd "$payload"
                find . -mindepth 1 ! -path './DEBIAN' ! -path './DEBIAN/*' -print
            ) | while IFS= read -r path; do
                source=$payload/${path#./}
                target=$DPKG_ROOT/${path#./}
                if [ -d "$source" ] && [ ! -L "$source" ]; then
                    mkdir -p "$target"
                else
                    mkdir -p "$(dirname "$target")"
                    cp -a "$source" "$target"
                fi
            done
            ;;
    esac
done
cat > "$DPKG_ROOT/var/lib/dpkg/status" <<'EOF'
Package: app
Status: install ok installed
Version: 2.0
Architecture: amd64
Depends: dash (>= 1.0)

Package: dash
Status: install ok installed
Version: 2.0
Architecture: amd64
EOF
`)
	writeTestExecutable(t, binDir, "busybox", `#!/bin/sh
case "$1" in
    --list) printf 'sh\nsed\ngrep\nawk\n' ;;
    stat) printf '755|%s|%s\n' "$(id -u)" "$(id -g)" ;;
    *) exit 2 ;;
esac
`)

	output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":               "false",
		"UPDATE_ALL":                  "false",
		"DPKG_ROOT":                   dpkgRoot,
		"DOWNLOAD_DIR":                downloadDir,
		"PACKAGES_FILE":               packagesPath,
		"RESOLVER_STATUS_FILE":        resolverPath,
		"VERSION_FLOORS_FILE":         floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT": writeTestExecutable(t, workDir, "finalize.sh", string(finalizeDPKGStatusScript)),
		"DPKG_INSTALLATION_MODE":      dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":          "dash",
		"TARGET_DPKG_ARCH":            "amd64",
		"STATUSD_FILE_MAP":            "{}",
		"BUSYBOX":                     filepath.Join(binDir, "busybox"),
	})
	require.NoError(t, err, "script output: %s", output)

	assertFileContent(t, filepath.Join(dpkgRoot, "usr", "lib", "app"), "new-app")
	assertFileContent(t, filepath.Join(dpkgRoot, "bin", "sh"), "application-owned-shell")
	assert.NoFileExists(t, filepath.Join(dpkgRoot, "bin", "dash"))
	updatedStatus, err := os.ReadFile(statusPath)
	require.NoError(t, err)
	parsedStatus, err := parseDPKGStatus(updatedStatus)
	require.NoError(t, err)
	assert.Equal(t, "2.0", parsedStatus.packages["app:amd64"])
	assert.Equal(t, "1.0", parsedStatus.packages["dash:amd64"])
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"))
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "triggers"))

	manifest, err := os.ReadFile(filepath.Join(dpkgRoot, "manifest"))
	require.NoError(t, err)
	manifestPackages, err := dpkgParseResultsManifest(manifest)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"app:amd64": "2.0"}, manifestPackages)
}

func TestAptGetDownloadScriptValidatesDependencyArchitectures(t *testing.T) {
	const (
		dependencyPackage          = "dependency"
		dependencyNative           = "dependency:native"
		dependencyI386             = "dependency:i386"
		multiArchAllowed           = "allowed"
		virtualDependency          = "virtual-dependency"
		virtualDependencyAny       = "virtual-dependency:any"
		virtualDependencyQualified = "virtual-dependency:amd64"
		missingVirtualDependency   = "missing-virtual-dependency"
	)
	tests := []struct {
		name                       string
		sourceArchitecture         string
		dependencyClause           string
		installedArchitecture      string
		installedMultiArch         string
		installedProvides          string
		installedStatus            string
		omitInstalledFloor         bool
		sourceMultiArch            string
		sourceProvides             string
		originalSourceArchitecture string
		originalDependencyClause   string
		originalSourceProvides     string
		wantUnresolved             bool
	}{
		{
			name:                  "unqualified dependency accepts source architecture",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyPackage,
			installedArchitecture: "amd64",
		},
		{
			name:                  "compact version constraint is accepted",
			sourceArchitecture:    "amd64",
			dependencyClause:      "dependency (>=1.0)",
			installedArchitecture: "amd64",
		},
		{
			name:                  "unqualified dependency rejects foreign architecture",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyPackage,
			installedArchitecture: "i386",
			wantUnresolved:        true,
		},
		{
			name:                  "architecture all source uses target architecture",
			sourceArchitecture:    dpkgArchitectureAll,
			dependencyClause:      dependencyPackage,
			installedArchitecture: "amd64",
		},
		{
			name:                  "architecture all source rejects foreign architecture",
			sourceArchitecture:    dpkgArchitectureAll,
			dependencyClause:      dependencyPackage,
			installedArchitecture: "i386",
			wantUnresolved:        true,
		},
		{
			name:                  "native qualifier accepts target architecture",
			sourceArchitecture:    dpkgArchitectureAll,
			dependencyClause:      dependencyNative,
			installedArchitecture: "amd64",
		},
		{
			name:                  "native qualifier rejects foreign architecture",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyNative,
			installedArchitecture: "i386",
			wantUnresolved:        true,
		},
		{
			name:                  "unqualified dependency accepts multi-arch foreign provider",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyPackage,
			installedArchitecture: "i386",
			installedMultiArch:    "foreign",
		},
		{
			name:                  "any qualifier rejects package without multi-arch allowed",
			sourceArchitecture:    "amd64",
			dependencyClause:      "dependency:any",
			installedArchitecture: "i386",
			wantUnresolved:        true,
		},
		{
			name:                  "any qualifier accepts multi-arch allowed provider",
			sourceArchitecture:    "amd64",
			dependencyClause:      "dependency:any",
			installedArchitecture: "i386",
			installedMultiArch:    multiArchAllowed,
		},
		{
			name:                  "explicit qualifier accepts matching architecture",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyI386,
			installedArchitecture: "i386",
		},
		{
			name:                  "explicit qualifier rejects nonmatching architecture",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyI386,
			installedArchitecture: "amd64",
			wantUnresolved:        true,
		},
		{
			name:                  "architecture all dependency satisfies native qualifier",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyNative,
			installedArchitecture: dpkgArchitectureAll,
		},
		{
			name:                  "architecture all dependency does not satisfy foreign qualifier",
			sourceArchitecture:    "amd64",
			dependencyClause:      dependencyI386,
			installedArchitecture: dpkgArchitectureAll,
			wantUnresolved:        true,
		},
		{
			name:                  "architecture all dependency does not satisfy foreign source architecture",
			sourceArchitecture:    "i386",
			dependencyClause:      dependencyPackage,
			installedArchitecture: dpkgArchitectureAll,
			wantUnresolved:        true,
		},
		{
			name:                  "architecture all dependency satisfies explicit target qualifier",
			sourceArchitecture:    "i386",
			dependencyClause:      "dependency:amd64",
			installedArchitecture: dpkgArchitectureAll,
		},
		{
			name:                  "retained provider preserves multi-arch allowed metadata",
			sourceArchitecture:    "i386",
			sourceMultiArch:       multiArchAllowed,
			sourceProvides:        virtualDependency,
			dependencyClause:      virtualDependencyAny,
			installedArchitecture: "amd64",
		},
		{
			name:                  "explicit retained provide qualifier does not synthesize any",
			sourceArchitecture:    "amd64",
			sourceMultiArch:       multiArchAllowed,
			sourceProvides:        virtualDependencyQualified,
			dependencyClause:      virtualDependencyAny,
			installedArchitecture: "amd64",
			wantUnresolved:        true,
		},
		{
			name:                  "explicit any provide requires provider multi-arch allowed",
			sourceArchitecture:    "amd64",
			sourceProvides:        virtualDependencyAny,
			dependencyClause:      virtualDependencyAny,
			installedArchitecture: "amd64",
			wantUnresolved:        true,
		},
		{
			name:                  "explicit any provide accepts provider multi-arch allowed",
			sourceArchitecture:    "amd64",
			sourceMultiArch:       multiArchAllowed,
			sourceProvides:        virtualDependencyAny,
			dependencyClause:      virtualDependencyAny,
			installedArchitecture: "amd64",
		},
		{
			name:                  "explicit any foreign provider does not satisfy unqualified dependency",
			sourceArchitecture:    "amd64",
			dependencyClause:      virtualDependency,
			installedArchitecture: "i386",
			installedMultiArch:    multiArchAllowed,
			installedProvides:     virtualDependencyAny,
			wantUnresolved:        true,
		},
		{
			name:                     "satisfied original clause is not exempt after provider removal",
			sourceArchitecture:       "amd64",
			dependencyClause:         virtualDependency,
			installedArchitecture:    "amd64",
			originalDependencyClause: virtualDependency,
			originalSourceProvides:   virtualDependency,
			wantUnresolved:           true,
		},
		{
			name:                     "already unresolved original clause remains grandfathered",
			sourceArchitecture:       "amd64",
			dependencyClause:         missingVirtualDependency,
			installedArchitecture:    "amd64",
			originalDependencyClause: missingVirtualDependency,
		},
		{
			name:                       "original dependency exemption is source architecture specific",
			sourceArchitecture:         "i386",
			dependencyClause:           dependencyPackage,
			installedArchitecture:      "amd64",
			originalSourceArchitecture: "amd64",
			originalDependencyClause:   dependencyPackage,
			wantUnresolved:             true,
		},
		{
			name:                  "removed virtual provider is ignored",
			sourceArchitecture:    "amd64",
			dependencyClause:      virtualDependency,
			installedArchitecture: "amd64",
			installedStatus:       "deinstall ok config-files",
			installedProvides:     virtualDependency,
			omitInstalledFloor:    true,
			wantUnresolved:        true,
		},
		{
			name:                  "unchanged virtual provider inherits multi-arch foreign metadata",
			sourceArchitecture:    "amd64",
			dependencyClause:      virtualDependency,
			installedArchitecture: "i386",
			installedMultiArch:    "foreign",
			installedProvides:     virtualDependency,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, err := runAptGetDownloadRelationshipTest(t, &aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:         tt.sourceArchitecture,
				dependencyClause:           tt.dependencyClause,
				installedArchitecture:      tt.installedArchitecture,
				installedMultiArch:         tt.installedMultiArch,
				installedProvides:          tt.installedProvides,
				installedStatus:            tt.installedStatus,
				omitInstalledFloor:         tt.omitInstalledFloor,
				sourceMultiArch:            tt.sourceMultiArch,
				sourceProvides:             tt.sourceProvides,
				originalSourceArchitecture: tt.originalSourceArchitecture,
				originalDependencyClause:   tt.originalDependencyClause,
				originalSourceProvides:     tt.originalSourceProvides,
			})
			if tt.wantUnresolved {
				require.Error(t, err)
				assert.Contains(t, string(output), "package app has unresolved final dependency clause '"+tt.dependencyClause+"'")
				return
			}
			require.NoError(t, err, "script output: %s", output)
		})
	}
}

func TestAptGetDownloadScriptAcceptsCaseInsensitiveStatusFields(t *testing.T) {
	output, err := runAptGetDownloadRelationshipTest(t, &aptGetDownloadRelationshipTestOptions{
		sourceArchitecture:        "amd64",
		dependencyClause:          "dependency",
		installedArchitecture:     "amd64",
		installedProvides:         "virtual-dependency",
		lowercaseStatusFieldNames: true,
	})
	require.NoError(t, err, "script output: %s", output)
}

func TestAptGetDownloadScriptValidatesNegativeRelationships(t *testing.T) {
	const virtualApp = "virtual-app"
	tests := []struct {
		name      string
		options   aptGetDownloadRelationshipTestOptions
		wantError string
	}{
		{
			name: "breaks matching final version",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				breaksClause:          "dependency (<< 2.0)",
			},
			wantError: "final Breaks relationship",
		},
		{
			name: "compact breaks constraint",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				breaksClause:          "dependency (<<2.0)",
			},
			wantError: "final Breaks relationship",
		},
		{
			name: "breaks nonmatching final version",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				breaksClause:          "dependency (<< 1.0)",
			},
		},
		{
			name: "conflicts matching final package",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				conflictsClause:       "dependency",
			},
			wantError: "final Conflicts relationship",
		},
		{
			name: "unqualified conflict matches foreign architecture",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "i386",
				conflictsClause:       "dependency",
			},
			wantError: "final Conflicts relationship",
		},
		{
			name: "all to native transition retires original provider",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:         "amd64",
				originalSourceArchitecture: dpkgArchitectureAll,
				installedArchitecture:      "amd64",
				originalSourceProvides:     virtualApp,
				installedDepends:           virtualApp,
			},
			wantError: "package dependency has unresolved final dependency clause",
		},
		{
			name: "unchanged package conflict is validated",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				installedConflicts:    "app (>= 2.0)",
			},
			wantError: "package dependency has final Conflicts relationship",
		},
		{
			name: "self-provided conflict excludes source package",
			options: aptGetDownloadRelationshipTestOptions{
				sourceArchitecture:    "amd64",
				installedArchitecture: "amd64",
				sourceProvides:        virtualApp,
				conflictsClause:       virtualApp,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output, err := runAptGetDownloadRelationshipTest(t, &tt.options)
			if tt.wantError != "" {
				require.Error(t, err, "script output: %s", output)
				assert.Contains(t, string(output), tt.wantError)
				return
			}
			require.NoError(t, err, "script output: %s", output)
		})
	}
}

type aptGetDownloadRelationshipTestOptions struct {
	sourceArchitecture         string
	dependencyClause           string
	breaksClause               string
	conflictsClause            string
	installedArchitecture      string
	installedMultiArch         string
	installedProvides          string
	installedStatus            string
	omitInstalledFloor         bool
	sourceMultiArch            string
	sourceProvides             string
	originalSourceArchitecture string
	originalDependencyClause   string
	originalSourceProvides     string
	installedDepends           string
	installedBreaks            string
	installedConflicts         string
	lowercaseStatusFieldNames  bool
}

func runAptGetDownloadRelationshipTest(t *testing.T, options *aptGetDownloadRelationshipTestOptions) ([]byte, error) {
	t.Helper()

	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	finalizePath := filepath.Join(workDir, "finalize.sh")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	originalSourceArchitecture := options.originalSourceArchitecture
	if originalSourceArchitecture == "" {
		originalSourceArchitecture = options.sourceArchitecture
	}
	installedStatus := options.installedStatus
	if installedStatus == "" {
		installedStatus = "install ok installed"
	}
	statusFields := []string{
		"Package: app",
		"Status: install ok installed",
		"Version: 1.0",
		"Architecture: " + originalSourceArchitecture,
	}
	if options.originalDependencyClause != "" {
		statusFields = append(statusFields, "Depends: "+options.originalDependencyClause)
	}
	if options.originalSourceProvides != "" {
		statusFields = append(statusFields, "Provides: "+options.originalSourceProvides)
	}
	statusFields = append(statusFields,
		"",
		"Package: dependency",
		"Status: "+installedStatus,
		"Version: 1.0",
		"Architecture: "+options.installedArchitecture,
	)
	if options.installedMultiArch != "" {
		statusFields = append(statusFields, "Multi-Arch: "+options.installedMultiArch)
	}
	if options.installedDepends != "" {
		statusFields = append(statusFields, "Depends: "+options.installedDepends)
	}
	if options.installedProvides != "" {
		statusFields = append(statusFields, "Provides: "+options.installedProvides)
	}
	if options.installedBreaks != "" {
		statusFields = append(statusFields, "Breaks: "+options.installedBreaks)
	}
	if options.installedConflicts != "" {
		statusFields = append(statusFields, "Conflicts: "+options.installedConflicts)
	}
	statusFields = append(statusFields, "")
	if options.lowercaseStatusFieldNames {
		for index, field := range statusFields {
			name, value, ok := strings.Cut(field, ":")
			if ok {
				statusFields[index] = strings.ToLower(name) + ":" + value
			}
		}
	}
	status := []byte(strings.Join(statusFields, "\n"))

	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "triggers"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), status, 0o600))
	writeDPKGResolverStatusTestFile(t, resolverPath, status)
	require.NoError(t, os.WriteFile(packagesPath, []byte("app:"+originalSourceArchitecture+"\n"), 0o600))
	floors := []string{"app:" + originalSourceArchitecture + "|1.0|2.0"}
	if !options.omitInstalledFloor {
		floors = append(floors, "dependency:"+options.installedArchitecture+"|1.0|")
	}
	require.NoError(t, os.WriteFile(floorsPath, []byte(strings.Join(append(floors, ""), "\n")), 0o600))
	writeTestExecutable(t, workDir, "finalize.sh", "#!/bin/sh\nexit 0\n")

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
for arg in "$@"; do
    case "$arg" in update|download|install) command=$arg ;; esac
done
case "$command" in
    update) exit 0 ;;
    install) : > "$DOWNLOAD_DIR/app.deb" ;;
    download) : > "$PWD/app-old.deb" ;;
    *) exit 91 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
archive=$2
case "$1" in
    -R)
        mkdir -p "$3/DEBIAN" "$3/usr/lib"
        : > "$3/usr/lib/app"
        ;;
    -b) : > "$3" ;;
    -f)
        case "$3" in
            Package) printf 'app\n' ;;
            Architecture) printf '%s\n' "$SOURCE_ARCHITECTURE" ;;
            Version)
                case "$archive" in */original-archives/*) printf '1.0\n' ;; *) printf '2.0\n' ;; esac
                ;;
            Depends) printf '%s\n' "$DEPENDENCY_CLAUSE" ;;
            Breaks) printf '%s\n' "$BREAKS_CLAUSE" ;;
            Conflicts) printf '%s\n' "$CONFLICTS_CLAUSE" ;;
            Multi-Arch) printf '%s\n' "$SOURCE_MULTI_ARCH" ;;
            Provides) printf '%s\n' "$SOURCE_PROVIDES" ;;
            Pre-Depends) exit 0 ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.0|ge|1.0'|'2.0|ge|2.0'|'1.0|ge|1.0'|'1.0|lt|2.0') exit 0 ;;
        '1.0|lt|1.0') exit 1 ;;
        *) exit 2 ;;
    esac
fi
case " $* " in
    *" --unpack "*)
        root=''
        for arg in "$@"; do
            case "$arg" in --root=*) root=${arg#--root=} ;; esac
        done
        mkdir -p "$root/var/lib/dpkg/info"
        : > "$root/var/lib/dpkg/info/app.list"
        exit 0
        ;;
esac
exit 0
`)

	return executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                 "false",
		"UPDATE_ALL":                    "false",
		"DPKG_ROOT":                     dpkgRoot,
		"DOWNLOAD_DIR":                  downloadDir,
		"PACKAGES_FILE":                 packagesPath,
		"RESOLVER_STATUS_FILE":          resolverPath,
		"VERSION_FLOORS_FILE":           floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":   finalizePath,
		"DPKG_INSTALLATION_MODE":        dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":            "",
		"ALLOW_BUSYBOX_LIFECYCLE_SHELL": "true",
		"ALLOW_REGULAR_DEV_NULL":        "true",
		"TARGET_DPKG_ARCH":              "amd64",
		"STATUSD_FILE_MAP":              "{}",
		"SOURCE_ARCHITECTURE":           options.sourceArchitecture,
		"SOURCE_MULTI_ARCH":             options.sourceMultiArch,
		"SOURCE_PROVIDES":               options.sourceProvides,
		"DEPENDENCY_CLAUSE":             options.dependencyClause,
		"BREAKS_CLAUSE":                 options.breaksClause,
		"CONFLICTS_CLAUSE":              options.conflictsClause,
	})
}

func TestAptGetDownloadScriptRejectsUnsafeDependencyClosure(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	finalizePath := filepath.Join(workDir, "finalize.sh")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	finalizeMarker := filepath.Join(workDir, "finalize-called")
	dpkgMarker := filepath.Join(workDir, "dpkg-called")
	status := []byte(strings.Join([]string{
		"Package: app",
		"Status: install ok installed",
		"Version: 1.0",
		"Architecture: amd64",
		"",
		"Package: dependency",
		"Status: install ok installed",
		"Version: 3.0",
		"Architecture: amd64",
		"",
	}, "\n"))

	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), status, 0o600))
	writeDPKGResolverStatusTestFile(t, resolverPath, status)
	require.NoError(t, os.WriteFile(packagesPath, []byte("app\n"), 0o600))
	require.NoError(t, os.WriteFile(floorsPath, []byte("app|1.0|2.0\ndependency|3.0|\n"), 0o600))
	writeTestExecutable(t, workDir, "finalize.sh", "#!/bin/sh\n: > \"$FINALIZE_MARKER\"\n")

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
for arg in "$@"; do
    case "$arg" in update|download|install) command=$arg ;; esac
done
case "$command" in
    update) exit 0 ;;
    install)
        : > "$DOWNLOAD_DIR/app.deb"
        : > "$DOWNLOAD_DIR/dependency.deb"
        ;;
    download) echo 'unexpected direct download' >&2; exit 90 ;;
    *) exit 91 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
case "$1" in
    -f)
        package=${2##*/}
        package=${package%.deb}
        case "$3" in
            Package) printf '%s\n' "$package" ;;
            Architecture) printf 'amd64\n' ;;
            Version)
                case "$package" in
                    app|dependency) printf '2.0\n' ;;
                    *) exit 2 ;;
                esac
                ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.0|ge|1.0'|'2.0|ge|2.0') exit 0 ;;
        '2.0|ge|3.0') exit 1 ;;
        *) exit 2 ;;
    esac
fi
: > "$DPKG_MARKER"
`)

	output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                 "true",
		"UPDATE_ALL":                    "false",
		"DPKG_ROOT":                     dpkgRoot,
		"DOWNLOAD_DIR":                  downloadDir,
		"PACKAGES_FILE":                 packagesPath,
		"RESOLVER_STATUS_FILE":          resolverPath,
		"VERSION_FLOORS_FILE":           floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":   finalizePath,
		"DPKG_INSTALLATION_MODE":        dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":            "",
		"ALLOW_BUSYBOX_LIFECYCLE_SHELL": "true",
		"ALLOW_REGULAR_DEV_NULL":        "true",
		"TARGET_DPKG_ARCH":              "amd64",
		"STATUSD_FILE_MAP":              "{}",
		finalizeMarkerEnv:               finalizeMarker,
		"DPKG_MARKER":                   dpkgMarker,
	})
	require.Error(t, err)
	assert.Contains(t, string(output), "downloaded package dependency:amd64 version 2.0 is lower than installed version 3.0")
	assert.Contains(t, string(output), "unsafe package dependency:amd64 is part of the resolved dependency closure")
	assert.NoFileExists(t, filepath.Join(downloadDir, "dependency.deb"))
	assert.NoFileExists(t, finalizeMarker)
	assert.NoFileExists(t, dpkgMarker)
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status.d"))
	actualStatus, readErr := os.ReadFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"))
	require.NoError(t, readErr)
	assert.Equal(t, status, actualStatus)
}

func TestAptGetDownloadScriptFailsWhenDependencyClosureCannotBeResolved(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	finalizePath := filepath.Join(workDir, "finalize.sh")
	resolverPath := filepath.Join(downloadDir, "resolver-status")
	finalizeMarker := filepath.Join(workDir, "finalize-called")
	dpkgMarker := filepath.Join(workDir, "dpkg-called")

	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), fullDPKGStatus, 0o600))
	writeDPKGResolverStatusTestFile(t, resolverPath, fullDPKGStatus)
	require.NoError(t, os.WriteFile(packagesPath, []byte("base-files\n"), 0o600))
	require.NoError(t, os.WriteFile(floorsPath, []byte("base-files|13ubuntu10.2|13ubuntu10.3\n"), 0o600))
	writeTestExecutable(t, workDir, "finalize.sh", "#!/bin/sh\n: > \"$FINALIZE_MARKER\"\n")

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
for arg in "$@"; do
    case "$arg" in update|download|install) command=$arg ;; esac
done
case "$command" in
    update) exit 0 ;;
    install)
        echo 'unmet dependency: base-files depends on missing-runtime' >&2
        exit 42
        ;;
    download) echo 'unexpected direct download' >&2; exit 90 ;;
    *) exit 91 ;;
esac
`)
	writeTestExecutable(t, binDir, "dpkg", "#!/bin/sh\n: > \"$DPKG_MARKER\"\n")
	writeTestExecutable(t, binDir, "dpkg-deb", "#!/bin/sh\n: > \"$DPKG_MARKER\"\n")

	output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                          binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                 "true",
		"UPDATE_ALL":                    "false",
		"DPKG_ROOT":                     dpkgRoot,
		"DOWNLOAD_DIR":                  downloadDir,
		"PACKAGES_FILE":                 packagesPath,
		"RESOLVER_STATUS_FILE":          resolverPath,
		"VERSION_FLOORS_FILE":           floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":   finalizePath,
		"DPKG_INSTALLATION_MODE":        dpkgInstallationModeExternalFullStatus.String(),
		"LIFECYCLE_PACKAGES":            "",
		"ALLOW_BUSYBOX_LIFECYCLE_SHELL": "true",
		"ALLOW_REGULAR_DEV_NULL":        "true",
		"TARGET_DPKG_ARCH":              "amd64",
		"STATUSD_FILE_MAP":              "{}",
		finalizeMarkerEnv:               finalizeMarker,
		"DPKG_MARKER":                   dpkgMarker,
	})
	require.Error(t, err)
	assert.Contains(t, string(output), "unmet dependency: base-files depends on missing-runtime")
	assert.Contains(t, string(output), "failed to resolve and download the selected package dependency closure")
	assert.NoFileExists(t, finalizeMarker)
	assert.NoFileExists(t, dpkgMarker)
	assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status.d"))
	status, readErr := os.ReadFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"))
	require.NoError(t, readErr)
	assert.Equal(t, fullDPKGStatus, status)
}

func TestAptGetDownloadScriptPreservesStatusDirectoryFlow(t *testing.T) {
	const proxySentinel = "https://copa-test-proxy.invalid"
	conflictingConfigs := func(t *testing.T, root string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "root"), 0o755))
		for _, path := range []string{filepath.Join(root, "root", ".debconfrc"), filepath.Join(root, "1"), root + "1"} {
			require.NoError(t, os.WriteFile(path, []byte("Root: /unsafe\n"), 0o600))
		}
	}
	for _, tc := range []struct {
		name         string
		configPath   string
		systemRC     string
		wantSystemRC string
		databasePath string
		rootField    string
		setup        func(*testing.T, string)
		wantError    string
	}{
		{name: "missing Debconf configuration"},
		{name: "system configuration", configPath: "/etc/debconf.conf"},
		{name: "shared configuration", configPath: "/usr/share/debconf/debconf.conf"},
		{name: "home configuration", configPath: "/root/.debconfrc"},
		{name: "custom configuration", configPath: "/custom/debconf.conf", databasePath: "/custom/config.dat"},
		{name: "system flag", configPath: "/etc/debconf.conf", systemRC: "1", wantSystemRC: "/etc/debconf.conf", setup: conflictingConfigs},
		{name: "system flag shared fallback", configPath: "/usr/share/debconf/debconf.conf", systemRC: "1", wantSystemRC: "/usr/share/debconf/debconf.conf", setup: conflictingConfigs},
		{name: "system flag missing configuration", systemRC: "1", setup: conflictingConfigs},
		{name: "system flag root override", configPath: "/etc/debconf.conf", systemRC: "1", rootField: "Root: /\n", wantError: "Debconf database Root overrides are not supported"},
		{name: "system flag database traversal", configPath: "/etc/debconf.conf", systemRC: "1", databasePath: "/../../config.dat", wantError: "Debconf path must be canonical"},
		{name: "other relative flag", configPath: "true", wantError: "Debconf path must be absolute"},
		{name: "empty database root", configPath: "/custom/debconf.conf", rootField: "Root:\n", wantError: "Debconf database Root overrides are not supported"},
		{name: "absolute database root", configPath: "/custom/debconf.conf", rootField: "Root: /custom\n", wantError: "Debconf database Root overrides are not supported"},
		{name: "relative database root", configPath: "/custom/debconf.conf", rootField: "Root: custom\n", wantError: "Debconf database Root overrides are not supported"},
		{name: "mixed case database root", configPath: "/custom/debconf.conf", rootField: "  rOoT : /\n", wantError: "Debconf database Root overrides are not supported"},
		{name: "commented database root", configPath: "/custom/debconf.conf", rootField: "# Root: /custom\n"},
		{name: "relative override", configPath: "custom/debconf.conf", wantError: "Debconf path must be absolute"},
		{name: "parent traversal", configPath: "/../../etc/debconf.conf", wantError: "Debconf path must be canonical"},
		{name: "configuration under dpkg", configPath: "/var/lib/dpkg/debconf.conf", wantError: "Debconf state under /var/lib/dpkg is not supported"},
		{name: "database under dpkg", configPath: "/custom/debconf.conf", databasePath: "/var/lib/dpkg/config.dat", wantError: "Debconf state under /var/lib/dpkg is not supported"},
		{name: "tooling environment substitution", configPath: "/custom/debconf.conf", databasePath: "${HTTPS_PROXY}", wantError: "Debconf environment substitutions are not supported"},
		{
			name: "multiline environment substitution", configPath: "/custom/debconf.conf",
			databasePath: "/var/lib/dpkg${\nmissing\n}/config.dat", wantError: "Debconf environment substitutions are not supported",
		},
		{
			name: "escaping parent symlink", configPath: "/custom/debconf.conf", wantError: "escapes the mounted root",
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(root, 0o755))
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(root, "custom")))
			},
		},
		{
			name: "escaping configuration symlink", configPath: "/custom/debconf.conf", wantError: "escapes the mounted root",
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "custom"), 0o755))
				require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "debconf.conf"), filepath.Join(root, "custom", "debconf.conf")))
			},
		},
		{
			name: "configuration symlink within target", configPath: "/custom/debconf.conf",
			setup: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "custom"), 0o755))
				require.NoError(t, os.Symlink("saved.conf", filepath.Join(root, "custom", "debconf.conf")))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			workDir := t.TempDir()
			downloadDir := filepath.Join(workDir, "downloads")
			dpkgRoot := filepath.Join(workDir, "rootfs")
			packagesPath := filepath.Join(workDir, "packages.txt")
			floorsPath := filepath.Join(workDir, "version-floors")
			finalizePath := filepath.Join(workDir, "finalize_dpkg_status.sh")
			aptLog := filepath.Join(workDir, "apt.log")
			installLog := filepath.Join(workDir, "install.log")
			debconfLog := filepath.Join(workDir, "debconf.log")
			status := []byte("Package: safe\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n")
			systemRC := ""
			if tc.configPath != "" {
				switch tc.configPath {
				case "/etc/debconf.conf", "/usr/share/debconf/debconf.conf", "/root/.debconfrc":
				default:
					systemRC = tc.configPath
				}
			}
			if tc.systemRC != "" {
				systemRC = tc.systemRC
			}
			wantSystemRC := systemRC
			if tc.wantSystemRC != "" {
				wantSystemRC = tc.wantSystemRC
			}
			if tc.setup != nil {
				tc.setup(t, dpkgRoot)
			}
			configContents := "application-owned configuration\n"
			if tc.databasePath != "" {
				configContents = "Filename: " + tc.databasePath + "\n"
			}
			configContents += tc.rootField
			if tc.configPath != "" && filepath.IsAbs(tc.configPath) && filepath.Clean(tc.configPath) == tc.configPath {
				configPath := filepath.Join(dpkgRoot, tc.configPath)
				require.NoError(t, os.MkdirAll(filepath.Dir(configPath), 0o755))
				require.NoError(t, os.WriteFile(configPath, []byte(configContents), 0o600))
			}

			require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "bin"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), status, 0o600))
			writeTestExecutable(t, filepath.Join(dpkgRoot, "bin"), "sh", "application-owned")
			require.NoError(t, os.WriteFile(packagesPath, []byte("safe\n"), 0o600))
			require.NoError(t, os.WriteFile(floorsPath, []byte("safe|1.0|2.0\n"), 0o600))
			require.NoError(t, os.WriteFile(finalizePath, finalizeDPKGStatusScript, 0o600))
			require.NoError(t, os.Chmod(finalizePath, 0o700))

			writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
printf '%s\n' "$*" >> "$APT_LOG"
command=''
after_separator=false
for arg in "$@"; do
    case "$arg" in
        update|download|install) command=$arg ;;
        --) after_separator=true ;;
        *)
            if [ "$command" = download ] && [ "$after_separator" = true ]; then
                : > "$DOWNLOAD_DIR/$arg.deb"
            fi
            ;;
    esac
done
case "$command" in
    update|download) exit 0 ;;
    install) echo 'status.d flow must not resolve against the mounted target status' >&2; exit 90 ;;
    *) exit 91 ;;
esac
`)
			writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
case "$1" in
    -f)
        case "$3" in
            Package) printf 'safe\n' ;;
            Version) printf '2.0\n' ;;
            *) exit 2 ;;
        esac
        ;;
    *) exit 2 ;;
esac
`)
			writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
set -e
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in
        '2.0|ge|1.0'|'2.0|ge|2.0') exit 0 ;;
        *) exit 2 ;;
    esac
fi
printf '%s\n' "$*" >> "$INSTALL_LOG"
if [ -n "$EXISTING_DEBCONF_CONFIG" ]; then
    [ "${DEBCONF_SYSTEMRC:-}" = "$EXPECTED_DEBCONF_SYSTEMRC" ] || exit 92
else
    # Model Debconf's DPKG_ROOT-relative configuration and file databases for
    # both installation and configuration. The real-image test runs Debconf.
    [ -n "$DEBCONF_SYSTEMRC" ] && [ -s "$DPKG_ROOT$DEBCONF_SYSTEMRC" ] || {
        echo 'No config file found' >&2
        exit 93
    }
    awk '/^Filename: / { print $2 }' "$DPKG_ROOT$DEBCONF_SYSTEMRC" > "$DEBCONF_LOG"
    while IFS= read -r database; do
        case "$database" in
            /var/lib/dpkg/*) ;;
            *) echo 'Debconf database must be temporary' >&2; exit 94 ;;
        esac
        printf 'temporary Debconf data\n' > "$DPKG_ROOT$database"
    done < "$DEBCONF_LOG"
fi
case " $* " in
    *" --install "*)
        cat >> "$DPKG_ROOT/var/lib/dpkg/status" <<'EOF'

Package: safe
Status: install ok installed
Version: 2.0
Architecture: amd64
EOF
        ;;
esac
`)

			output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
				"PATH":                        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"IGNORE_ERRORS":               "false",
				"UPDATE_ALL":                  "false",
				"DPKG_ROOT":                   dpkgRoot,
				"DOWNLOAD_DIR":                downloadDir,
				"PACKAGES_FILE":               packagesPath,
				"VERSION_FLOORS_FILE":         floorsPath,
				"FINALIZE_DPKG_STATUS_SCRIPT": finalizePath,
				"DPKG_INSTALLATION_MODE":      dpkgInstallationModeExternalStatusDirectory.String(),
				"STATUSD_FILE_MAP":            "safe\tencoded-safe\n",
				"APT_LOG":                     aptLog,
				"INSTALL_LOG":                 installLog,
				"DEBCONF_LOG":                 debconfLog,
				"EXISTING_DEBCONF_CONFIG":     tc.configPath,
				"EXPECTED_DEBCONF_SYSTEMRC":   wantSystemRC,
				"DEBCONF_SYSTEMRC":            systemRC,
				"HTTPS_PROXY":                 proxySentinel,
			})

			assert.NotContains(t, string(output), proxySentinel, "tooling environment values must not appear in Debconf diagnostics")
			if tc.wantError != "" {
				require.Error(t, err)
				assert.Contains(t, string(output), tc.wantError)
				assert.NoFileExists(t, installLog, "invalid Debconf state must be rejected before package installation")
				assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status.d"))
				return
			}
			require.NoError(t, err, "%s", output)

			aptCalls, err := os.ReadFile(aptLog)
			require.NoError(t, err)
			assert.Contains(t, string(aptCalls), "download --no-install-recommends -- safe")
			assert.NotContains(t, string(aptCalls), " install ")
			assert.NoFileExists(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"))
			updatedStatus, err := os.ReadFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status.d", "encoded-safe"))
			require.NoError(t, err)
			assert.Contains(t, string(updatedStatus), "Version: 2.0")
			assert.FileExists(t, filepath.Join(dpkgRoot, "bin", "sh"), "status.d behavior must not apply full-status tooling cleanup")
			entries, err := os.ReadDir(filepath.Join(dpkgRoot, "var", "lib", "dpkg"))
			require.NoError(t, err)
			require.Len(t, entries, 1, "temporary Debconf configuration and databases must be removed")
			assert.Equal(t, "status.d", entries[0].Name())
			if tc.configPath == "" {
				databases, readErr := os.ReadFile(debconfLog)
				require.NoError(t, readErr)
				assert.Len(t, strings.Fields(string(databases)), 2, "Debconf needs persistent configuration and template databases during installation")
				assert.NoDirExists(t, filepath.Join(dpkgRoot, "var", "cache", "debconf"))
			} else {
				assertFileContent(t, filepath.Join(dpkgRoot, tc.configPath), configContents)
				assert.NoFileExists(t, debconfLog, "existing Debconf configuration must not be replaced")
			}
		})
	}
}

func TestDPKGProbeScriptDoesNotExecuteTargetTools(t *testing.T) {
	targetRoot := t.TempDir()
	resultsDir := t.TempDir()
	toolDir := filepath.Join(targetRoot, "usr", "bin")
	assert.NoError(t, os.MkdirAll(toolDir, 0o755))

	markerPath := filepath.Join(t.TempDir(), "target-tool-executed")
	fakeTool := []byte("#!/bin/sh\nprintf executed > \"$MARKER_PATH\"\n")
	for _, tool := range requiredDPKGTools {
		toolPath := filepath.Join(toolDir, tool)
		assert.NoError(t, os.WriteFile(toolPath, fakeTool, 0o600))
		assert.NoError(t, os.Chmod(toolPath, 0o700))
	}

	statusPath := filepath.Join(targetRoot, strings.TrimPrefix(dpkgStatusPath, "/"))
	assert.NoError(t, os.MkdirAll(filepath.Dir(statusPath), 0o755))
	assert.NoError(t, os.WriteFile(statusPath, fullDPKGStatus, 0o600))

	probeOutputPath := filepath.Join(resultsDir, dpkgProbeOutputFilename)
	copiedStatusPath := filepath.Join(resultsDir, dpkgStatusOutputFilename)
	runEmbeddedShellScript(t, probeDPKGScript, map[string]string{
		"TARGET_ROOT":               targetRoot,
		"MARKER_PATH":               markerPath,
		"CHISEL_MANIFEST_PATH":      chiselManifestPath,
		"DPKG_STATUS_PATH":          dpkgStatusPath,
		"DPKG_STATUS_FOLDER":        dpkgStatusFolder,
		"REQUIRED_DPKG_TOOLS":       strings.Join(requiredDPKGTools, " "),
		"RESULTS_PATH":              resultsDir,
		"RESULT_STATUS_PATH":        copiedStatusPath,
		"RESULT_STATUSD_LIST_PATH":  filepath.Join(resultsDir, dpkgStatusdListFilename),
		"RESULT_STATUSD_FILES_PATH": filepath.Join(resultsDir, dpkgStatusdFilesFolder),
		"PROBE_OUTPUT_PATH":         probeOutputPath,
	})

	probeBytes, err := os.ReadFile(probeOutputPath)
	assert.NoError(t, err)
	probe, err := parseDPKGProbeResult(probeBytes)
	assert.NoError(t, err)
	assert.True(t, probe.hasStatus)
	assert.Empty(t, probe.missingTools)
	mode, err := classifyDPKGInstallationMode(probe)
	assert.NoError(t, err)
	assert.Equal(t, dpkgInstallationModeTargetTools, mode)

	copiedStatus, err := os.ReadFile(copiedStatusPath)
	assert.NoError(t, err)
	assert.Equal(t, fullDPKGStatus, copiedStatus)
	assert.NoFileExists(t, markerPath, "the probe must not execute target apt/dpkg/shell utilities")
}

func TestDPKGProbeScriptEnumeratesStatusDirectoryNamesNULSafely(t *testing.T) {
	targetRoot := t.TempDir()
	resultsDir := t.TempDir()
	statusDirectoryPath := filepath.Join(targetRoot, strings.TrimPrefix(dpkgStatusFolder, "/"))
	require.NoError(t, os.MkdirAll(statusDirectoryPath, 0o755))

	filenames := []string{"plain", ".hidden", "space name", "line\nbreak", "control\x01name"}
	for index, filename := range filenames {
		require.NoError(t, os.WriteFile(
			filepath.Join(statusDirectoryPath, filename),
			[]byte(fmt.Sprintf("file-%d", index)),
			0o600,
		))
	}

	runEmbeddedShellScript(t, probeDPKGScript, map[string]string{
		"TARGET_ROOT":               targetRoot,
		"CHISEL_MANIFEST_PATH":      chiselManifestPath,
		"DPKG_STATUS_PATH":          dpkgStatusPath,
		"DPKG_STATUS_FOLDER":        dpkgStatusFolder,
		"REQUIRED_DPKG_TOOLS":       strings.Join(requiredDPKGTools, " "),
		"RESULTS_PATH":              resultsDir,
		"RESULT_STATUS_PATH":        filepath.Join(resultsDir, dpkgStatusOutputFilename),
		"RESULT_STATUSD_LIST_PATH":  filepath.Join(resultsDir, dpkgStatusdListFilename),
		"RESULT_STATUSD_FILES_PATH": filepath.Join(resultsDir, dpkgStatusdFilesFolder),
		"PROBE_OUTPUT_PATH":         filepath.Join(resultsDir, dpkgProbeOutputFilename),
	})

	listBytes, err := os.ReadFile(filepath.Join(resultsDir, dpkgStatusdListFilename))
	require.NoError(t, err)
	require.NotEmpty(t, listBytes)
	require.Zero(t, listBytes[len(listBytes)-1])

	entries := bytes.Split(listBytes[:len(listBytes)-1], []byte{0})
	gotNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		gotNames = append(gotNames, string(entry))
	}
	assert.ElementsMatch(t, filenames, gotNames)

	for index, filename := range filenames {
		copiedContents, err := os.ReadFile(filepath.Join(resultsDir, dpkgStatusdFilesFolder, filename))
		require.NoError(t, err)
		assert.Equal(t, fmt.Sprintf("file-%d", index), string(copiedContents))
	}
}

func TestDPKGProbeScriptDetectsAdministrativeState(t *testing.T) {
	tests := []struct {
		name         string
		relativePath string
		isDirectory  bool
		want         bool
	}{
		{name: "status only"},
		{name: "status directory is package inventory", relativePath: "var/lib/dpkg/status.d", isDirectory: true},
		{name: "malformed status directory file", relativePath: "var/lib/dpkg/status.d", want: true},
		{name: "info directory", relativePath: "var/lib/dpkg/info", isDirectory: true, want: true},
		{name: "triggers directory", relativePath: "var/lib/dpkg/triggers", isDirectory: true, want: true},
		{name: "updates directory", relativePath: "var/lib/dpkg/updates", isDirectory: true, want: true},
		{name: "alternatives directory", relativePath: "var/lib/dpkg/alternatives", isDirectory: true, want: true},
		{name: "other administrative file", relativePath: "var/lib/dpkg/status-old", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targetRoot := t.TempDir()
			resultsDir := t.TempDir()
			statusPath := filepath.Join(targetRoot, strings.TrimPrefix(dpkgStatusPath, "/"))
			require.NoError(t, os.MkdirAll(filepath.Dir(statusPath), 0o755))
			require.NoError(t, os.WriteFile(statusPath, fullDPKGStatus, 0o600))

			if tt.relativePath != "" {
				path := filepath.Join(targetRoot, tt.relativePath)
				if tt.isDirectory {
					require.NoError(t, os.MkdirAll(path, 0o755))
				} else {
					require.NoError(t, os.WriteFile(path, []byte("administrative state"), 0o600))
				}
			}

			probeOutputPath := filepath.Join(resultsDir, dpkgProbeOutputFilename)
			runEmbeddedShellScript(t, probeDPKGScript, map[string]string{
				"TARGET_ROOT":               targetRoot,
				"CHISEL_MANIFEST_PATH":      chiselManifestPath,
				"DPKG_STATUS_PATH":          dpkgStatusPath,
				"DPKG_STATUS_FOLDER":        dpkgStatusFolder,
				"REQUIRED_DPKG_TOOLS":       strings.Join(requiredDPKGTools, " "),
				"RESULTS_PATH":              resultsDir,
				"RESULT_STATUS_PATH":        filepath.Join(resultsDir, dpkgStatusOutputFilename),
				"RESULT_STATUSD_LIST_PATH":  filepath.Join(resultsDir, dpkgStatusdListFilename),
				"RESULT_STATUSD_FILES_PATH": filepath.Join(resultsDir, dpkgStatusdFilesFolder),
				"PROBE_OUTPUT_PATH":         probeOutputPath,
			})

			probeBytes, err := os.ReadFile(probeOutputPath)
			require.NoError(t, err)
			probe, err := parseDPKGProbeResult(probeBytes)
			require.NoError(t, err)
			assert.Equal(t, tt.want, probe.hasAdministrativeState)

			mode, err := classifyDPKGInstallationMode(probe)
			if tt.want {
				require.ErrorContains(t, err, "lifecycle or administrative state")
				assert.Equal(t, dpkgInstallationModeUnknown, mode)
			} else {
				require.NoError(t, err)
				assert.Equal(t, dpkgInstallationModeExternalFullStatus, mode)
			}
		})
	}
}

func TestFinalizeDPKGStatusScript(t *testing.T) {
	t.Run("full status remains a full status file", func(t *testing.T) {
		root := t.TempDir()
		dpkgDir := filepath.Join(root, "var", "lib", "dpkg")
		assert.NoError(t, os.MkdirAll(filepath.Join(dpkgDir, "info"), 0o755))
		assert.NoError(t, os.MkdirAll(filepath.Join(dpkgDir, "status.d"), 0o755))
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "status"), fullDPKGStatus, 0o644)
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "info", "temporary.list"), []byte("temporary"), 0o644)
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "status.d", "old"), []byte("old"), 0o644)

		runEmbeddedShellScript(t, finalizeDPKGStatusScript, map[string]string{
			"DPKG_ROOT":              root,
			"DPKG_INSTALLATION_MODE": dpkgInstallationModeExternalFullStatus.String(),
			"STATUSD_FILE_MAP":       "{}",
		})

		status, err := os.ReadFile(filepath.Join(dpkgDir, "status"))
		assert.NoError(t, err)
		assert.Equal(t, fullDPKGStatus, status)
		entries, err := os.ReadDir(dpkgDir)
		assert.NoError(t, err)
		assert.Equal(t, []string{"status"}, directoryEntryNames(entries))
		assert.NoDirExists(t, filepath.Join(dpkgDir, "status.d"))
	})

	t.Run("status directory behavior is preserved", func(t *testing.T) {
		root := t.TempDir()
		dpkgDir := filepath.Join(root, "var", "lib", "dpkg")
		assert.NoError(t, os.MkdirAll(filepath.Join(dpkgDir, "info"), 0o755))
		status := "Package: base-files\nStatus: install ok installed\nVersion: 1.0\n\nPackage: tzdata\nStatus: install ok installed\nVersion: 2.0\n"
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "status"), []byte(status), 0o644)
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "info", "temporary.list"), []byte("temporary"), 0o644)

		runEmbeddedShellScript(t, finalizeDPKGStatusScript, map[string]string{
			"DPKG_ROOT":              root,
			"DPKG_INSTALLATION_MODE": dpkgInstallationModeExternalStatusDirectory.String(),
			"STATUSD_FILE_MAP":       "base-files\tencoded-base-files\n",
		})

		entries, err := os.ReadDir(dpkgDir)
		assert.NoError(t, err)
		assert.Equal(t, []string{"status.d"}, directoryEntryNames(entries))
		assert.NoFileExists(t, filepath.Join(dpkgDir, "status"))

		statusdEntries, err := os.ReadDir(filepath.Join(dpkgDir, "status.d"))
		assert.NoError(t, err)
		assert.Equal(t, []string{"encoded-base-files", "tzdata"}, directoryEntryNames(statusdEntries))
		baseFiles, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "encoded-base-files"))
		assert.NoError(t, err)
		assert.Contains(t, string(baseFiles), "Package: base-files")
		tzdata, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "tzdata"))
		assert.NoError(t, err)
		assert.Contains(t, string(tzdata), "Package: tzdata")
	})

	t.Run("status directory package fields are case insensitive", func(t *testing.T) {
		root := t.TempDir()
		dpkgDir := filepath.Join(root, "var", "lib", "dpkg")
		require.NoError(t, os.MkdirAll(dpkgDir, 0o755))
		status := "package:\tbase-files\nstatus: install ok installed\nversion: 1.0\n"
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "status"), []byte(status), 0o644)

		runEmbeddedShellScript(t, finalizeDPKGStatusScript, map[string]string{
			"DPKG_ROOT":              root,
			"DPKG_INSTALLATION_MODE": dpkgInstallationModeExternalStatusDirectory.String(),
			"STATUSD_FILE_MAP":       "base-files\tencoded-base-files\n",
		})

		entries, err := os.ReadDir(dpkgDir)
		require.NoError(t, err)
		assert.Equal(t, []string{"status.d"}, directoryEntryNames(entries))
		contents, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "encoded-base-files"))
		require.NoError(t, err)
		assert.Equal(t, status, string(contents))
	})

	t.Run("status directory filename map uses exact package keys", func(t *testing.T) {
		root := t.TempDir()
		dpkgDir := filepath.Join(root, "var", "lib", "dpkg")
		require.NoError(t, os.MkdirAll(dpkgDir, 0o755))
		status := strings.Join([]string{
			"Package: foo.bar",
			"Status: install ok installed",
			"Version: 1.0",
			"",
			"Package: fooxbar",
			"Status: install ok installed",
			"Version: 2.0",
			"",
			"Package: 01",
			"Status: install ok installed",
			"Version: 3.0",
			"",
			"Package: 1.0",
			"Status: install ok installed",
			"Version: 4.0",
			"",
		}, "\n")
		writeDPKGTestFile(t, filepath.Join(dpkgDir, "status"), []byte(status), 0o644)

		runEmbeddedShellScript(t, finalizeDPKGStatusScript, map[string]string{
			"DPKG_ROOT":              root,
			"DPKG_INSTALLATION_MODE": dpkgInstallationModeExternalStatusDirectory.String(),
			"STATUSD_FILE_MAP":       "01\tthird\n1.0\tfourth\nfoo.bar\tfirst\nfooxbar\tsecond\n",
		})

		first, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "first"))
		require.NoError(t, err)
		assert.Contains(t, string(first), "Package: foo.bar")
		second, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "second"))
		require.NoError(t, err)
		assert.Contains(t, string(second), "Package: fooxbar")
		third, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "third"))
		require.NoError(t, err)
		assert.Contains(t, string(third), "Package: 01")
		fourth, err := os.ReadFile(filepath.Join(dpkgDir, "status.d", "fourth"))
		require.NoError(t, err)
		assert.Contains(t, string(fourth), "Package: 1.0")
	})
}

func directoryEntryNames(entries []os.DirEntry) []string {
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names
}

func TestDpkgParseResultsManifest(t *testing.T) {
	t.Run("valid manifest", func(t *testing.T) {
		expectedMap := map[string]string{
			"apt-get":    "1.8.2.3",
			"base-files": "10.3+deb10u13",
		}
		actualMap, err := dpkgParseResultsManifest(validDPKGManifest)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if !reflect.DeepEqual(expectedMap, actualMap) {
			t.Fatalf("Expected map: %v, Actual map: %v", expectedMap, actualMap)
		}
	})

	t.Run("accepts architecture after version", func(t *testing.T) {
		manifest := []byte("Package: libc6\nVersion: 2.35-0ubuntu3.14\nArchitecture: amd64\n")
		actualMap, err := dpkgParseResultsManifest(manifest)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"libc6:amd64": "2.35-0ubuntu3.14"}, actualMap)
	})

	t.Run("last duplicate record wins", func(t *testing.T) {
		manifest := []byte(strings.Join([]string{
			"Package: libc6",
			"Architecture: amd64",
			"Version: 1.0",
			"Package: libc6",
			"Architecture: amd64",
			"Version: 2.0",
			"",
		}, "\n"))
		actualMap, err := dpkgParseResultsManifest(manifest)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"libc6:amd64": "2.0"}, actualMap)
	})

	t.Run("non-existing manifest file", func(t *testing.T) {
		expectedErr := fmt.Errorf("%s could not be opened", nonExistingManifest)
		_, actualErr := dpkgParseResultsManifest(nonExistingManifest)
		if errors.Is(actualErr, expectedErr) {
			t.Fatalf("Expected error: %v, Actual error: %v", expectedErr, actualErr)
		}
	})

	t.Run("empty manifest file", func(t *testing.T) {
		expectedMap := map[string]string{}
		actualMap, err := dpkgParseResultsManifest(emptyManifest)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		if !reflect.DeepEqual(expectedMap, actualMap) {
			t.Fatalf("Expected map: %v, Actual map: %v", expectedMap, actualMap)
		}
	})

	t.Run("invalid manifest file", func(t *testing.T) {
		expectedErr := fmt.Errorf("unexpected results.manifest file entry: invalid")
		_, actualErr := dpkgParseResultsManifest(invalidDPKGManifest)
		if errors.Is(actualErr, expectedErr) {
			t.Fatalf("Expected error: %v, Actual error: %v", expectedErr, actualErr)
		}
	})
}

func TestValidateDebianPackageVersions(t *testing.T) {
	dpkgComparer := VersionComparer{isValidDebianVersion, isLessThanDebianVersion}

	testCases := []struct {
		name              string
		updates           unversioned.UpdatePackages
		installedVersions map[string]string
		cmp               VersionComparer
		resultsBytes      []byte
		ignoreErrors      bool
		expectedError     string
		expectedErrPkgs   []string
	}{
		{
			name:         "no updates",
			updates:      unversioned.UpdatePackages{},
			cmp:          dpkgComparer,
			resultsBytes: validDPKGManifest,
			ignoreErrors: false,
		},
		{
			name: "package not installed",
			updates: unversioned.UpdatePackages{
				{Name: "not-installed", FixedVersion: "1.0.0"},
			},
			cmp:             dpkgComparer,
			resultsBytes:    validDPKGManifest,
			ignoreErrors:    false,
			expectedErrPkgs: []string{"not-installed"},
		},
		{
			name: "package not installed with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "not-installed", FixedVersion: "1.0.0"},
			},
			cmp:             dpkgComparer,
			resultsBytes:    validDPKGManifest,
			ignoreErrors:    true,
			expectedErrPkgs: []string{"not-installed"},
		},
		{
			name: "invalid version",
			updates: unversioned.UpdatePackages{
				{Name: "base-files", FixedVersion: "1.0.0"},
			},
			cmp:           dpkgComparer,
			resultsBytes:  invalidDPKGManifest,
			ignoreErrors:  false,
			expectedError: `unexpected results.manifest file entry`,
		},
		{
			name: "invalid version with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "base-files", FixedVersion: "1.0.0"},
			},
			cmp:          dpkgComparer,
			resultsBytes: validDPKGManifest,
			ignoreErrors: true,
		},
		{
			name: "version lower than requested",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "2.0"},
			},
			installedVersions: map[string]string{"apt-get": "1.0"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      false,
			expectedError: `1 error occurred:
	* downloaded package apt-get version 1.8.2.3 lower than required 2.0 for update`,
			expectedErrPkgs: []string{"apt-get"},
		},
		{
			name: "version lower than requested with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "2.0"},
			},
			installedVersions: map[string]string{"apt-get": "1.0"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      true,
			expectedErrPkgs:   []string{"apt-get"},
		},
		{
			name: "version lower than currently installed",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "1.0"},
			},
			installedVersions: map[string]string{"apt-get": "2.0"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      false,
			expectedError: `1 error occurred:
	* downloaded package apt-get version 1.8.2.3 lower than currently installed version 2.0`,
			expectedErrPkgs: []string{"apt-get"},
		},
		{
			name: "version lower than currently installed with ignore errors",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "1.0"},
			},
			installedVersions: map[string]string{"apt-get": "2.0"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      true,
			expectedErrPkgs:   []string{"apt-get"},
		},
		{
			name: "version equal to requested",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "1.8.2.3"},
			},
			installedVersions: map[string]string{"apt-get": "1.8.2.3"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      false,
		},
		{
			name: "qualified installed identity accepts unqualified result",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "1.8.2.3"},
			},
			installedVersions: map[string]string{"apt-get:amd64": "1.0"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
		},
		{
			name: "different qualified result does not validate installed architecture",
			updates: unversioned.UpdatePackages{
				{Name: "libc6", FixedVersion: "2.0"},
			},
			installedVersions: map[string]string{"libc6:i386": "1.0"},
			cmp:               dpkgComparer,
			resultsBytes:      []byte("Package: libc6\nArchitecture: amd64\nVersion: 2.0\n"),
			expectedError:     "installed package libc6:i386 was not present in the patch result",
			expectedErrPkgs:   []string{"libc6"},
		},
		{
			name: "unchanged current multiarch identity needs no archive",
			updates: unversioned.UpdatePackages{
				{Name: "libc6", FixedVersion: "2.0"},
			},
			installedVersions: map[string]string{"libc6:amd64": "1.0", "libc6:i386": "2.0"},
			cmp:               dpkgComparer,
			resultsBytes:      []byte("Package: libc6\nArchitecture: amd64\nVersion: 2.0\n"),
		},
		{
			name: "version greater than requested",
			updates: unversioned.UpdatePackages{
				{Name: "apt-get", FixedVersion: "0.9"},
			},
			installedVersions: map[string]string{"apt-get": "1.8.2.3"},
			cmp:               dpkgComparer,
			resultsBytes:      validDPKGManifest,
			ignoreErrors:      false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			errorPkgs, err := validateDebianPackageVersions(
				tc.updates, tc.installedVersions, tc.cmp, tc.resultsBytes, tc.ignoreErrors, "amd64",
			)
			if tc.expectedError != "" {
				if !strings.Contains(err.Error(), tc.expectedError) {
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

func TestGetPackageType(t *testing.T) {
	type fields struct {
		config           *buildkit.Config
		workingFolder    string
		installationMode dpkgInstallationMode
		statusdNames     string
	}
	tests := []struct {
		name   string
		fields fields
		want   string
	}{
		{
			name: utils.OSTypeDebian,
			fields: fields{
				config:           &buildkit.Config{},
				workingFolder:    utils.DefaultTempWorkingFolder,
				installationMode: dpkgInstallationModeTargetTools,
				statusdNames:     "",
			},
			want: "deb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dm := &dpkgManager{
				config:           tt.fields.config,
				workingFolder:    tt.fields.workingFolder,
				installationMode: tt.fields.installationMode,
				statusdNames:     tt.fields.statusdNames,
			}
			if got := dm.GetPackageType(); got != tt.want {
				t.Errorf("dpkgManager.GetPackageType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_GetPackageInfo(t *testing.T) {
	type fields struct {
		name    string
		version string
		errMsg  string
	}
	tests := []struct {
		name string
		file string
		want fields
	}{
		{
			name: "valid package file format",
			file: `Package: tzdata
			Version: 2021a-1+deb11u8
			Architecture: all
			Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>
			Installed-Size: 3393
			Depends: debconf (>= 0.5) | debconf-2.0
			Provides: tzdata-bullseye
			Section: localization
			Priority: required
			Multi-Arch: foreign
			Homepage: https://www.iana.org/time-zones
			Description: time zone and daylight-saving time data
			 This package contains data required for the implementation of
			 standard local time for many representative locations around the
			 globe. It is updated periodically to reflect changes made by
			 political bodies to time zone boundaries, UTC offsets, and
			 daylight-saving rules.`,
			want: fields{
				name:    "tzdata",
				version: "2021a-1+deb11u8",
				errMsg:  "",
			},
		},
		{
			name: "invalid package file format",
			file: "PackageVersion",
			want: fields{
				name:    "",
				version: "",
				errMsg:  "no package name found for package",
			},
		},
		{
			name: "rejects leading dash (apt option injection)",
			file: "Package: -malicious\nVersion: 1.0",
			want: fields{
				name:    "",
				version: "",
				errMsg:  `invalid package name "-malicious"`,
			},
		},
		{
			name: "rejects double dash",
			file: "Package: --force-all\nVersion: 1.0",
			want: fields{
				name:    "",
				version: "",
				errMsg:  `invalid package name "--force-all"`,
			},
		},
		{
			name: "rejects whitespace in name",
			file: "Package: foo bar\nVersion: 1.0",
			want: fields{
				name:    "",
				version: "",
				errMsg:  `invalid package name "foo bar"`,
			},
		},
		{
			name: "accepts name with plus signs",
			file: "Package: g++\nVersion: 4:10.2.1",
			want: fields{
				name:    "g++",
				version: "4:10.2.1",
				errMsg:  "",
			},
		},
		{
			name: "accepts name with digits and dots",
			file: "Package: libssl1.1\nVersion: 1.1.1n-0+deb11u5",
			want: fields{
				name:    "libssl1.1",
				version: "1.1.1n-0+deb11u5",
				errMsg:  "",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, version, err := GetPackageInfo(tt.file)
			var errMsg string
			if err == nil {
				errMsg = ""
			} else {
				errMsg = err.Error()
			}

			if name != tt.want.name || version != tt.want.version || errMsg != tt.want.errMsg {
				t.Errorf("GetPackageInfo() = Name: %v, Version: %v Error: %v, want Name: %v, Version: %v, Error: %v", name, version, err, tt.want.name, tt.want.version, tt.want.errMsg)
			}
		})
	}
}

func Test_installUpdates_DPKG(t *testing.T) {
	tests := []struct {
		name                  string
		updates               unversioned.UpdatePackages
		ignoreErrors          bool
		mockSetup             func(reference *mocks.MockReference)
		expectedResult        []byte
		expectNoUpdates       bool
		expectedErrorContains string
	}{
		{
			name: "Update all packages",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(nil), nil)
			},
			ignoreErrors:   false,
			expectedResult: nil,
		},
		{
			name: "Update all packages missing updates marker",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.MatchedBy(func(req gwclient.ReadRequest) bool {
					return req.Filename == "/updates.txt"
				})).Return([]byte(nil), fmt.Errorf("failed to stat /updates.txt: no such file or directory"))
			},
			expectNoUpdates: true,
		},
		{
			name: "Update all packages unrelated marker read failure",
			mockSetup: func(mr *mocks.MockReference) {
				mr.On("ReadFile", mock.Anything, mock.MatchedBy(func(req gwclient.ReadRequest) bool {
					return req.Filename == "/updates.txt"
				})).Return([]byte(nil), fmt.Errorf("repository not found"))
			},
			expectedErrorContains: "failed while checking for available apt updates: repository not found",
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
			ignoreErrors:   false,
			expectedResult: []byte("package1-1.0.1\npackage2-2.0.2\n"),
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

			dm := &dpkgManager{
				config: &buildkit.Config{
					Client:     mockClient,
					ImageState: llb.Scratch(),
				},
			}

			updatedState, resultBytes, err := dm.installUpdates(context.TODO(), tt.updates, tt.ignoreErrors)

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

func writeDPKGResolverStatusTestFile(t *testing.T, path string, status []byte) {
	t.Helper()
	parsed, err := parseDPKGStatus(status)
	require.NoError(t, err)
	resolver, err := filterDPKGStatusDependencies(parsed.databaseContents, parsed.packages, "amd64")
	require.NoError(t, err)
	directory := filepath.Dir(path)
	require.NoError(t, os.MkdirAll(directory, 0o755))
	require.NoError(t, os.WriteFile(path, resolver, 0o600))
}

func writeDPKGTestFile(t *testing.T, path string, contents []byte, mode os.FileMode) {
	t.Helper()
	assert.NoError(t, os.WriteFile(path, contents, 0o600))
	assert.NoError(t, os.Chmod(path, mode))
}

// statusDirTestRecord is one file in a fake /var/lib/dpkg/status.d.
type statusDirTestRecord struct {
	name     string
	contents string
	md5sums  bool // also create "<name>.md5sums"
}

func writePruneStatusdFixture(t *testing.T, status string, records []statusDirTestRecord) string {
	t.Helper()
	dpkgLib := t.TempDir()
	statusd := filepath.Join(dpkgLib, "status.d")
	require.NoError(t, os.Mkdir(statusd, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dpkgLib, "status"), []byte(status), 0o600))
	for _, record := range records {
		require.NoError(t, os.WriteFile(filepath.Join(statusd, record.name), []byte(record.contents), 0o600))
		if record.md5sums {
			require.NoError(t, os.WriteFile(filepath.Join(statusd, record.name+".md5sums"), []byte("sum  file\n"), 0o600))
		}
	}
	return dpkgLib
}

func pruneStatusdRecords(t *testing.T, dpkgLib string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dpkgLib, "status.d"))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestPruneStaleStatusdScript(t *testing.T) {
	const status = "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.41-12+deb13u6+dhi1\n\n" +
		"Package: libexpat1\nVersion: 2.9.0-1~deb13u1+dhi5\nArchitecture: arm64\nStatus: install ok installed\n\n" +
		"Package: libattr1\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.5.2-3+deb13u0+dhi2\n\n" +
		"Package: tzdata\nStatus: install ok installed\nArchitecture: all\nVersion: 2026f-0+deb13u1+dhi0\n\n" +
		"Package: multi\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n" +
		"Package: multi\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2\n\n" +
		"Package: noarch\nStatus: install ok installed\nVersion: 3\n\n" +
		"Package: cfgonly\nStatus: deinstall ok config-files\nArchitecture: arm64\nVersion: 2\n\n" +
		"Package: halfinst\nStatus: install ok half-installed\nArchitecture: arm64\nVersion: 2\n\n" +
		"Package: nostatus\nArchitecture: arm64\nVersion: 2\n"

	tests := []struct {
		name     string
		records  []statusDirTestRecord
		wantKept []string
	}{
		{
			name: "removes a record and its md5sums when the same package and architecture has another version",
			records: []statusDirTestRecord{
				{name: "libc6", contents: "Package: libc6\nArchitecture: arm64\nVersion: 2.41-12+deb13u6+dhi0\n", md5sums: true},
			},
		},
		{
			name: "keeps current records, unknown packages and other architectures",
			records: []statusDirTestRecord{
				{name: "libexpat1", contents: "Package: libexpat1\nArchitecture: arm64\nVersion: 2.9.0-1~deb13u1+dhi5\n", md5sums: true},
				{name: "base-files", contents: "Package: base-files\nArchitecture: arm64\nVersion: 13.8\n", md5sums: true},
				{name: "libc6:amd64", contents: "Package: libc6\nArchitecture: amd64\nVersion: 2.41-12+deb13u6+dhi0\n"},
			},
			wantKept: []string{
				"libexpat1", "libexpat1.md5sums", "base-files", "base-files.md5sums", "libc6:amd64",
			},
		},
		{
			name: "multi-arch: a name:arch record is judged against its own architecture",
			records: []statusDirTestRecord{
				{name: "multi:amd64", contents: "Package: multi\nArchitecture: amd64\nVersion: 1\n", md5sums: true},
				{name: "multi:arm64", contents: "Package: multi\nArchitecture: arm64\nVersion: 1\n", md5sums: true},
			},
			wantKept: []string{"multi:amd64", "multi:amd64.md5sums"},
		},
		{
			name: "architecture all",
			records: []statusDirTestRecord{
				{name: "tzdata", contents: "Package: tzdata\nArchitecture: all\nVersion: 2026e-0+deb13u1+dhi0\n", md5sums: true},
			},
		},
		{
			name: "records without an architecture are compared by package name",
			records: []statusDirTestRecord{
				{name: "libattr1", contents: "Package: libattr1\nVersion: 2.5.2-3+deb13u0+dhi1"},
				{name: "noarch", contents: "Package: noarch\nVersion: 3\n"},
			},
			wantKept: []string{"noarch"},
		},
		{
			name: "keeps records when status lists the other version but it is not installed",
			records: []statusDirTestRecord{
				{name: "cfgonly", contents: "Package: cfgonly\nArchitecture: arm64\nVersion: 1\n", md5sums: true},
				{name: "halfinst", contents: "Package: halfinst\nArchitecture: arm64\nVersion: 1\n"},
				{name: "nostatus", contents: "Package: nostatus\nArchitecture: arm64\nVersion: 1\n"},
			},
			wantKept: []string{"cfgonly", "cfgonly.md5sums", "halfinst", "nostatus"},
		},
		{
			name: "a name:arch record without Architecture uses the architecture from its name",
			records: []statusDirTestRecord{
				{name: "libc6:amd64", contents: "Package: libc6\nVersion: 1\n", md5sums: true},
				{name: "libc6:arm64", contents: "Package: libc6\nVersion: 1\n", md5sums: true},
			},
			wantKept: []string{"libc6:amd64", "libc6:amd64.md5sums"},
		},
		{
			name: "skips file names that are not plain package names",
			records: []statusDirTestRecord{
				{name: "Libc6", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
				{name: "libc6%3aarm64", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
				{name: ".hidden", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
				{name: "libc6:arm64:x", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
				{name: "libc6\tx", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
			},
			wantKept: []string{"Libc6", "libc6%3aarm64", ".hidden", "libc6:arm64:x", "libc6\tx"},
		},
		{
			name: "skips records whose package differs from the file name or that hold several paragraphs",
			records: []statusDirTestRecord{
				{name: "libattr1", contents: "Package: libc6\nArchitecture: arm64\nVersion: 1\n"},
				{name: "libexpat1", contents: "Package: libexpat1\nArchitecture: arm64\nVersion: 1\n\nPackage: other\nVersion: 1\n"},
			},
			wantKept: []string{"libattr1", "libexpat1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dpkgLib := writePruneStatusdFixture(t, status, tt.records)
			env := map[string]string{"DPKG_LIB": dpkgLib}
			runEmbeddedShellScript(t, []byte(pruneStaleStatusdScript), env)
			assert.ElementsMatch(t, tt.wantKept, pruneStatusdRecords(t, dpkgLib))

			// Running again changes nothing.
			output := runEmbeddedShellScript(t, []byte(pruneStaleStatusdScript), env)
			assert.Empty(t, string(output))
		})
	}

	t.Run("does nothing without status.d or status", func(t *testing.T) {
		dpkgLib := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dpkgLib, "status"), []byte(status), 0o600))
		assert.Empty(t, string(runEmbeddedShellScript(t, []byte(pruneStaleStatusdScript), map[string]string{"DPKG_LIB": dpkgLib})))

		emptyLib := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(emptyLib, "status.d"), 0o700))
		assert.Empty(t, string(runEmbeddedShellScript(t, []byte(pruneStaleStatusdScript), map[string]string{"DPKG_LIB": emptyLib})))
	})
}

// TestPruneStaleStatusdScriptRemovesDHIDuplicates replays the layout reported
// for Docker Hardened Images dev images: after apt upgraded eight packages,
// /var/lib/dpkg/status carried the new version while status.d kept the old one,
// so every package was reported twice.
func TestPruneStaleStatusdScriptRemovesDHIDuplicates(t *testing.T) {
	type pkg struct{ name, oldVersion, newVersion string }
	packages := []pkg{
		{"libattr1", "2.5.2-3+deb13u0+dhi1", "2.5.2-3+deb13u0+dhi2"},
		{"libc-bin", "2.41-12+deb13u6+dhi0", "2.41-12+deb13u6+dhi1"},
		{"libc-dev-bin", "2.41-12+deb13u6+dhi0", "2.41-12+deb13u6+dhi1"},
		{"libc6", "2.41-12+deb13u6+dhi0", "2.41-12+deb13u6+dhi1"},
		{"libc6-dev", "2.41-12+deb13u6+dhi0", "2.41-12+deb13u6+dhi1"},
		{"libexpat1", "2.9.0-1~deb13u1+dhi5", "2.9.0-1~deb13u1+dhi6"},
		{"libexpat1-dev", "2.9.0-1~deb13u1+dhi5", "2.9.0-1~deb13u1+dhi6"},
		{"libsqlite3-0", "3.46.1-7+deb13u2+dhi6", "3.46.1-7+deb13u2+dhi7"},
	}
	const untouched = "base-files"

	var status strings.Builder
	var records []statusDirTestRecord
	for _, p := range packages {
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\n\n", p.name, p.newVersion)
		records = append(records, statusDirTestRecord{
			name:     p.name,
			contents: fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: arm64\n", p.name, p.oldVersion),
			md5sums:  true,
		})
	}
	status.WriteString("Package: " + untouched + "\nStatus: install ok installed\nArchitecture: arm64\nVersion: 13.8+deb13u8+dhi0\n")
	records = append(records, statusDirTestRecord{
		name:     untouched,
		contents: "Package: " + untouched + "\nVersion: 13.8+deb13u8+dhi0\nArchitecture: arm64\n",
		md5sums:  true,
	})

	dpkgLib := writePruneStatusdFixture(t, status.String(), records)

	// Same package reported by both inventories with different versions.
	duplicates := func() int {
		statusVersions := map[string]string{untouched: "13.8+deb13u8+dhi0"}
		for _, p := range packages {
			statusVersions[p.name] = p.newVersion
		}
		count := 0
		for _, name := range pruneStatusdRecords(t, dpkgLib) {
			if strings.HasSuffix(name, ".md5sums") {
				continue
			}
			contents, err := os.ReadFile(filepath.Join(dpkgLib, "status.d", name))
			require.NoError(t, err)
			recordName, recordVersion, err := parseStatusDirectoryPackage(contents)
			require.NoError(t, err)
			if version, ok := statusVersions[recordName]; ok && version != recordVersion {
				count++
			}
		}
		return count
	}

	require.Equal(t, len(packages), duplicates())
	runEmbeddedShellScript(t, []byte(pruneStaleStatusdScript), map[string]string{"DPKG_LIB": dpkgLib})
	assert.Zero(t, duplicates())
	assert.ElementsMatch(t, []string{untouched, untouched + ".md5sums"}, pruneStatusdRecords(t, dpkgLib))
}

func TestUpdateCACertificatesShim(t *testing.T) {
	const (
		firstCert  = "-----BEGIN CERTIFICATE-----\nfirst\n-----END CERTIFICATE-----"
		secondCert = "-----BEGIN CERTIFICATE-----\nsecond\n-----END CERTIFICATE-----"
		localCert  = "-----BEGIN CERTIFICATE-----\nlocal\n-----END CERTIFICATE-----"
	)
	setup := func(t *testing.T) (root, conf string) {
		t.Helper()
		root = t.TempDir()
		for path, contents := range map[string]string{
			"usr/share/ca-certificates/mozilla/a.crt":    firstCert, // no trailing newline
			"usr/share/ca-certificates/mozilla/b.crt":    secondCert + "\n",
			"usr/share/ca-certificates/mozilla/old.crt":  "removed from the package\n",
			"usr/local/share/ca-certificates/site.crt":   localCert + "\n",
			"etc/ssl/certs/ca-certificates.crt":          "stale bundle\n",
			"usr/sbin/update-ca-certificates":            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$TOOL_LOG\"\n",
			"usr/share/ca-certificates/mozilla/zzz.crt":  "disabled\n",
			"usr/share/ca-certificates/mozilla/skip.crt": "not listed\n",
		} {
			full := filepath.Join(root, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
			require.NoError(t, os.WriteFile(full, []byte(contents), 0o600))
		}
		require.NoError(t, os.Chmod(filepath.Join(root, "usr/sbin/update-ca-certificates"), 0o755))
		require.NoError(t, os.Chmod(filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), 0o555))
		conf = filepath.Join(t.TempDir(), "ca-certificates.conf")
		require.NoError(t, os.WriteFile(conf, []byte("# comment\n\nmozilla/a.crt\n!mozilla/zzz.crt\nmozilla/b.crt\nmozilla/missing.crt\n"), 0o600))
		return root, conf
	}

	t.Run("rebuilds only the bundle for a distroless target", func(t *testing.T) {
		root, conf := setup(t)
		toolLog := filepath.Join(t.TempDir(), "tool.log")
		output := runEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"DPKG_ROOT":                     root,
			"POSTINST_CA_CERTIFICATES_CONF": conf,
			"TOOL_LOG":                      toolLog,
		})
		assert.Contains(t, string(output), "mozilla/missing.crt not found")

		bundle := filepath.Join(root, "etc/ssl/certs/ca-certificates.crt")
		assertFileContent(t, bundle, firstCert+"\n"+secondCert+"\n"+localCert+"\n")
		info, err := os.Stat(bundle)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o555), info.Mode().Perm(), "bundle mode must be preserved")
		assert.NoFileExists(t, toolLog, "the target tool needs openssl and must not run for a bundle-only target")
		assert.NoFileExists(t, filepath.Join(root, "etc/ca-certificates.conf"))
		entries, err := os.ReadDir(filepath.Join(root, "etc/ssl/certs"))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no per-certificate links may be added")
	})

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"trigger", nil, ""},
		{"fresh install", []string{"--hooksdir", "", "--fresh"}, " --hooksdir  --fresh"},
	} {
		t.Run("runs the archive tool without target hooks on "+tc.name, func(t *testing.T) {
			root, _ := setup(t)
			require.NoError(t, os.WriteFile(filepath.Join(root, "etc/ca-certificates.conf"), []byte("mozilla/a.crt\n"), 0o600))
			dir := t.TempDir()
			bin := filepath.Join(dir, "package/usr/sbin")
			require.NoError(t, os.MkdirAll(bin, 0o755))
			writeTestExecutable(t, bin, "update-ca-certificates", "#!/bin/sh\nprintf 'archive %s\\n' \"$*\"\n")
			shim := writeTestExecutable(t, dir, "update-ca-certificates", string(updateCACertificatesShimScript))
			cmd := exec.Command(shim, tc.args...)
			cmd.Env = append(os.Environ(), "DPKG_ROOT="+root)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			assert.Equal(t, "archive --sysroot "+root+tc.want+" --hooksdir \n", string(output))
			assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), "stale bundle\n")
		})
	}

	t.Run("never falls back to the executable in the target", func(t *testing.T) {
		root, _ := setup(t)
		require.NoError(t, os.WriteFile(filepath.Join(root, "etc/ca-certificates.conf"), []byte("mozilla/a.crt\n"), 0o600))
		toolLog := filepath.Join(t.TempDir(), "tool.log")
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"DPKG_ROOT": root, "TOOL_LOG": toolLog,
		})
		require.Error(t, err)
		assert.Contains(t, string(output), "missing update-ca-certificates from the downloaded package")
		assert.NoFileExists(t, toolLog)
	})

	t.Run("refuses an empty bundle", func(t *testing.T) {
		root, _ := setup(t)
		emptyConf := filepath.Join(t.TempDir(), "ca-certificates.conf")
		require.NoError(t, os.WriteFile(emptyConf, []byte("# nothing enabled\n"), 0o600))
		require.NoError(t, os.RemoveAll(filepath.Join(root, "usr/local/share/ca-certificates")))
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"DPKG_ROOT": root, "POSTINST_CA_CERTIFICATES_CONF": emptyConf,
		})
		require.Error(t, err)
		assert.Contains(t, string(output), "refusing to replace")
		assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), "stale bundle\n")
	})

	t.Run("rejects a bundle link that leaves the target root", func(t *testing.T) {
		root, conf := setup(t)
		outside := filepath.Join(t.TempDir(), "outside.crt")
		require.NoError(t, os.WriteFile(outside, []byte("outside\n"), 0o600))
		bundle := filepath.Join(root, "etc/ssl/certs/ca-certificates.crt")
		require.NoError(t, os.Remove(bundle))
		require.NoError(t, os.Symlink(outside, bundle))
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"DPKG_ROOT": root, "POSTINST_CA_CERTIFICATES_CONF": conf,
		})
		require.Error(t, err)
		assert.Contains(t, string(output), "escapes the mounted root")
		assertFileContent(t, outside, "outside\n")
	})
}

func TestAptGetDownloadScriptProvidesUpdateCACertificatesToMaintainerScripts(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	downloadDir := filepath.Join(workDir, "downloads")
	dpkgRoot := filepath.Join(workDir, "rootfs")
	packagesPath := filepath.Join(workDir, "packages.txt")
	floorsPath := filepath.Join(workDir, "version-floors")
	toolLog := filepath.Join(workDir, "archive-tool.log")
	postinstLog := filepath.Join(workDir, "postinst.log")

	require.NoError(t, os.MkdirAll(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "info"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"),
		[]byte("Package: ca-certificates\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n"), 0o600))
	require.NoError(t, os.WriteFile(packagesPath, []byte("ca-certificates\n"), 0o600))
	require.NoError(t, os.WriteFile(floorsPath, []byte("ca-certificates|1.0|2.0\n"), 0o600))
	finalizePath := writeTestExecutable(t, workDir, "finalize.sh", string(finalizeDPKGStatusScript))
	shimPath := writeTestExecutable(t, workDir, "update_ca_certificates_shim.sh", string(updateCACertificatesShimScript))

	writeTestExecutable(t, binDir, "apt-get", `#!/bin/sh
command=''
after_separator=false
for arg in "$@"; do
    case "$arg" in
        update|download|install) command=$arg ;;
        --) after_separator=true ;;
        *) if [ "$command" = download ] && [ "$after_separator" = true ]; then : > "$DOWNLOAD_DIR/$arg.deb"; fi ;;
    esac
done
[ "$command" = download ] || [ "$command" = update ] || exit 91
`)
	writeTestExecutable(t, binDir, "dpkg-deb", `#!/bin/sh
if [ "$1" = -x ]; then
    mkdir -p "$3/usr/sbin"
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "$TOOL_LOG"\n' > "$3/usr/sbin/update-ca-certificates"
    chmod 0755 "$3/usr/sbin/update-ca-certificates"
    exit 0
fi
case "$3" in Package) echo ca-certificates ;; Version) echo 2.0 ;; *) exit 2 ;; esac
`)
	// Model ca-certificates: unpacking installs the tool into the root, and the
	// chrootless postinst then calls update-ca-certificates by name.
	writeTestExecutable(t, binDir, "dpkg", `#!/bin/sh
set -e
if [ "$1" = '--compare-versions' ]; then
    case "$2|$3|$4" in '2.0|ge|1.0'|'2.0|ge|2.0') exit 0 ;; *) exit 2 ;; esac
fi
case " $* " in
    *" --install "*)
        mkdir -p "$DPKG_ROOT/usr/sbin"
        printf '#!/bin/sh\nexit 87\n' > "$DPKG_ROOT/usr/sbin/update-ca-certificates"
        chmod 0755 "$DPKG_ROOT/usr/sbin/update-ca-certificates"
        printf '\nPackage: ca-certificates\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64\n' >> "$DPKG_ROOT/var/lib/dpkg/status"
        ;;
esac
# The postinst runs from the tooling image, so only PATH can provide the command.
command -v update-ca-certificates > "$POSTINST_LOG"
update-ca-certificates --fresh
`)

	output, err := executeEmbeddedShellScript(t, aptGetDownloadScript, map[string]string{
		"PATH":                               binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"IGNORE_ERRORS":                      "false",
		"UPDATE_ALL":                         "false",
		"DPKG_ROOT":                          dpkgRoot,
		"DOWNLOAD_DIR":                       downloadDir,
		"PACKAGES_FILE":                      packagesPath,
		"VERSION_FLOORS_FILE":                floorsPath,
		"FINALIZE_DPKG_STATUS_SCRIPT":        finalizePath,
		"UPDATE_CA_CERTIFICATES_SHIM_SCRIPT": shimPath,
		"DPKG_INSTALLATION_MODE":             dpkgInstallationModeExternalStatusDirectory.String(),
		"STATUSD_FILE_MAP":                   "ca-certificates\tca-certificates\n",
		"TOOL_LOG":                           toolLog,
		"POSTINST_LOG":                       postinstLog,
	})
	require.NoError(t, err, "script output: %s", output)

	calls, err := os.ReadFile(toolLog)
	require.NoError(t, err)
	// dpkg runs the postinst for the install and again for the configure pass.
	assert.Equal(t, strings.Repeat("--sysroot "+dpkgRoot+" --fresh --hooksdir \n", 2), string(calls))
	shimUsed, err := os.ReadFile(postinstLog)
	require.NoError(t, err)
	assert.Contains(t, string(shimUsed), "maintainer-shims/update-ca-certificates")
	assert.NoDirExists(t, filepath.Join(downloadDir, "maintainer-shims"), "the shim must not outlive the installation")
}

func TestUpdateCACertificatesShimKeepsSourcesInsideTargetRoot(t *testing.T) {
	const (
		goodCert    = "-----BEGIN CERTIFICATE-----\ngood\n-----END CERTIFICATE-----\n"
		outsideCert = "-----BEGIN CERTIFICATE-----\ntooling\n-----END CERTIFICATE-----\n"
		innerCert   = "-----BEGIN CERTIFICATE-----\ninner\n-----END CERTIFICATE-----\n"
	)
	write := func(t *testing.T, path, contents string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	}
	setup := func(t *testing.T) (root, outside, conf string) {
		t.Helper()
		base := t.TempDir()
		root = filepath.Join(base, "root")
		outside = filepath.Join(base, "tooling.crt")
		write(t, outside, outsideCert)
		write(t, filepath.Join(root, "usr/share/ca-certificates/mozilla/good.crt"), goodCert)
		write(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), "stale\n")
		write(t, filepath.Join(root, "usr/sbin/update-ca-certificates"), "#!/bin/sh\nexit 0\n")
		require.NoError(t, os.Chmod(filepath.Join(root, "usr/sbin/update-ca-certificates"), 0o700))
		conf = filepath.Join(base, "ca-certificates.conf")
		return root, outside, conf
	}
	run := func(t *testing.T, root, conf string) string {
		t.Helper()
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"DPKG_ROOT": root, "POSTINST_CA_CERTIFICATES_CONF": conf,
		})
		require.NoError(t, err, "script output: %s", output)
		return string(output)
	}

	t.Run("skips configuration entries that climb out of the root", func(t *testing.T) {
		root, outside, conf := setup(t)
		rel, err := filepath.Rel(filepath.Join(root, "usr/share/ca-certificates"), outside)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(conf, []byte("mozilla/good.crt\n"+rel+"\n"), 0o600))
		output := run(t, root, conf)
		assert.Contains(t, output, "not inside the target root")
		assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), goodCert)
	})

	t.Run("skips absolute symlinks that resolve in the tooling image", func(t *testing.T) {
		root, outside, conf := setup(t)
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "usr/share/ca-certificates/mozilla/link.crt")))
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "usr/share/ca-certificates/mozilla/dir")))
		require.NoError(t, os.MkdirAll(filepath.Join(root, "usr/local/share/ca-certificates"), 0o750))
		require.NoError(t, os.Symlink(outside, filepath.Join(root, "usr/local/share/ca-certificates/local-link.crt")))
		require.NoError(t, os.WriteFile(conf, []byte("mozilla/good.crt\nmozilla/link.crt\n"), 0o600))
		output := run(t, root, conf)
		assert.Contains(t, output, "not inside the target root")
		assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), goodCert)
	})

	t.Run("follows symlinks that stay inside the root", func(t *testing.T) {
		root, _, conf := setup(t)
		write(t, filepath.Join(root, "etc/ssl/inner.crt"), innerCert)
		require.NoError(t, os.Symlink("../../../../etc/ssl/inner.crt", filepath.Join(root, "usr/share/ca-certificates/mozilla/rel.crt")))
		require.NoError(t, os.WriteFile(conf, []byte("mozilla/good.crt\nmozilla/rel.crt\n"), 0o600))
		run(t, root, conf)
		assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), goodCert+innerCert)
	})

	t.Run("keeps the old bundle when the copy fails", func(t *testing.T) {
		root, _, conf := setup(t)
		require.NoError(t, os.WriteFile(conf, []byte("mozilla/good.crt\n"), 0o600))
		binDir := t.TempDir()
		writeTestExecutable(t, binDir, "cp", "#!/bin/sh\nexit 1\n")
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"PATH":      binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"DPKG_ROOT": root, "POSTINST_CA_CERTIFICATES_CONF": conf,
		})
		require.Error(t, err, "script output: %s", output)
		assertFileContent(t, filepath.Join(root, "etc/ssl/certs/ca-certificates.crt"), "stale\n")
		entries, err := os.ReadDir(filepath.Join(root, "etc/ssl/certs"))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "no temporary file may be left next to the bundle")
	})

	t.Run("replaces the bundle through a rename in its own directory", func(t *testing.T) {
		root, _, conf := setup(t)
		require.NoError(t, os.WriteFile(conf, []byte("mozilla/good.crt\n"), 0o600))
		bundle := filepath.Join(root, "etc/ssl/certs/ca-certificates.crt")
		require.NoError(t, os.Chmod(bundle, 0o555))
		binDir := t.TempDir()
		mvLog := filepath.Join(t.TempDir(), "mv.log")
		writeTestExecutable(t, binDir, "mv", "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$MV_LOG\"\nexec /bin/mv \"$@\"\n")
		output, err := executeEmbeddedShellScript(t, updateCACertificatesShimScript, map[string]string{
			"PATH":      binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"DPKG_ROOT": root, "POSTINST_CA_CERTIFICATES_CONF": conf, "MV_LOG": mvLog,
		})
		require.NoError(t, err, "script output: %s", output)
		logged, err := os.ReadFile(mvLog)
		require.NoError(t, err)
		realBundle, err := filepath.EvalSymlinks(bundle)
		require.NoError(t, err)
		assert.Contains(t, string(logged), filepath.Dir(realBundle)+"/.ca-certificates.crt.")
		assert.True(t, strings.HasSuffix(strings.TrimSpace(string(logged)), realBundle))
		info, err := os.Stat(bundle)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o555), info.Mode().Perm())
	})
}

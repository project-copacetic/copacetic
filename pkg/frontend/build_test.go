package frontend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	copabuildkit "github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/pkgmgr"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	frontendReleaseRoot = "release"
	sourceLabel         = "source"
)

// Note: buildPatchedImage tests are covered by e2e tests in test/e2e/frontend/
// since they require a real BuildKit gateway client and complex setup.
// This file tests helper functions that can be unit tested.

func TestEnsureTempDirCreatesMissingDir(t *testing.T) {
	// Simulate the FROM scratch frontend image where /tmp does not exist.
	// Point TMPDIR at a not-yet-created path under a real temp dir, then
	// verify ensureTempDir() materializes it so os.MkdirTemp("", ...) works.
	parent := t.TempDir()
	missing := filepath.Join(parent, "does-not-exist-yet")

	t.Setenv("TMPDIR", missing)

	// Sanity: the directory really is missing before we call ensureTempDir.
	_, err := os.Stat(missing)
	require.True(t, os.IsNotExist(err), "expected %s to not exist", missing)

	require.NoError(t, ensureTempDir(), "ensureTempDir should create missing TempDir")

	info, err := os.Stat(missing)
	require.NoError(t, err)
	require.True(t, info.IsDir(), "expected %s to be a directory", missing)

	// MkdirTemp("", ...) must now succeed against the freshly created dir.
	tmpDir, err := os.MkdirTemp("", "copa-frontend-report-")
	require.NoError(t, err)
	defer os.RemoveAll(tmpDir)
	assert.True(t, strings.HasPrefix(tmpDir, missing), "tmp dir %s should be inside %s", tmpDir, missing)
}

func TestPlatformSpecificReportFilename(t *testing.T) {
	t.Run("AMD64 platform", func(t *testing.T) {
		// Test the platform-specific filename construction logic
		// This mimics the logic in buildPatchedImage
		osName := osLinux
		arch := "amd64"
		variant := ""

		platformFile := osName + "-" + arch
		if variant != "" {
			platformFile = platformFile + "-" + variant
		}
		platformFile += jsonExt

		assert.Equal(t, "linux-amd64.json", platformFile)
	})

	t.Run("ARM64 v8 platform with variant", func(t *testing.T) {
		osName := osLinux
		arch := "arm64"
		variant := "v8"

		platformFile := osName + "-" + arch
		if variant != "" {
			platformFile = platformFile + "-" + variant
		}
		platformFile += jsonExt

		assert.Equal(t, "linux-arm64-v8.json", platformFile)
	})

	t.Run("ARM v7 platform", func(t *testing.T) {
		osName := osLinux
		arch := "arm"
		variant := "v7"

		platformFile := osName + "-" + arch
		if variant != "" {
			platformFile = platformFile + "-" + variant
		}
		platformFile += jsonExt

		assert.Equal(t, "linux-arm-v7.json", platformFile)
	})
}

func TestReportDirectoryStructure(t *testing.T) {
	t.Run("Create directory with platform-specific reports", func(t *testing.T) {
		// Create temporary directory
		tmpDir := t.TempDir()

		// Create platform-specific report files
		platforms := []string{
			"linux-amd64.json",
			"linux-arm64.json",
			"linux-arm-v7.json",
		}

		for _, platform := range platforms {
			reportPath := filepath.Join(tmpDir, platform)
			err := os.WriteFile(reportPath, []byte(`{"vulnerabilities":[]}`), 0o600)
			require.NoError(t, err)

			// Verify file exists
			_, err = os.Stat(reportPath)
			assert.NoError(t, err)
		}

		// Verify directory exists
		fi, err := os.Stat(tmpDir)
		require.NoError(t, err)
		assert.True(t, fi.IsDir())

		// Read directory and verify files
		entries, err := os.ReadDir(tmpDir)
		require.NoError(t, err)
		assert.Len(t, entries, 3)
	})

	t.Run("Platform-specific report file discovery", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Create some platform-specific files
		testFiles := map[string]bool{
			"linux-amd64.json": true,  // Should be found
			"linux-arm64.json": true,  // Should be found
			"report.json":      false, // Generic report
			"other.txt":        false, // Non-JSON file
			"linux-amd64.txt":  false, // Wrong extension
		}

		for filename := range testFiles {
			err := os.WriteFile(filepath.Join(tmpDir, filename), []byte("test"), 0o600)
			require.NoError(t, err)
		}

		// Check directory for platform-specific JSON files
		entries, err := os.ReadDir(tmpDir)
		require.NoError(t, err)

		platformFiles := 0
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == jsonExt {
				// Check if filename matches platform pattern (contains hyphen)
				name := entry.Name()
				baseName := name[:len(name)-len(filepath.Ext(name))]
				if filepath.Ext(name) == jsonExt && len(baseName) > 0 && filepath.Base(baseName) == baseName {
					// This is a potential platform-specific file if it contains a hyphen
					if testFiles[entry.Name()] {
						platformFiles++
					}
				}
			}
		}

		assert.Equal(t, 2, platformFiles)
	})
}

func TestReportFileValidation(t *testing.T) {
	t.Run("Valid single report file", func(t *testing.T) {
		tmpDir := t.TempDir()
		reportFile := filepath.Join(tmpDir, "report.json")

		// Write valid JSON
		validJSON := `{"vulnerabilities":[{"id":"CVE-2023-1234"}]}`
		err := os.WriteFile(reportFile, []byte(validJSON), 0o600)
		require.NoError(t, err)

		// Verify file exists and can be read
		data, err := os.ReadFile(reportFile)
		require.NoError(t, err)
		assert.Contains(t, string(data), "CVE-2023-1234")
	})

	t.Run("Empty report file", func(t *testing.T) {
		tmpDir := t.TempDir()
		reportFile := filepath.Join(tmpDir, "empty.json")

		// Write empty JSON
		err := os.WriteFile(reportFile, []byte(`{}`), 0o600)
		require.NoError(t, err)

		// Verify file exists
		_, err = os.Stat(reportFile)
		assert.NoError(t, err)
	})

	t.Run("Missing report file", func(t *testing.T) {
		tmpDir := t.TempDir()
		reportFile := filepath.Join(tmpDir, "nonexistent.json")

		// Verify file does not exist
		_, err := os.Stat(reportFile)
		assert.Error(t, err)
		assert.True(t, os.IsNotExist(err))
	})
}

func TestValidateFrontendReportPlatforms(t *testing.T) {
	reportDir := t.TempDir()
	reportFile := filepath.Join(reportDir, "report.json")
	require.NoError(t, os.WriteFile(reportFile, []byte(`{}`), 0o600))

	assert.NoError(t, validateFrontendReportPlatforms(reportFile, []string{"linux/amd64"}))
	assert.NoError(t, validateFrontendReportPlatforms(reportDir, []string{"linux/amd64", "linux/arm64"}))
	err := validateFrontendReportPlatforms(reportFile, []string{"linux/amd64", "linux/arm64"})
	require.ErrorContains(t, err, "a single report file can target only one platform")
}

func TestValidateFrontendReportPlatform(t *testing.T) {
	tests := []struct {
		name    string
		updates *unversioned.UpdateManifest
		target  *ocispecs.Platform
		wantErr string
	}{
		{name: "nil report", target: &ocispecs.Platform{OS: osLinux, Architecture: "amd64"}},
		{name: "report without architecture", updates: &unversioned.UpdateManifest{}},
		{
			name: "matching normalized architecture",
			updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
				Config: unversioned.Config{Arch: "aarch64", Variant: "v8"},
			}},
			target: &ocispecs.Platform{OS: osLinux, Architecture: "arm64"},
		},
		{
			name: "Windows image",
			updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
				Config: unversioned.Config{OS: "windows", Arch: "amd64"},
			}},
			target:  &ocispecs.Platform{OS: osLinux, Architecture: "amd64"},
			wantErr: "describes a windows image",
		},
		{
			name: "mismatched architecture",
			updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
				Config: unversioned.Config{Arch: "amd64"},
			}},
			target:  &ocispecs.Platform{OS: osLinux, Architecture: "arm64"},
			wantErr: "scan report platform linux/amd64 does not match target platform linux/arm64",
		},
		{
			name: "mismatched variant",
			updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
				Config: unversioned.Config{Arch: "arm", Variant: "v6"},
			}},
			target:  &ocispecs.Platform{OS: osLinux, Architecture: "arm", Variant: "v7"},
			wantErr: "scan report platform linux/arm/v6 does not match target platform linux/arm/v7",
		},
		{
			name: "missing target",
			updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
				Config: unversioned.Config{Arch: "amd64"},
			}},
			wantErr: "without a target platform",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateFrontendReportPlatform(test.updates, test.target)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestTempDirPatterns(t *testing.T) {
	t.Run("Single file temp dir pattern", func(t *testing.T) {
		// This tests the temp directory pattern used in extractReportFromContext
		tmpDir, err := os.MkdirTemp("", "copa-frontend-report-")
		require.NoError(t, err)
		defer os.RemoveAll(tmpDir)

		assert.Contains(t, tmpDir, "copa-frontend-report-")

		// Verify we can write to it
		testFile := filepath.Join(tmpDir, "test.json")
		err = os.WriteFile(testFile, []byte("test"), 0o600)
		assert.NoError(t, err)
	})

	t.Run("Directory temp dir pattern", func(t *testing.T) {
		// This tests the temp directory pattern used for report directories
		tmpDir, err := os.MkdirTemp("", "copa-frontend-reports-")
		require.NoError(t, err)
		defer os.RemoveAll(tmpDir)

		assert.Contains(t, tmpDir, "copa-frontend-reports-")

		// Verify we can create multiple files
		files := []string{"linux-amd64.json", "linux-arm64.json"}
		for _, file := range files {
			err = os.WriteFile(filepath.Join(tmpDir, file), []byte("test"), 0o600)
			assert.NoError(t, err)
		}
	})
}

func TestReportPathLogic(t *testing.T) {
	t.Run("Detect directory vs file", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Create a directory
		subDir := filepath.Join(tmpDir, "reports")
		err := os.Mkdir(subDir, 0o755)
		require.NoError(t, err)

		// Create a file
		reportFile := filepath.Join(tmpDir, "report.json")
		err = os.WriteFile(reportFile, []byte("{}"), 0o600)
		require.NoError(t, err)

		// Test directory detection
		fi, err := os.Stat(subDir)
		require.NoError(t, err)
		assert.True(t, fi.IsDir())

		// Test file detection
		fi, err = os.Stat(reportFile)
		require.NoError(t, err)
		assert.False(t, fi.IsDir())
	})

	t.Run("Platform-specific file within directory", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Create platform-specific files
		platforms := map[string]string{
			"linux-amd64.json": `{"platform":"amd64"}`,
			"linux-arm64.json": `{"platform":"arm64"}`,
		}

		for filename, content := range platforms {
			path := filepath.Join(tmpDir, filename)
			err := os.WriteFile(path, []byte(content), 0o600)
			require.NoError(t, err)
		}

		// Test looking for specific platform file
		targetPlatform := "linux-amd64.json"
		specificPath := filepath.Join(tmpDir, targetPlatform)

		_, err := os.Stat(specificPath)
		assert.NoError(t, err)

		// Test looking for non-existent platform
		nonExistentPath := filepath.Join(tmpDir, "linux-s390x.json")
		_, err = os.Stat(nonExistentPath)
		assert.Error(t, err)
		assert.True(t, os.IsNotExist(err))
	})
}

func TestJSONFileFiltering(t *testing.T) {
	t.Run("Filter only JSON files from directory", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Create mix of files
		files := map[string]string{
			"report1.json": "{}",
			"report2.json": "{}",
			"readme.md":    "# Readme",
			"config.yaml":  "key: value",
			"data.txt":     "text",
		}

		for filename, content := range files {
			err := os.WriteFile(filepath.Join(tmpDir, filename), []byte(content), 0o600)
			require.NoError(t, err)
		}

		// Read and filter JSON files
		entries, err := os.ReadDir(tmpDir)
		require.NoError(t, err)

		jsonFiles := []string{}
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == jsonExt {
				jsonFiles = append(jsonFiles, entry.Name())
			}
		}

		assert.Len(t, jsonFiles, 2)
		assert.Contains(t, jsonFiles, "report1.json")
		assert.Contains(t, jsonFiles, "report2.json")
	})
}

func TestFrontendResultMetadataIncludesChiselAnnotations(t *testing.T) {
	configData, err := json.Marshal(ocispecs.Image{
		Config: ocispecs.ImageConfig{
			Labels: map[string]string{
				"existing":                     "preserved",
				pkgmgr.ChiselReleaseAnnotation: "stale-release",
				pkgmgr.ChiselVersionAnnotation: "stale-version",
			},
		},
	})
	require.NoError(t, err)
	platform := ocispecs.Platform{OS: osLinux, Architecture: "amd64"}
	annotations := map[string]string{
		pkgmgr.ChiselReleaseAnnotation: "ubuntu-24.04",
		pkgmgr.ChiselVersionAnnotation: "v1.4.2",
	}

	metadata, err := frontendResultMetadata(configData, nil, &platform, annotations, nil)
	require.NoError(t, err)

	configKey := exptypes.ExporterImageConfigKey + "/linux/amd64"
	var image ocispecs.Image
	require.NoError(t, json.Unmarshal(metadata[configKey], &image))
	assert.Equal(t, "preserved", image.Config.Labels["existing"])
	assert.Equal(t, "ubuntu-24.04", image.Config.Labels[pkgmgr.ChiselReleaseAnnotation])
	assert.Equal(t, "v1.4.2", image.Config.Labels[pkgmgr.ChiselVersionAnnotation])
	assert.Equal(t, []byte("ubuntu-24.04"), metadata[exptypes.AnnotationManifestKey(&platform, pkgmgr.ChiselReleaseAnnotation)])
	assert.Equal(t, []byte("v1.4.2"), metadata[exptypes.AnnotationManifestKey(&platform, pkgmgr.ChiselVersionAnnotation)])
}

func TestFrontendResultMetadataPreservesSuppliedChiselAnnotationsOnNoUpdate(t *testing.T) {
	baseConfig, err := json.Marshal(ocispecs.Image{
		Config: ocispecs.ImageConfig{
			Labels: map[string]string{sourceLabel: "base-image"},
		},
	})
	require.NoError(t, err)
	patchedConfig, err := json.Marshal(ocispecs.Image{
		Config: ocispecs.ImageConfig{
			User: "1001:1001",
			Labels: map[string]string{
				sourceLabel:                    "supplied-image",
				pkgmgr.ChiselReleaseAnnotation: "ubuntu-24.04",
				pkgmgr.ChiselVersionAnnotation: "v1.4.2",
			},
		},
	})
	require.NoError(t, err)
	platform := ocispecs.Platform{OS: osLinux, Architecture: "amd64"}

	metadata, err := frontendResultMetadata(baseConfig, patchedConfig, &platform, nil, nil)
	require.NoError(t, err)

	configKey := exptypes.ExporterImageConfigKey + "/linux/amd64"
	var image ocispecs.Image
	require.NoError(t, json.Unmarshal(metadata[configKey], &image))
	assert.Equal(t, "1001:1001", image.Config.User)
	assert.Equal(t, "supplied-image", image.Config.Labels[sourceLabel])
	assert.Equal(t, "ubuntu-24.04", image.Config.Labels[pkgmgr.ChiselReleaseAnnotation])
	assert.Equal(t, "v1.4.2", image.Config.Labels[pkgmgr.ChiselVersionAnnotation])
	assert.Equal(t, []byte("ubuntu-24.04"), metadata[exptypes.AnnotationManifestKey(&platform, pkgmgr.ChiselReleaseAnnotation)])
	assert.Equal(t, []byte("v1.4.2"), metadata[exptypes.AnnotationManifestKey(&platform, pkgmgr.ChiselVersionAnnotation)])
	_, sourcePromoted := metadata[exptypes.AnnotationManifestKey(&platform, sourceLabel)]
	assert.False(t, sourcePromoted, "ordinary supplied labels must not be promoted to manifest annotations")
}

func TestFrontendResultMetadataUsesPatchedConfigWhenPresent(t *testing.T) {
	baseConfig, err := json.Marshal(ocispecs.Image{
		Config: ocispecs.ImageConfig{
			User:       "base-user",
			Entrypoint: []string{"/base-entrypoint"},
			Cmd:        []string{"base-command"},
			Env:        []string{"BASE_ONLY=true"},
			WorkingDir: "/base",
			Labels:     map[string]string{sourceLabel: "base"},
		},
	})
	require.NoError(t, err)
	patchedConfig, err := json.Marshal(ocispecs.Image{
		Config: ocispecs.ImageConfig{
			User:       "1001:1001",
			Entrypoint: []string{"/app/entrypoint"},
			Cmd:        []string{"serve", "--production"},
			Env:        []string{"APP_ENV=production", "PORT=8080"},
			WorkingDir: "/app",
			Labels: map[string]string{
				sourceLabel:                    "supplied-image",
				pkgmgr.ChiselVersionAnnotation: "v1.4.2",
			},
		},
	})
	require.NoError(t, err)
	platform := ocispecs.Platform{OS: osLinux, Architecture: "amd64"}

	metadata, err := frontendResultMetadata(
		baseConfig,
		patchedConfig,
		&platform,
		map[string]string{pkgmgr.ChiselReleaseAnnotation: "ubuntu-24.04"},
		nil,
	)
	require.NoError(t, err)

	var image ocispecs.Image
	require.NoError(t, json.Unmarshal(metadata[exptypes.ExporterImageConfigKey+"/linux/amd64"], &image))
	assert.Equal(t, "1001:1001", image.Config.User)
	assert.Equal(t, []string{"/app/entrypoint"}, image.Config.Entrypoint)
	assert.Equal(t, []string{"serve", "--production"}, image.Config.Cmd)
	assert.Equal(t, []string{"APP_ENV=production", "PORT=8080"}, image.Config.Env)
	assert.Equal(t, "/app", image.Config.WorkingDir)
	assert.Equal(t, "supplied-image", image.Config.Labels[sourceLabel])
	assert.Equal(t, "ubuntu-24.04", image.Config.Labels[pkgmgr.ChiselReleaseAnnotation])
	assert.Equal(t, []byte("v1.4.2"), metadata[exptypes.AnnotationManifestKey(&platform, pkgmgr.ChiselVersionAnnotation)])
}

type frontendMetadataTestClient struct {
	gwclient.Client
	result   *gwclient.Result
	warnings []string
}

func (c *frontendMetadataTestClient) Warn(_ context.Context, _ digest.Digest, message string, _ gwclient.WarnOpts) error { //nolint:gocritic // the interface passes it by value
	c.warnings = append(c.warnings, message)
	return nil
}

func (c *frontendMetadataTestClient) Solve(context.Context, gwclient.SolveRequest) (*gwclient.Result, error) {
	return c.result, nil
}

func (c *frontendMetadataTestClient) ResolveImageConfig(
	_ context.Context,
	ref string,
	_ sourceresolver.Opt,
) (string, digest.Digest, []byte, error) {
	config := []byte(`{"architecture":"amd64","os":"linux","config":{"labels":{}}}`)
	return ref, digest.FromString(ref), config, nil
}

func TestResultMetadataClientDecoratesNextSolveAndRestoresClient(t *testing.T) {
	baseResult := gwclient.NewResult()
	baseClient := &frontendMetadataTestClient{result: baseResult}
	frontend := &Frontend{}
	decorator := &resultMetadataClient{
		Client: baseClient,
		owner:  frontend,
		metadata: map[string][]byte{
			exptypes.AnnotationManifestKey(nil, pkgmgr.ChiselReleaseAnnotation): []byte("ubuntu-24.04"),
		},
	}
	frontend.client = decorator

	result, err := frontend.client.Solve(context.Background(), gwclient.SolveRequest{})
	require.NoError(t, err)
	assert.Equal(t, []byte("ubuntu-24.04"), result.Metadata[exptypes.AnnotationManifestKey(nil, pkgmgr.ChiselReleaseAnnotation)])
	assert.Equal(t, baseClient, frontend.client)
}

func TestNativeChiselTargetedPatchErrorText(t *testing.T) {
	assert.Equal(t,
		"targeted patching of native Chisel manifests is not supported; omit --report to run a comprehensive Chisel update",
		pkgmgr.NativeChiselTargetedPatchError,
	)
}

type frontendStatePathReference struct {
	gwclient.Reference
	statErr       error
	readData      []byte
	readErr       error
	statCalls     int
	readFileCalls int
}

func (r *frontendStatePathReference) StatFile(_ context.Context, req gwclient.StatRequest) (*fstypes.Stat, error) {
	r.statCalls++
	if req.Path == pkgmgr.NativeChiselManifestPath && r.statErr != nil {
		return nil, r.statErr
	}
	return &fstypes.Stat{Path: req.Path, Size: int64(len(r.readData))}, nil
}

func (r *frontendStatePathReference) ReadFile(context.Context, gwclient.ReadRequest) ([]byte, error) {
	r.readFileCalls++
	return r.readData, r.readErr
}

func TestBuildPatchedImageRejectsNativeChiselReportBeforeSetup(t *testing.T) {
	for _, ignoreErrors := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignore-errors=%t", ignoreErrors), func(t *testing.T) {
			reference := &frontendStatePathReference{}
			result := gwclient.NewResult()
			result.SetRef(reference)
			frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}

			_, err := frontend.buildPatchedImage(t.Context(), &types.Options{
				Image:       "example.com/community/native-chisel:latest",
				Report:      filepath.Join(t.TempDir(), "not-parsed.json"),
				IgnoreError: ignoreErrors,
			}, nil)

			require.EqualError(t, err, pkgmgr.NativeChiselTargetedPatchError)
			assert.Equal(t, 1, reference.statCalls)
			assert.Zero(t, reference.readFileCalls, "/etc/os-release must not be read before rejecting targeted native patching")
		})
	}
}

func TestBuildPatchedImageReportPreservesNonNativeSetup(t *testing.T) {
	reference := &frontendStatePathReference{
		statErr:  status.Error(codes.NotFound, "missing manifest"),
		readData: []byte("ID=alpine\nVERSION_ID=3.23\n"),
	}
	result := gwclient.NewResult()
	result.SetRef(reference)
	frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}
	platform := ocispecs.Platform{OS: osLinux, Architecture: "arm64"}

	_, err := frontend.buildPatchedImage(t.Context(), &types.Options{
		Image:   "example.com/non-native:latest",
		Report:  writeFrontendReport(t, "report.json", "os-pkgs", "alpine", "1.0.1"),
		Scanner: "trivy",
	}, &platform)

	require.ErrorContains(t, err, "has no linux/arm64 image", "the platform is checked after setup")
	assert.GreaterOrEqual(t, reference.statCalls, 1)
	assert.GreaterOrEqual(t, reference.readFileCalls, 1, "non-native images must continue through normal OS detection")
}

// writeFrontendReport writes a Trivy report for linux/amd64 with one finding,
// installed at 1.0.0, and returns its path.
func writeFrontendReport(t *testing.T, name, class, pkgType, fixedVersion string) string {
	t.Helper()
	report := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"example.com/app:1","ArtifactType":"container_image",
		"Metadata":{"OS":{"Family":"alpine","Name":"3.23.0"},"ImageConfig":{"architecture":"amd64","os":"linux"}},
		"Results":[{"Class":%q,"Type":%q,"Vulnerabilities":[
			{"VulnerabilityID":"CVE-1","PkgName":"pkg","InstalledVersion":"1.0.0","FixedVersion":%q}]}]}`, class, pkgType, fixedVersion)
	file := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(file, []byte(report), 0o600))
	return file
}

// A report without OS updates needs no OS package manager, so the image may
// have no /etc/os-release. A finding that no allowed version fixes leaves
// nothing to install.
func TestBuildPatchedImageLibraryReportNeedsNoOSRelease(t *testing.T) {
	reference := &frontendStatePathReference{
		statErr: status.Error(codes.NotFound, "missing manifest"),
		readErr: status.Error(codes.NotFound, "missing os-release"),
	}
	result := gwclient.NewResult()
	result.SetRef(reference)
	frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}

	_, err := frontend.buildPatchedImage(t.Context(), &types.Options{
		Image:    "example.com/app:1",
		Report:   writeFrontendReport(t, "report.json", utils.LangPackages, utils.PythonPackages, "2.0.0"),
		Scanner:  "trivy",
		PkgTypes: utils.PkgTypeLibrary,
	}, nil)
	require.NoError(t, err)
	assert.Zero(t, reference.readFileCalls)
}

// Every report in a directory is used for the platform it declares, including
// a single one whose name says nothing about a platform.
func TestBuildReportDirectoryWithPlainFileName(t *testing.T) {
	reference := &frontendStatePathReference{statErr: status.Error(codes.NotFound, "missing manifest")}
	result := gwclient.NewResult()
	result.SetRef(reference)
	report := writeFrontendReport(t, "report.json", utils.LangPackages, utils.PythonPackages, "2.0.0")
	frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}

	got, err := frontend.buildFromOptions(t.Context(), &types.Options{
		Image: "example.com/app:1", Report: filepath.Dir(report), Scanner: "trivy", PkgTypes: utils.PkgTypeLibrary,
	})
	require.NoError(t, err)
	assert.Contains(t, got.Refs, "linux/amd64")
}

func TestExplicitNativeChiselOSInfo(t *testing.T) {
	localRelease := t.TempDir()
	tests := []struct {
		name        string
		override    string
		manifestErr error
		wantInfo    *common.OSInfo
	}{
		{
			name:     "named release",
			override: "ubuntu-24.04",
			wantInfo: &common.OSInfo{Type: utils.OSTypeUbuntu, Version: "24.04"},
		},
		{
			name:     "local release",
			override: localRelease,
			wantInfo: &common.OSInfo{Type: utils.OSTypeUbuntu},
		},
		{
			name:     "pinned Git release",
			override: "https://example.com/chisel-releases.git#v1.0.0",
			wantInfo: &common.OSInfo{Type: utils.OSTypeUbuntu},
		},
		{
			name:        "non-native image keeps normal OS detection",
			override:    "ubuntu-24.04",
			manifestErr: status.Error(codes.NotFound, "missing"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := gwclient.NewResult()
			result.SetRef(&frontendStatePathReference{statErr: test.manifestErr})
			client := &frontendMetadataTestClient{result: result}
			state := llb.Scratch()

			info, err := explicitNativeChiselOSInfo(t.Context(), client, &state, nil, test.override)
			require.NoError(t, err)
			assert.Equal(t, test.wantInfo, info)
		})
	}
}

func TestExplicitNativeChiselOSInfoRejectsInvalidNativeOverride(t *testing.T) {
	result := gwclient.NewResult()
	result.SetRef(&frontendStatePathReference{})
	client := &frontendMetadataTestClient{result: result}
	state := llb.Scratch()

	_, err := explicitNativeChiselOSInfo(t.Context(), client, &state, nil, "https://example.com/chisel-releases.git")
	require.ErrorContains(t, err, "must include a pinned commit or tag fragment")
}

func TestRejectTargetedNativeChiselState(t *testing.T) {
	t.Run("native manifest returns exact targeted error", func(t *testing.T) {
		result := gwclient.NewResult()
		result.SetRef(&frontendStatePathReference{})
		client := &frontendMetadataTestClient{result: result}
		state := llb.Scratch()

		err := rejectTargetedNativeChiselState(context.Background(), client, &state, nil)
		require.EqualError(t, err, pkgmgr.NativeChiselTargetedPatchError)
	})

	t.Run("missing manifest remains supported", func(t *testing.T) {
		result := gwclient.NewResult()
		result.SetRef(&frontendStatePathReference{statErr: status.Error(codes.NotFound, "missing")})
		client := &frontendMetadataTestClient{result: result}
		state := llb.Scratch()

		require.NoError(t, rejectTargetedNativeChiselState(context.Background(), client, &state, nil))
	})
}

type frontendInstallManager struct {
	state          *llb.State
	errored        []string
	err            error
	calls          int
	gotManifest    *unversioned.UpdateManifest
	gotIgnoreError bool
}

func (m *frontendInstallManager) InstallUpdates(
	_ context.Context,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	m.calls++
	m.gotManifest = manifest
	m.gotIgnoreError = ignoreErrors
	return m.state, m.errored, m.err
}

func (m *frontendInstallManager) GetPackageType() string {
	return "dpkg"
}

func requireFrontendStateEqual(t *testing.T, expected, actual *llb.State) {
	t.Helper()

	expectedDefinition, err := expected.Marshal(t.Context())
	require.NoError(t, err)
	actualDefinition, err := actual.Marshal(t.Context())
	require.NoError(t, err)
	require.Equal(t, expectedDefinition.ToPB(), actualDefinition.ToPB())
}

func TestInstallFrontendUpdatesNativeNoUpdatesReturnsSuppliedState(t *testing.T) {
	baseState := llb.Scratch().File(llb.Mkfile("/base", 0o644, []byte("base")))
	suppliedState := llb.Scratch().File(llb.Mkfile("/supplied", 0o644, []byte("supplied")))

	for _, ignoreErrors := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignore-errors=%t", ignoreErrors), func(t *testing.T) {
			manager := &frontendInstallManager{
				err: fmt.Errorf("native Chisel image is current: %w", types.ErrNoUpdatesFound),
			}
			config := &copabuildkit.Config{
				ImageState:        baseState,
				PatchedConfigData: []byte(`{"config":{}}`),
				PatchedImageState: suppliedState,
			}

			state, installed, err := installFrontendUpdates(t.Context(), config, manager, nil, "", "", ignoreErrors)

			require.NoError(t, err)
			assert.False(t, installed)
			assert.Equal(t, 1, manager.calls)
			assert.Nil(t, manager.gotManifest)
			assert.Equal(t, ignoreErrors, manager.gotIgnoreError)
			requireFrontendStateEqual(t, &suppliedState, &state)
		})
	}
}

func TestInstallFrontendUpdatesPreservesReportAndIgnoreErrorsBehavior(t *testing.T) {
	baseState := llb.Scratch().File(llb.Mkfile("/base", 0o644, []byte("base")))
	suppliedState := llb.Scratch().File(llb.Mkfile("/supplied", 0o644, []byte("supplied")))
	config := &copabuildkit.Config{
		ImageState:        baseState,
		PatchedConfigData: []byte(`{"config":{}}`),
		PatchedImageState: suppliedState,
	}

	t.Run("empty report returns supplied image without installing", func(t *testing.T) {
		manager := &frontendInstallManager{err: fmt.Errorf("must not be called")}
		emptyReport := &unversioned.UpdateManifest{}

		state, installed, err := installFrontendUpdates(t.Context(), config, manager, emptyReport, "", "", true)

		require.NoError(t, err)
		assert.False(t, installed)
		assert.Zero(t, manager.calls)
		requireFrontendStateEqual(t, &suppliedState, &state)
	})

	t.Run("findings without an allowed fix install nothing", func(t *testing.T) {
		manager := &frontendInstallManager{err: fmt.Errorf("must not be called")}
		unfixable := &unversioned.UpdateManifest{
			OSUpdates:   unversioned.UpdatePackages{{Name: "libc6"}},
			LangUpdates: unversioned.LangUpdatePackages{{Name: "requests", Type: utils.PythonPackages}},
		}

		state, installed, err := installFrontendUpdates(t.Context(), config, manager, unfixable, "", "", false)

		require.NoError(t, err)
		assert.False(t, installed)
		assert.Zero(t, manager.calls)
		requireFrontendStateEqual(t, &suppliedState, &state)
	})

	report := &unversioned.UpdateManifest{
		OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "1.2.3"}},
	}
	installErr := fmt.Errorf("repository unavailable")

	t.Run("unrelated install error remains fatal", func(t *testing.T) {
		manager := &frontendInstallManager{err: installErr}

		_, installed, err := installFrontendUpdates(t.Context(), config, manager, report, "", "", false)

		require.ErrorContains(t, err, "failed to install package updates: repository unavailable")
		assert.False(t, installed)
		assert.Equal(t, 1, manager.calls)
		assert.Same(t, report, manager.gotManifest)
		assert.False(t, manager.gotIgnoreError)
	})

	t.Run("ignore-errors returns supplied image for unrelated failures", func(t *testing.T) {
		client := &frontendMetadataTestClient{result: gwclient.NewResult()}
		withClient := *config
		withClient.Client = client
		manager := &frontendInstallManager{err: installErr} // names no package

		state, installed, err := installFrontendUpdates(t.Context(), &withClient, manager, report, "", "", true)

		require.NoError(t, err)
		assert.False(t, installed)
		assert.Equal(t, 1, manager.calls)
		assert.Same(t, report, manager.gotManifest)
		assert.True(t, manager.gotIgnoreError)
		requireFrontendStateEqual(t, &suppliedState, &state)
		require.Len(t, client.warnings, 1)
		assert.Contains(t, client.warnings[0], "The image is not patched: none of the reported fixes could be applied: libc6")
	})

	t.Run("ignore-errors returns supplied image if no fix is verified", func(t *testing.T) {
		client := &frontendMetadataTestClient{result: gwclient.NewResult()}
		withClient := *config
		withClient.Client = client
		candidate := llb.Image("example.com/candidate")
		manager := &frontendInstallManager{state: &candidate, errored: []string{"libc6"}}

		state, installed, err := installFrontendUpdates(t.Context(), &withClient, manager, report, "", "", true)

		require.NoError(t, err)
		assert.False(t, installed)
		requireFrontendStateEqual(t, &suppliedState, &state)
		require.Len(t, client.warnings, 1)
		assert.Contains(t, client.warnings[0], "The image is not patched: none of the reported fixes could be applied: libc6")
	})

	t.Run("an update that changes nothing is not installed", func(t *testing.T) {
		// Every fixed version was rejected and errors are ignored, so the
		// manager returns the supplied image. The re-patch is not squashed,
		// which would need config.Client.
		manager := &frontendInstallManager{state: &suppliedState}

		state, installed, err := installFrontendUpdates(t.Context(), config, manager, report, "", "", true)

		require.NoError(t, err)
		assert.False(t, installed)
		requireFrontendStateEqual(t, &suppliedState, &state)
	})
}

// TestInstallFrontendUpdatesLibraryOnlyReport checks that a report with only library updates skips the OS
// package manager and runs the language managers, as the CLI does. An unparseable fixed version makes the
// Python manager fail before it needs BuildKit, so its error handling can be checked here.
func TestInstallFrontendUpdatesLibraryOnlyReport(t *testing.T) {
	baseState := llb.Scratch().File(llb.Mkfile("/base", 0o644, []byte("base")))
	suppliedState := llb.Scratch().File(llb.Mkfile("/supplied", 0o644, []byte("supplied")))
	config := &copabuildkit.Config{
		Client:            &frontendMetadataTestClient{result: gwclient.NewResult()},
		ImageState:        baseState,
		PatchedConfigData: []byte(`{"config":{}}`),
		PatchedImageState: suppliedState,
	}
	report := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{Name: "setuptools", InstalledVersion: "72.1.0", FixedVersion: "not-a-version", Type: utils.PythonPackages},
		},
	}

	t.Run("library install error is fatal", func(t *testing.T) {
		manager := &frontendInstallManager{err: fmt.Errorf("must not be called")}

		_, installed, err := installFrontendUpdates(t.Context(), config, manager, report, "", "", false)

		require.ErrorContains(t, err, "failed to install library updates")
		assert.False(t, installed)
		assert.Zero(t, manager.calls)
	})

	t.Run("ignore-errors returns supplied image", func(t *testing.T) {
		manager := &frontendInstallManager{err: fmt.Errorf("must not be called")}

		state, installed, err := installFrontendUpdates(t.Context(), config, manager, report, "", "", true)

		require.NoError(t, err)
		assert.False(t, installed)
		assert.Zero(t, manager.calls)
		requireFrontendStateEqual(t, &suppliedState, &state)
	})
}

func TestCopyFrontendResultMetadata(t *testing.T) {
	source := gwclient.NewResult()
	sourceValue := []byte("ubuntu-24.04")
	source.AddMeta(exptypes.AnnotationManifestKey(nil, pkgmgr.ChiselReleaseAnnotation), sourceValue)
	destination := gwclient.NewResult()

	copyFrontendResultMetadata(destination, source)
	sourceValue[0] = 'x'

	assert.Equal(t, []byte("ubuntu-24.04"), destination.Metadata[exptypes.AnnotationManifestKey(nil, pkgmgr.ChiselReleaseAnnotation)])
}

type frontendReleaseContextReference struct {
	gwclient.Reference
	directories  map[string][]*fstypes.Stat
	files        map[string][]byte
	readRequests []gwclient.ReadRequest
}

func (r *frontendReleaseContextReference) ReadDir(_ context.Context, req gwclient.ReadDirRequest) ([]*fstypes.Stat, error) {
	entries, ok := r.directories[filepath.Clean(req.Path)]
	if !ok {
		return nil, fmt.Errorf("unexpected Chisel release directory read %q", req.Path)
	}
	return entries, nil
}

func (r *frontendReleaseContextReference) StatFile(_ context.Context, req gwclient.StatRequest) (*fstypes.Stat, error) {
	if _, ok := r.directories[filepath.Clean(req.Path)]; ok {
		return &fstypes.Stat{Path: req.Path, Mode: uint32(os.ModeDir | 0o755)}, nil
	}
	data, ok := r.files[filepath.Clean(req.Path)]
	if !ok {
		return nil, fmt.Errorf("unexpected Chisel release file stat %q", req.Path)
	}
	return &fstypes.Stat{Path: req.Path, Mode: uint32(0o644), Size: int64(len(data))}, nil
}

func (r *frontendReleaseContextReference) ReadFile(_ context.Context, req gwclient.ReadRequest) ([]byte, error) {
	data, ok := r.files[filepath.Clean(req.Filename)]
	if !ok {
		return nil, fmt.Errorf("unexpected Chisel release file read %q", req.Filename)
	}
	if req.Range == nil {
		r.readRequests = append(r.readRequests, req)
		return append([]byte(nil), data...), nil
	}

	requestRange := *req.Range
	req.Range = &requestRange
	r.readRequests = append(r.readRequests, req)
	if requestRange.Offset < 0 || requestRange.Length < 0 || requestRange.Offset > len(data) {
		return nil, fmt.Errorf("invalid Chisel release file range %+v for %q", requestRange, req.Filename)
	}
	end := min(requestRange.Offset+requestRange.Length, len(data))
	return append([]byte(nil), data[requestRange.Offset:end]...), nil
}

func TestExtractFrontendContextDirectoryReadsLargeFilesInChunks(t *testing.T) {
	const gatewayChunkSize = 8 << 20

	contents := make([]byte, gatewayChunkSize+17)
	for i := range contents {
		contents[i] = byte(i)
	}
	releaseFile := filepath.Join(frontendReleaseRoot, "large.yaml")
	reference := &frontendReleaseContextReference{
		directories: map[string][]*fstypes.Stat{
			frontendReleaseRoot: {
				{Path: releaseFile, Mode: uint32(0o644), Size: int64(len(contents))},
			},
		},
		files: map[string][]byte{releaseFile: contents},
	}
	destination := t.TempDir()
	fileCount := 0
	var totalBytes int64

	err := extractFrontendContextDirectory(t.Context(), reference, frontendReleaseRoot, destination, &fileCount, &totalBytes)
	require.NoError(t, err)
	assert.Equal(t, 1, fileCount)
	assert.Equal(t, int64(len(contents)), totalBytes)

	extracted, err := os.ReadFile(filepath.Join(destination, "large.yaml"))
	require.NoError(t, err)
	assert.Equal(t, contents, extracted)
	require.Len(t, reference.readRequests, 2)
	assert.Equal(t, &gwclient.FileRange{Offset: 0, Length: gatewayChunkSize}, reference.readRequests[0].Range)
	assert.Equal(t, &gwclient.FileRange{Offset: gatewayChunkSize, Length: gatewayChunkSize}, reference.readRequests[1].Range)
}

func TestExtractFrontendContextDirectoryPreservesSafeRelativeSymlinks(t *testing.T) {
	const releaseContents = "format: v1\n"
	reference := &frontendReleaseContextReference{
		directories: map[string][]*fstypes.Stat{
			frontendReleaseRoot: {
				{Path: "release/release.yaml", Mode: uint32(0o644), Size: int64(len(releaseContents))},
				{Path: "release/slices", Mode: uint32(os.ModeDir | 0o755)},
			},
			filepath.Join(frontendReleaseRoot, "slices"): {
				{
					Path:     "release/slices/current.yaml",
					Mode:     uint32(os.ModeSymlink | 0o777),
					Linkname: "../release.yaml",
				},
			},
		},
		files: map[string][]byte{
			filepath.Join(frontendReleaseRoot, "release.yaml"): []byte(releaseContents),
		},
	}
	destination := t.TempDir()
	fileCount := 0
	var totalBytes int64

	err := extractFrontendContextDirectory(t.Context(), reference, frontendReleaseRoot, destination, &fileCount, &totalBytes)
	require.NoError(t, err)
	assert.Equal(t, 3, fileCount)
	assert.Equal(t, int64(len(releaseContents)), totalBytes)

	linkPath := filepath.Join(destination, "slices", "current.yaml")
	info, err := os.Lstat(linkPath)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink)
	target, err := os.Readlink(linkPath)
	require.NoError(t, err)
	assert.Equal(t, "../release.yaml", target)
	contents, err := os.ReadFile(linkPath)
	require.NoError(t, err)
	assert.Equal(t, releaseContents, string(contents))
}

func TestExtractFrontendContextDirectoryRejectsEscapeThroughInTreeSymlink(t *testing.T) {
	reference := &frontendReleaseContextReference{
		directories: map[string][]*fstypes.Stat{
			frontendReleaseRoot: {
				{Path: "release/pivot", Mode: uint32(os.ModeSymlink | 0o777), Linkname: "."},
				{Path: "release/bad", Mode: uint32(os.ModeSymlink | 0o777), Linkname: "pivot/../outside"},
			},
		},
	}
	parent := t.TempDir()
	destination := filepath.Join(parent, frontendReleaseRoot)
	require.NoError(t, os.Mkdir(destination, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(parent, "outside"), []byte("outside"), 0o600))
	fileCount := 0
	var totalBytes int64

	err := extractFrontendContextDirectory(t.Context(), reference, frontendReleaseRoot, destination, &fileCount, &totalBytes)
	require.ErrorContains(t, err, "does not resolve safely within the release directory")
}

func TestExtractFrontendContextDirectoryRejectsUnsafeEntries(t *testing.T) {
	tests := []struct {
		name        string
		mode        os.FileMode
		linkTarget  string
		errContains string
	}{
		{
			name:        "absolute symlink target",
			mode:        os.ModeSymlink | 0o777,
			linkTarget:  "/etc/passwd",
			errContains: "has an absolute target",
		},
		{
			name:        "escaping symlink target",
			mode:        os.ModeSymlink | 0o777,
			linkTarget:  "../outside",
			errContains: "escapes the release directory",
		},
		{
			name:        "empty symlink target",
			mode:        os.ModeSymlink | 0o777,
			errContains: "has an empty target",
		},
		{
			name:        "special file",
			mode:        os.ModeNamedPipe | 0o600,
			errContains: "unsupported non-regular entry",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reference := &frontendReleaseContextReference{
				directories: map[string][]*fstypes.Stat{
					frontendReleaseRoot: {
						{
							Path:     "release/unsafe",
							Mode:     uint32(test.mode),
							Linkname: test.linkTarget,
						},
					},
				},
			}
			fileCount := 0
			var totalBytes int64

			err := extractFrontendContextDirectory(t.Context(), reference, frontendReleaseRoot, t.TempDir(), &fileCount, &totalBytes)
			require.ErrorContains(t, err, test.errContains)
		})
	}
}

func TestExtractChiselReleaseFromContextRejectsUnsafePaths(t *testing.T) {
	_, err := extractChiselReleaseFromContext(t.Context(), nil, "/absolute/release")
	require.ErrorContains(t, err, "must be relative")

	_, err = extractChiselReleaseFromContext(t.Context(), nil, "../outside")
	require.ErrorContains(t, err, "escapes its BuildKit context")
}

func TestExtractChiselReleaseFromContextUsesStableReleaseBasename(t *testing.T) {
	const releaseContents = "format: v1\n"
	releaseFile := filepath.Join(frontendReleaseRoot, "chisel.yaml")
	reference := &frontendReleaseContextReference{
		directories: map[string][]*fstypes.Stat{
			frontendReleaseRoot: {
				{Path: releaseFile, Mode: uint32(0o644), Size: int64(len(releaseContents))},
			},
		},
		files: map[string][]byte{releaseFile: []byte(releaseContents)},
	}
	result := gwclient.NewResult()
	result.SetRef(reference)
	client := &frontendMetadataTestClient{result: result}

	first, err := extractChiselReleaseFromContext(t.Context(), client, frontendReleaseRoot)
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(filepath.Dir(first)) })
	second, err := extractChiselReleaseFromContext(t.Context(), client, frontendReleaseRoot)
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(filepath.Dir(second)) })

	assert.NotEqual(t, filepath.Dir(first), filepath.Dir(second))
	assert.Equal(t, chiselReleaseExtractionDirName, filepath.Base(first))
	assert.Equal(t, filepath.Base(first), filepath.Base(second))
	contents, err := os.ReadFile(filepath.Join(first, "chisel.yaml"))
	require.NoError(t, err)
	assert.Equal(t, releaseContents, string(contents))
}

func (c *frontendMetadataTestClient) ResolveSourceMetadata(ctx context.Context, op *pb.SourceOp, opt sourceresolver.Opt) (*sourceresolver.MetaResponse, error) {
	ref, dgst, config, err := c.ResolveImageConfig(ctx, strings.TrimPrefix(op.Identifier, "docker-image://"), opt)
	if err != nil {
		return nil, err
	}
	return &sourceresolver.MetaResponse{
		Op:    &pb.SourceOp{Identifier: "docker-image://" + ref},
		Image: &sourceresolver.ResolveImageResponse{Digest: dgst, Config: config},
	}, nil
}

func TestFrontendResultMetadataReplacesOriginAtomically(t *testing.T) {
	original := digest.FromString("original image")
	for _, tc := range []struct {
		name    string
		lineage *types.SourceLineage
	}{
		{"image", &types.SourceLineage{Kind: types.PatchOriginImage, Name: "example.com/app:original", Digest: original}},
		{"unnamed layout", &types.SourceLineage{Kind: types.PatchOriginOCI, Digest: original}},
		{"legacy without verified origin", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels := map[string]string{
				types.AnnotationPatchOriginKind: "stale", types.AnnotationPatchOriginName: "stale", types.AnnotationPatchOriginDigest: "stale",
				ocispecs.AnnotationBaseImageName: "example.com/application:base", ocispecs.AnnotationBaseImageDigest: digest.FromString("application base").String(),
				pkgmgr.ChiselReleaseAnnotation: "ubuntu-24.04",
			}
			raw, err := json.Marshal(ocispecs.Image{Config: ocispecs.ImageConfig{Labels: labels}})
			require.NoError(t, err)
			manager := map[string]string{types.AnnotationPatchOriginName: "manager-stale", pkgmgr.ChiselVersionAnnotation: "v1.4.2"}
			metadata, err := frontendResultMetadata(raw, raw, nil, manager, tc.lineage)
			require.NoError(t, err)
			var image ocispecs.Image
			require.NoError(t, json.Unmarshal(metadata[exptypes.ExporterImageConfigKey], &image))
			for _, key := range []string{types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest} {
				want, present := tc.lineage.Annotations()[key]
				assert.Equal(t, want, image.Config.Labels[key])
				_, exists := image.Config.Labels[key]
				assert.Equal(t, present, exists)
				value, exists := metadata[exptypes.AnnotationManifestKey(nil, key)]
				assert.Equal(t, present, exists)
				assert.Equal(t, want, string(value))
			}
			assert.Equal(t, labels[ocispecs.AnnotationBaseImageName], image.Config.Labels[ocispecs.AnnotationBaseImageName])
			assert.Equal(t, labels[ocispecs.AnnotationBaseImageDigest], image.Config.Labels[ocispecs.AnnotationBaseImageDigest])
			assert.Equal(t, "ubuntu-24.04", string(metadata[exptypes.AnnotationManifestKey(nil, pkgmgr.ChiselReleaseAnnotation)]))
			assert.Equal(t, "v1.4.2", image.Config.Labels[pkgmgr.ChiselVersionAnnotation])
			assert.Equal(t, "manager-stale", manager[types.AnnotationPatchOriginName], "do not mutate caller metadata")
		})
	}
}

// The frontend output records the layers its patch was built on, replacing
// any value carried in the supplied image's runtime config.
func TestFrontendResultMetadataRecordsOriginalChainID(t *testing.T) {
	layers := []digest.Digest{digest.FromString("os"), digest.FromString("old patch")}
	baseConfig, err := json.Marshal(ocispecs.Image{RootFS: ocispecs.RootFS{Type: "layers", DiffIDs: layers}})
	require.NoError(t, err)
	patchedConfig := []byte(`{"config":{"Labels":{"` + types.LabelPatchOriginalChainID + `":"sha256:stale"}}}`)
	platform := ocispecs.Platform{OS: osLinux, Architecture: "amd64"}

	metadata, err := frontendResultMetadata(baseConfig, patchedConfig, &platform, nil, nil)
	require.NoError(t, err)
	var image ocispecs.Image
	require.NoError(t, json.Unmarshal(metadata[exptypes.ExporterImageConfigKey+"/linux/amd64"], &image))
	assert.Equal(t, identity.ChainID(slices.Clone(layers)).String(), image.Config.Labels[types.LabelPatchOriginalChainID])
	_, mirrored := metadata[exptypes.AnnotationManifestKey(&platform, types.LabelPatchOriginalChainID)]
	assert.False(t, mirrored, "the fingerprint is a config label, not a manifest annotation")
}

// A platform without a report is kept as supplied, and is still exported with
// its config rather than one BuildKit would generate.
func TestKeepSuppliedImageKeepsConfig(t *testing.T) {
	reference := &frontendStatePathReference{
		statErr:  status.Error(codes.NotFound, "missing manifest"),
		readData: []byte("ID=alpine\nVERSION_ID=3.23\n"),
	}
	result := gwclient.NewResult()
	result.SetRef(reference)
	frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}
	platform := ocispecs.Platform{OS: osLinux, Architecture: "amd64"}

	_, err := frontend.keepSuppliedImage(t.Context(), &types.Options{Image: "example.com/app:latest"}, &platform)
	require.NoError(t, err)

	client, ok := frontend.client.(*resultMetadataClient)
	require.True(t, ok, "the skipped platform's metadata is attached")
	assert.Contains(t, client.metadata, exptypes.ExporterImageConfigKey+"/linux/amd64")
	assert.Zero(t, reference.statCalls, "an uncovered platform is not inspected for patching")
	assert.Zero(t, reference.readFileCalls, "an uncovered platform needs no OS detection")

	// A single-platform image resolves whatever platform is requested, so an
	// uncovered platform it is not built for is an error, not a relabeled copy.
	other := ocispecs.Platform{OS: osLinux, Architecture: "arm64"}
	frontend = &Frontend{client: &frontendMetadataTestClient{result: result}}
	_, err = frontend.keepSuppliedImage(t.Context(), &types.Options{Image: "example.com/app:latest"}, &other)
	require.ErrorContains(t, err, "has no linux/arm64")
}

// recordingConfigClient serves one image config and records every image it
// is asked to resolve.
type recordingConfigClient struct {
	frontendMetadataTestClient
	config   []byte
	resolved []string
}

func (c *recordingConfigClient) ResolveSourceMetadata(_ context.Context, op *pb.SourceOp, _ sourceresolver.Opt) (*sourceresolver.MetaResponse, error) {
	ref := strings.TrimPrefix(op.Identifier, "docker-image://")
	c.resolved = append(c.resolved, ref)
	return &sourceresolver.MetaResponse{
		Op:    &pb.SourceOp{Identifier: op.Identifier},
		Image: &sourceresolver.ResolveImageResponse{Digest: digest.FromString(ref), Config: c.config},
	}, nil
}

// A requested platform that no report in the directory describes is kept as
// supplied, whatever the report files are named: an arm64 report named for
// amd64 does not make amd64 patched. Its origin is not looked up, and nothing
// is added to its config.
func TestBuildMultiarchKeepsPlatformNoReportDescribes(t *testing.T) {
	config := []byte(`{"architecture":"amd64","os":"linux","config":{"Labels":{` +
		`"BaseImage":"example.com/app:gone","sh.copa.patch.origin.kind":"image","sh.copa.patch.origin.name":"example.com/app:gone",` +
		`"sh.copa.patch.origin.digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}}`)
	arm64Report := []byte(`{
		"SchemaVersion":2,"ArtifactName":"example.com/app:patched","ArtifactType":"container_image",
		"Metadata":{"OS":{"Family":"alpine","Name":"3.21.0"},"ImageConfig":{"architecture":"arm64"}},
		"Results":[{"Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{
			"VulnerabilityID":"CVE-2025-46394","PkgName":"busybox","InstalledVersion":"1.37.0-r8","FixedVersion":"1.37.0-r9"
		}]}]
	}`)
	for _, name := range []string{"scan-only.json", "linux-amd64.json"} {
		t.Run(name, func(t *testing.T) {
			reports := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(reports, name), arm64Report, 0o600))
			client := &recordingConfigClient{frontendMetadataTestClient: frontendMetadataTestClient{result: gwclient.NewResult()}, config: config}
			frontend := &Frontend{client: client}

			result, err := frontend.buildMultiarch(t.Context(), &types.Options{
				Image: "example.com/app:patched", Report: reports, Scanner: "trivy", Platforms: []string{"linux/amd64"},
			})
			require.NoError(t, err)
			require.Len(t, client.warnings, 1)
			assert.Contains(t, client.warnings[0], "The image for linux/amd64 is not patched")

			supplied := "example.com/app@" + digest.FromString("example.com/app:patched").String()
			require.NotEmpty(t, client.resolved)
			assert.Equal(t, "example.com/app:patched", client.resolved[0])
			for _, ref := range client.resolved[1:] {
				assert.Equal(t, supplied, ref, "only the supplied image is read")
			}
			assert.Equal(t, config, result.Metadata[exptypes.ExporterImageConfigKey+"/linux/amd64"], "the config is exported as supplied")
		})
	}
}

// Each report is used for the platform it declares, whatever its file name.
// A report with no OS family, as for a language-only image, is placed too,
// unless it is for another operating system. Only a report that declares no
// architecture is matched by its file name.
func TestPlatformReportFile(t *testing.T) {
	scan := func(osName, family, arch, variant string) string {
		imageConfig := map[string]string{}
		for key, value := range map[string]string{"os": osName, "architecture": arch, "variant": variant} {
			if value != "" {
				imageConfig[key] = value
			}
		}
		metadata := map[string]any{"ImageConfig": imageConfig}
		if family != "" {
			metadata["OS"] = map[string]string{"Family": family, "Name": "3.21.0"}
		}
		data, err := json.Marshal(map[string]any{
			"SchemaVersion": 2, "ArtifactName": "example.com/app:1", "ArtifactType": "container_image",
			"Metadata": metadata, "Results": []any{},
		})
		require.NoError(t, err)
		return string(data)
	}
	amd64 := &ocispecs.Platform{OS: osLinux, Architecture: "amd64"}
	armV6 := &ocispecs.Platform{OS: osLinux, Architecture: "arm", Variant: "v6"}
	for _, tc := range []struct {
		name     string
		files    map[string]string
		platform *ocispecs.Platform
		want     string
	}{
		{"library report by declared platform", map[string]string{"scan-only.json": scan("", "", "amd64", "")}, amd64, "scan-only.json"},
		{"library report for another platform", map[string]string{"linux-amd64.json": scan("", "", "arm64", "")}, amd64, ""},
		{"library report with no platform, by name", map[string]string{"linux-amd64.json": scan("", "", "", "")}, amd64, "linux-amd64.json"},
		{"library report with no platform, other name", map[string]string{"scan-only.json": scan("", "", "", "")}, amd64, ""},
		{"distribution report with no platform, by name", map[string]string{"linux-amd64.json": scan("", "alpine", "", "")}, amd64, "linux-amd64.json"},
		{"report for another operating system", map[string]string{"linux-amd64.json": scan("windows", "", "amd64", "")}, amd64, ""},
		{"report for another operating system beside a Linux one", map[string]string{
			"windows.json": scan("windows", "", "amd64", ""),
			"alpine.json":  scan("linux", "alpine", "amd64", ""),
		}, amd64, "alpine.json"},
		{"declared variant with spaces", map[string]string{"scan.json": scan("linux", "", "arm", " v6 ")}, armV6, "scan.json"},
		{"distribution report with a declared variant with spaces", map[string]string{"scan.json": scan("linux", "alpine", "arm", " v6 ")}, armV6, "scan.json"},
		{"distribution report with a blank architecture, by name", map[string]string{"linux-amd64.json": scan("", "alpine", " ", "")}, amd64, "linux-amd64.json"},
		{"distribution report for another operating system", map[string]string{"scan.json": scan("windows", "alpine", "amd64", "")}, amd64, ""},
		{"distribution report for another operating system beside a Linux one", map[string]string{
			"windows.json": scan("windows", "alpine", "amd64", ""),
			"alpine.json":  scan("linux", "alpine", "amd64", ""),
		}, amd64, "alpine.json"},
		{"declared report beside one named for the platform", map[string]string{
			"scan.json":        scan("linux", "alpine", "amd64", ""),
			"linux-amd64.json": scan("linux", "alpine", "", ""),
		}, amd64, "both describe platform linux/amd64"},
		{"report named for a platform of another operating system", map[string]string{"windows-amd64.json": scan("linux", "alpine", "", "")}, &ocispecs.Platform{OS: "windows", Architecture: "amd64"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
			}
			opts := &types.Options{Report: dir, Scanner: "trivy"}
			placed, unplaced, err := placeReports(opts)
			require.NoError(t, err)

			got, err := platformReportFile(dir, placed, unplaced, tc.platform)
			if strings.Contains(tc.want, "both describe") {
				require.ErrorContains(t, err, tc.want)
				return
			}
			require.NoError(t, err)
			want := tc.want
			if want != "" {
				want = filepath.Join(dir, want)
			}
			assert.Equal(t, want, got)
		})
	}
}

// A report directory that declares no platform, with none requested, is an
// error rather than an empty image index.
func TestBuildMultiarchRequiresAPlatform(t *testing.T) {
	reports := t.TempDir()
	report := `{"SchemaVersion":2,"ArtifactName":"example.com/app:1","ArtifactType":"container_image",` +
		`"Metadata":{"OS":{"Family":"alpine","Name":"3.21.0"},"ImageConfig":{}},"Results":[]}`
	require.NoError(t, os.WriteFile(filepath.Join(reports, "linux-amd64.json"), []byte(report), 0o600))
	frontend := &Frontend{client: &frontendMetadataTestClient{result: gwclient.NewResult()}}

	_, err := frontend.buildMultiarch(t.Context(), &types.Options{Image: "example.com/app:1", Report: reports, Scanner: "trivy"})
	require.ErrorContains(t, err, "request the platforms to patch")
}

type unreadableReportReference struct {
	gwclient.Reference
}

func (unreadableReportReference) ReadDir(context.Context, gwclient.ReadDirRequest) ([]*fstypes.Stat, error) {
	return []*fstypes.Stat{{Path: "linux-arm64.json", Size: 10}}, nil
}

func (unreadableReportReference) ReadFile(context.Context, gwclient.ReadRequest) ([]byte, error) {
	return nil, status.Error(codes.Unavailable, "read failed")
}

// A report that is present but cannot be read fails the build, rather than
// leaving its platform unpatched as if it had no report.
func TestExtractReportDirectoryFailsOnUnreadableReport(t *testing.T) {
	_, err := extractReportDirectory(t.Context(), unreadableReportReference{}, "reports")
	require.ErrorContains(t, err, "failed to extract report file reports/linux-arm64.json")
}

// A platform a report covers is checked against the supplied image too, so a
// single-platform image is not patched and exported under another platform.
func TestBuildPatchedImageRefusesCoveredPlatformMismatch(t *testing.T) {
	reference := &frontendStatePathReference{
		statErr:  status.Error(codes.NotFound, "missing manifest"),
		readData: []byte("ID=alpine\nVERSION_ID=3.23\n"),
	}
	result := gwclient.NewResult()
	result.SetRef(reference)
	frontend := &Frontend{client: &frontendMetadataTestClient{result: result}}
	report := filepath.Join(t.TempDir(), "linux-arm64.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.23"}},"Results":[{"Class":"os-pkgs","Type":"alpine"}]}`), 0o600))
	platform := ocispecs.Platform{OS: osLinux, Architecture: "arm64"}

	_, err := frontend.buildPatchedImage(t.Context(), &types.Options{Image: "example.com/app:latest", Report: report, Scanner: "trivy"}, &platform)
	require.ErrorContains(t, err, "has no linux/arm64 image; it is linux/amd64")
}

// A report whose only fix is skipped leaves the image unpatched, which must not
// look like a patched image unless errors are ignored.
func TestFrontendReportsUnappliedFixes(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"example.com/app:1","Metadata":{"ImageConfig":{"architecture":"amd64","os":"linux"}},`+
		`"Results":[{"Class":"lang-pkgs","Type":"gobinary","Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"stdlib","InstalledVersion":"1.24.0","FixedVersion":"1.24.1"}]}]}`), 0o600))
	for _, ignoreErrors := range []bool{false, true} {
		result := gwclient.NewResult()
		result.SetRef(&frontendStatePathReference{
			statErr: status.Error(codes.NotFound, "missing manifest"), readErr: status.Error(codes.NotFound, "missing os-release"),
		})
		client := &frontendMetadataTestClient{result: result}
		front := &Frontend{client: client}
		_, err := front.buildFromOptions(t.Context(), &types.Options{
			Image: "example.com/app:1", Report: report, Scanner: "trivy", PkgTypes: utils.PkgTypeLibrary, IgnoreError: ignoreErrors,
		})
		if ignoreErrors {
			require.NoError(t, err)
			require.Len(t, client.warnings, 1)
			assert.Contains(t, client.warnings[0], "The image is not patched")
			continue
		}
		require.ErrorIs(t, err, common.ErrNothingApplied)
		require.ErrorContains(t, err, "could be applied: stdlib")
	}
}

// A report without a result for the selected packages does not make them current.
func TestFrontendRejectsReportWithoutOSScan(t *testing.T) {
	for _, ignoreErrors := range []bool{false, true} {
		result := gwclient.NewResult()
		result.SetRef(&frontendStatePathReference{
			statErr: status.Error(codes.NotFound, "missing manifest"), readErr: status.Error(codes.NotFound, "missing os-release"),
		})
		client := &frontendMetadataTestClient{result: result}
		front := &Frontend{client: client}
		_, err := front.buildFromOptions(t.Context(), &types.Options{
			Image: "example.com/app:1", Report: filepath.Join("..", "report", "testdata", "trivy_python_venv.json"),
			Scanner: "trivy", PkgTypes: utils.PkgTypeOS, IgnoreError: ignoreErrors,
		})
		if ignoreErrors {
			require.NoError(t, err)
			require.Len(t, client.warnings, 1)
			assert.Contains(t, client.warnings[0], "The image is not patched")
			continue
		}
		require.ErrorContains(t, err, "no results for OS packages")
	}
}

func TestVerifySuppliedPlatform(t *testing.T) {
	original := readFrontendImageRoot
	t.Cleanup(func() { readFrontendImageRoot = original })
	const pinned = "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	armV6 := &ocispecs.Platform{OS: osLinux, Architecture: "arm", Variant: "v6"}
	armV7 := &ocispecs.Platform{OS: osLinux, Architecture: "arm", Variant: "v7"}
	index := func(mediaType string, platforms ...*ocispecs.Platform) *ocispecs.Index {
		index := &ocispecs.Index{Manifests: []ocispecs.Descriptor{}}
		for _, platform := range platforms {
			index.Manifests = append(index.Manifests, ocispecs.Descriptor{
				Digest: digest.FromString(platform.Variant), MediaType: mediaType, Platform: platform,
			})
		}
		return index
	}
	var root *ocispecs.Index
	var resolveErr error
	var resolved []string
	readFrontendImageRoot = func(_ context.Context, _ gwclient.Client, image string, _ *ocispecs.Platform) (*ocispecs.Index, error) {
		resolved = append(resolved, image)
		return root, resolveErr
	}
	verify := func(config string, platform *ocispecs.Platform) error {
		return verifySuppliedPlatform(t.Context(), nil, &copabuildkit.Config{ConfigData: []byte(config), SuppliedImage: pinned}, platform, "app")
	}
	const noVariant = `{"os":"linux","architecture":"arm"}`

	// An index child whose config omits its variant was selected by its descriptor.
	root = index(ocispecs.MediaTypeImageManifest, armV6, armV7)
	require.NoError(t, verify(noVariant, armV6))
	require.NoError(t, verify(noVariant, armV7))
	assert.Equal(t, []string{pinned, pinned}, resolved, "the image is checked at the digest that was read")
	// BuildKit matches a nested index's children again, so its descriptor
	// does not establish the variant of the image it selects.
	root = index(ocispecs.MediaTypeImageIndex, armV7)
	require.ErrorContains(t, verify(noVariant, armV7), "nested index")
	// BuildKit matches a v6-only index for a v7 request.
	root = index(ocispecs.MediaTypeImageManifest, armV6)
	require.ErrorContains(t, verify(noVariant, armV7), "has no linux/arm/v7 image")
	// A single manifest keeps the normalized default.
	root = nil
	require.ErrorContains(t, verify(noVariant, armV6), "has no linux/arm/v6 image")
	require.NoError(t, verify(noVariant, armV7))
	// A failed lookup is reported as such, and an unreadable root is not
	// taken for a single manifest.
	resolveErr = context.Canceled
	require.ErrorIs(t, verify(noVariant, armV7), context.Canceled)
	resolveErr = copabuildkit.ErrImageRootUnavailable
	require.ErrorContains(t, verify(noVariant, armV7), "cannot read its manifest")
	resolveErr = nil
	require.ErrorContains(t, verifySuppliedPlatform(t.Context(), nil, &copabuildkit.Config{ConfigData: []byte(noVariant)}, armV7, "app"), "has no digest")

	resolved = nil
	require.NoError(t, verify(`{"os":"linux","architecture":"arm","variant":"v6"}`, armV6))
	require.ErrorContains(t, verify(`{"os":"linux","architecture":"arm","variant":"v7"}`, armV6), "it is linux/arm/v7")
	require.NoError(t, verify(`{"os":"linux","architecture":"arm64"}`, &ocispecs.Platform{OS: osLinux, Architecture: "arm64", Variant: "v8"}))
	require.ErrorContains(t, verify(`{"os":"linux","architecture":"amd64"}`, &ocispecs.Platform{OS: osLinux, Architecture: "arm64"}), "has no linux/arm64")
	require.NoError(t, verify(`{"config":{}}`, armV6), "an undeclared platform is not contradicted")
	assert.Empty(t, resolved, "a declared variant needs no lookup")
}

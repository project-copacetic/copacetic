package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/patch"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewPatchCmdValidation(t *testing.T) {
	tests := []struct {
		name                  string
		args                  []string
		expectValidationError bool
		expectedErrorContains string
	}{
		{
			name:                  "FAIL: No flags provided",
			args:                  []string{},
			expectValidationError: true,
			expectedErrorContains: "one of --image, --input-oci-layout, --config, or --chart must be provided",
		},
		{
			name:                  "FAIL: Conflicting flags (--config and --image)",
			args:                  []string{"--config", "config.yaml", "--image", "alpine"},
			expectValidationError: true,
			expectedErrorContains: "--image/--input-oci-layout, --config, and --chart are mutually exclusive",
		},
		{
			name:                  "FAIL: Conflicting flags (--config and --chisel-release)",
			args:                  []string{"--config", "config.yaml", "--chisel-release", "ubuntu-24.04"},
			expectValidationError: true,
			expectedErrorContains: "--chisel-release cannot be used with --config",
		},
		{
			name:                  "PASS: Single image mode validation",
			args:                  []string{"--image", "alpine:latest"},
			expectValidationError: false, // This combination of flags is valid.
		},
		{
			name:                  "PASS: Local export compression flags",
			args:                  []string{"--image", "alpine:latest", "--compression", "gzip", "--force-compression"},
			expectValidationError: false, // This combination of flags is valid.
		},
		{
			name:                  "PASS: Bulk mode validation",
			args:                  []string{"--config", "config.yaml"},
			expectValidationError: false, // This combination of flags is valid.
		},
		{
			name:                  "FAIL: OCI input requires image mode",
			args:                  []string{"--config", "config.yaml", "--input-oci-layout", "./input", "--oci-dir", "./output"},
			expectValidationError: true,
			expectedErrorContains: "--image/--input-oci-layout, --config, and --chart are mutually exclusive",
		},
		{
			name:                  "FAIL: OCI input requires OCI output",
			args:                  []string{"--image", "example.com/acme/app:1.0", "--input-oci-layout", "./input"},
			expectValidationError: true,
			expectedErrorContains: "--input-oci-layout requires --oci-dir",
		},
		{
			name:                  "FAIL: OCI input rejects push",
			args:                  []string{"--image", "example.com/acme/app:1.0", "--input-oci-layout", "./input", "--oci-dir", "./output", "--push"},
			expectValidationError: true,
			expectedErrorContains: "--input-oci-layout cannot be used with --push",
		},
		{
			name:                  "FAIL: Dry-run rejects --config",
			args:                  []string{"--config", "config.yaml", "--dry-run"},
			expectValidationError: true,
			expectedErrorContains: "--dry-run cannot be used with --config",
		},
		{
			name:                  "FAIL: OCI input rejects daemon loader",
			args:                  []string{"--image", "example.com/acme/app:1.0", "--input-oci-layout", "./input", "--oci-dir", "./output", "--loader", "docker"},
			expectValidationError: true,
			expectedErrorContains: "--input-oci-layout cannot be used with --loader",
		},
	}

	// Run test cases
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a new command with the test args
			cmd := NewPatchCmd()
			cmd.SetArgs(tt.args)

			if !tt.expectValidationError {
				cmd.RunE = func(_ *cobra.Command, _ []string) error {
					return errors.New("validation passed")
				}
			}

			// Run the command and capture the output
			err := cmd.Execute()

			if tt.expectValidationError {
				assert.Error(t, err, "Expected a validation error, but got none")
				assert.Contains(t, err.Error(), tt.expectedErrorContains, "Error message did not match")
			} else {
				assert.Error(t, err)
				assert.Equal(t, "validation passed", err.Error(), "Expected to see the dummy error, indicating validation passed")
			}
		})
	}
}

func TestNewPatchCmdOCILayoutFlags(t *testing.T) {
	cmd := NewPatchCmd()
	input := cmd.Flags().Lookup("input-oci-layout")
	require.NotNil(t, input)
	assert.Contains(t, input.Usage, "requires --oci-dir")
	require.NotNil(t, cmd.Flags().Lookup("oci-dir"))
}

func TestNewPatchCmdChiselReleaseFlag(t *testing.T) {
	cmd := NewPatchCmd()
	require.NoError(t, cmd.ParseFlags([]string{"--chisel-release", "ubuntu-24.04"}))
	flag := cmd.Flags().Lookup("chisel-release")
	require.NotNil(t, flag)
	assert.Equal(t, "ubuntu-24.04", flag.Value.String())
}

func TestNewPatchCmdConfigHelp(t *testing.T) {
	flag := NewPatchCmd().Flags().Lookup("config")
	require.NotNil(t, flag)
	assert.NotContains(t, flag.Usage, "Comprehensive update only")
	assert.Contains(t, flag.Usage, "bulk patch YAML config file")
}

func TestChartFlagsRequireExperimentalMode(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "")
	cmd := NewPatchCmd()
	cmd.SetArgs([]string{"--chart", "reloader"})
	err := cmd.Execute()
	assert.ErrorContains(t, err, "unknown flag: --chart")
}

func TestChartModeValidatesRequiredFlags(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "version and repository", args: []string{"--chart", "reloader"}, want: "--chart requires --chart-version and --chart-repo"},
		{name: "chart registry", args: []string{"--chart", "reloader", "--chart-version", "1.2.1", "--chart-repo", "oci://example.com/charts"}, want: "--chart requires --chart-registry"},
		{
			name: "push",
			args: []string{
				"--chart", "reloader", "--chart-version", "1.2.1", "--chart-repo", "oci://example.com/charts",
				"--chart-registry", "oci://example.com/patched",
			},
			want: "requires --push",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := NewPatchCmd()
			cmd.SetArgs(tt.args)
			assert.ErrorContains(t, cmd.Execute(), tt.want)
		})
	}
}

func TestOCIInputEntersImageModeWithoutImageFlag(t *testing.T) {
	cmd := NewPatchCmd()
	cmd.SetArgs([]string{"--input-oci-layout", t.TempDir(), "--oci-dir", t.TempDir() + "/output", "--tag", "example.invalid/output:patched"})
	err := cmd.Execute()
	require.ErrorContains(t, err, "read oci-layout", "must reach local layout validation without requiring --image")
}

// TestNewPatchCmdLibraryPatchLevel checks that the level reaches the options only when the flag is set,
// so plugin reports keep their own fixed versions by default.
func TestNewPatchCmdLibraryPatchLevel(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	originalPatchImage := patchImage
	t.Cleanup(func() { patchImage = originalPatchImage })

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "flag unset", args: []string{"--pkg-types", "os,library"}, want: ""},
		{name: "explicit patch", args: []string{"--pkg-types", "os,library", "--library-patch-level", "patch"}, want: "patch"},
		{name: "explicit minor", args: []string{"--pkg-types", "os,library", "--library-patch-level", "minor"}, want: "minor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *types.Options
			patchImage = func(_ context.Context, opts *types.Options) error {
				got = opts
				return nil
			}
			cmd := NewPatchCmd()
			cmd.SetArgs(append([]string{"--image", "alpine:latest"}, tt.args...))
			require.NoError(t, cmd.Execute())
			require.NotNil(t, got)
			assert.Equal(t, tt.want, got.LibraryPatchLevel)
		})
	}
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	defer func() {
		os.Stdout = origStdout
	}()

	runErr := fn()
	require.NoError(t, w.Close())
	var buf bytes.Buffer
	_, copyErr := io.Copy(&buf, r)
	require.NoError(t, copyErr)
	require.NoError(t, r.Close())
	return buf.String(), runErr
}

func TestDryRunRejectsWindowsLibraryReportWithoutConfigOS(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	const report = `{"apiVersion":"v1alpha2","metadata":{"os":{"type":"windows"},"config":{"arch":"amd64"}},
		"langupdates":[{"name":"example","type":"python-pkg","installedVersion":"1.0.0","fixedVersion":"1.0.1"}]}`
	path := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	cmd := NewPatchCmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"-i", "example.io/app:1.0", "-r", path, "--scanner=native", "--dry-run", "--pkg-types=library"})
	out, err := captureStdout(t, cmd.Execute)
	require.ErrorContains(t, err, `unsupported scan report OS "windows"`)
	require.Empty(t, out)
}

func TestDryRunRequiresMetadataOnlyForInstallableOSRows(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	for _, tc := range []struct {
		name, osInfo, fixed, pkgTypes string
		directory                     bool
		wantErr                       string
	}{
		{"unsupported family", `{"type":"wolfi","version":"1"}`, "1.0.1", "os", false, "unsupported osType"},
		{"Windows family with Linux config", `{"type":"windows","version":"11"}`, "1.0.1", "os", false, `unsupported scan report OS "windows"`},
		{"missing OS", `{}`, "1.0.1", "os,library", false, "metadata is incomplete"},
		{"missing version", `{"type":"debian"}`, "1.0.1", "os", false, "metadata is incomplete"},
		{"directory missing version", `{"type":"debian"}`, "1.0.1", "os", true, "metadata is incomplete"},
		{"library only", `{}`, "1.0.1", "library", false, ""},
		{"unfixed OS", `{}`, "", "os,library", false, ""},
		{"directory with unfixed OS", `{}`, "", "os,library", true, ""},
		{"directory excludes OS", `{}`, "1.0.1", "library", true, ""},
		{"Linux plugin library report", `{"type":"wolfi"}`, "1.0.1", "library", true, ""},
		{"directory needs OS", `{}`, "1.0.1", "os,library", true, "no vulnerability reports found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "scan.json")
			input := `{"apiVersion":"v1alpha2","metadata":{"os":` + tc.osInfo + `,"config":{"arch":"amd64","os":"linux"}},
        "osupdates":[{"name":"demo","fixedVersion":"` + tc.fixed + `"}],
        "langupdates":[{"name":"example","type":"python-pkg","installedVersion":"1.0.0","fixedVersion":"1.0.1"}]}`
			require.NoError(t, os.WriteFile(path, []byte(input), 0o600))
			if tc.directory {
				path = dir
			}
			cmd := NewPatchCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs([]string{"-i", "example.io/app:1.0", "-r", path, "--scanner=native", "--dry-run", "--pkg-types", tc.pkgTypes})
			out, err := captureStdout(t, cmd.Execute)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, out, "invalid OS metadata must not produce a successful plan")
				return
			}
			require.NoError(t, err)
			var plan patch.PatchPlan
			if tc.directory {
				var plans []patch.PatchPlan
				require.NoError(t, json.Unmarshal([]byte(out), &plans))
				require.Len(t, plans, 1)
				plan = plans[0]
			} else {
				require.NoError(t, json.Unmarshal([]byte(out), &plan))
			}
			require.NotEmpty(t, plan.Entries)
			require.Equal(t, "example", plan.Entries[0].Name)
			require.Equal(t, "planned", plan.Entries[0].Status)
			if tc.fixed == "" {
				require.Len(t, plan.Entries, 2)
				require.Equal(t, "skipped", plan.Entries[1].Status)
			} else {
				require.Len(t, plan.Entries, 1)
			}
		})
	}
}

// TestNewPatchCmdDryRun_EndToEndCLI exercises the full `copa patch --dry-run`
// Cobra -> patch.Patch -> WritePatchPlan pipeline for both a single report file
// (JSON object on non-TTY stdout) and a report directory (JSON array), plus
// flag-conflict validation (--chart, missing --report), without requiring BuildKit.
func TestNewPatchCmdDryRun_EndToEndCLI(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")

	const sampleReport = `{
  "SchemaVersion": 2,
  "ArtifactName": "example.io/app:1.0",
  "ArtifactType": "container_image",
  "Metadata": {
    "OS": {"Family": "debian", "Name": "12"},
    "ImageConfig": {"architecture": "amd64", "os": "linux"}
  },
  "Results": [
    {
      "Target": "example.io/app:1.0 (debian 12)",
      "Class": "os-pkgs",
      "Type": "debian",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2024-0001",
          "PkgName": "openssl",
          "InstalledVersion": "3.0.11-1",
          "FixedVersion": "3.0.13-1"
        }
      ]
    },
    {
      "Target": "Python",
      "Class": "lang-pkgs",
      "Type": "python-pkg",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2023-43804",
          "PkgName": "urllib3",
          "PkgPath": "usr/local/lib/python3.11/site-packages/urllib3-1.26.16.dist-info/METADATA",
          "InstalledVersion": "1.26.16",
          "FixedVersion": "1.26.17",
          "Title": "urllib3: Cookie request header isn't stripped during cross-origin redirects",
          "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-43804",
          "CweIDs": ["CWE-200"]
        }
      ]
    }
  ]
}`

	dir := t.TempDir()
	singleReportPath := filepath.Join(dir, "trivy.json")
	require.NoError(t, os.WriteFile(singleReportPath, []byte(sampleReport), 0o600))

	t.Run("single report emits JSON object with OS, library, and behaviorWarnings", func(t *testing.T) {
		out, err := captureStdout(t, func() error {
			cmd := NewPatchCmd()
			cmd.SetArgs([]string{
				"-i", "example.io/app:1.0",
				"-r", singleReportPath,
				"--pkg-types", "os,library",
				"--library-patch-level", "patch",
				"--dry-run",
			})
			return cmd.Execute()
		})
		require.NoError(t, err)

		var plan patch.PatchPlan
		require.NoError(t, json.Unmarshal([]byte(out), &plan), "stdout must be valid PatchPlan JSON:\n%s", out)
		assert.Equal(t, "example.io/app:1.0", plan.Image)
		assert.Equal(t, "linux/amd64", plan.Platform)
		require.Len(t, plan.Entries, 2)

		var foundOS, foundPy bool
		for _, e := range plan.Entries {
			switch e.Name {
			case "openssl":
				foundOS = true
				assert.Equal(t, "planned", e.Status)
				assert.Equal(t, "3.0.13-1", e.TargetVersion)
			case "urllib3":
				foundPy = true
				assert.Equal(t, "planned", e.Status)
				assert.Equal(t, "1.26.17", e.TargetVersion)
				assert.NotEmpty(t, e.BehaviorWarnings, "expected behavioral change warning from advisory metadata")
			}
		}
		assert.True(t, foundOS, "expected openssl OS entry in plan")
		assert.True(t, foundPy, "expected urllib3 library entry in plan")
	})

	t.Run("report directory emits JSON array even for a single platform", func(t *testing.T) {
		reportDir := filepath.Join(dir, "reports")
		require.NoError(t, os.MkdirAll(reportDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(reportDir, "amd64.json"), []byte(sampleReport), 0o600))

		out, err := captureStdout(t, func() error {
			cmd := NewPatchCmd()
			cmd.SetArgs([]string{
				"-i", "example.io/app:1.0",
				"-r", reportDir,
				"--pkg-types", "os,library",
				"--dry-run",
			})
			return cmd.Execute()
		})
		require.NoError(t, err)

		var plans []patch.PatchPlan
		require.NoError(t, json.Unmarshal([]byte(out), &plans), "stdout must be valid JSON array of PatchPlan:\n%s", out)
		require.Len(t, plans, 1)
		assert.Equal(t, "linux/amd64", plans[0].Platform)
		require.Len(t, plans[0].Entries, 2)
	})

	t.Run("OS-less scratch Go report works identically as file and in report directory", func(t *testing.T) {
		const scratchGoReport = `{
  "SchemaVersion": 2,
  "ArtifactName": "example.io/scratch-go:1.0",
  "ArtifactType": "container_image",
  "Metadata": {
    "ImageConfig": {"architecture": "arm64", "os": "linux"}
  },
  "Results": [
    {
      "Target": "usr/local/bin/app",
      "Class": "lang-pkgs",
      "Type": "gobinary",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2024-24786",
          "PkgName": "google.golang.org/protobuf",
          "PkgPath": "usr/local/bin/app",
          "InstalledVersion": "v1.32.0",
          "FixedVersion": "v1.33.0"
        }
      ]
    }
  ]
}`
		scratchFile := filepath.Join(dir, "scratch-go.json")
		require.NoError(t, os.WriteFile(scratchFile, []byte(scratchGoReport), 0o600))
		scratchDir := filepath.Join(dir, "scratch-reports")
		require.NoError(t, os.MkdirAll(scratchDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(scratchDir, "arm64.json"), []byte(scratchGoReport), 0o600))

		singleOut, err := captureStdout(t, func() error {
			cmd := NewPatchCmd()
			cmd.SetArgs([]string{
				"-i", "example.io/scratch-go:1.0",
				"-r", scratchFile,
				"--pkg-types", "library",
				"--library-patch-level", "minor",
				"--dry-run",
			})
			return cmd.Execute()
		})
		require.NoError(t, err)
		var singlePlan patch.PatchPlan
		require.NoError(t, json.Unmarshal([]byte(singleOut), &singlePlan))
		assert.Equal(t, "linux/arm64", singlePlan.Platform)
		require.Len(t, singlePlan.Entries, 1)
		assert.Equal(t, "planned", singlePlan.Entries[0].Status)

		dirOut, err := captureStdout(t, func() error {
			cmd := NewPatchCmd()
			cmd.SetArgs([]string{
				"-i", "example.io/scratch-go:1.0",
				"-r", scratchDir,
				"--pkg-types", "library",
				"--library-patch-level", "minor",
				"--dry-run",
			})
			return cmd.Execute()
		})
		require.NoError(t, err)
		var dirPlans []patch.PatchPlan
		require.NoError(t, json.Unmarshal([]byte(dirOut), &dirPlans))
		require.Len(t, dirPlans, 1)
		assert.Equal(t, singlePlan, dirPlans[0])

		// Explicit Linux metadata is sufficient for libraries even when the
		// distribution has no OS package manager in Copa.
		wolfi := bytes.Replace([]byte(scratchGoReport), []byte(`"ImageConfig":`), []byte(`"OS":{"Family":"wolfi"},"ImageConfig":`), 1)
		require.NoError(t, os.WriteFile(filepath.Join(scratchDir, "arm64.json"), wolfi, 0o600))
		out, err := captureStdout(t, func() error {
			cmd := NewPatchCmd()
			cmd.SetArgs([]string{"-i", "example.io/scratch-go:1.0", "-r", scratchDir, "--pkg-types", "library", "--library-patch-level", "minor", "--dry-run"})
			return cmd.Execute()
		})
		require.NoError(t, err)
		require.JSONEq(t, dirOut, out)
		require.NoError(t, os.WriteFile(filepath.Join(scratchDir, "duplicate.json"), []byte(scratchGoReport), 0o600))
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{"-i", "example.io/scratch-go:1.0", "-r", scratchDir, "--pkg-types", "library", "--dry-run"})
		require.ErrorContains(t, cmd.Execute(), "multiple reports target platform linux/arm64")
	})

	t.Run("rejects --dry-run without --report", func(t *testing.T) {
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{"-i", "example.io/app:1.0", "--dry-run"})
		assert.ErrorContains(t, cmd.Execute(), "--dry-run requires a vulnerability report")
	})

	t.Run("rejects --dry-run with --chart", func(t *testing.T) {
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{"--chart", "reloader", "--dry-run"})
		assert.ErrorContains(t, cmd.Execute(), "--dry-run cannot be used with --chart")
	})
}

func TestDryRunGoToolchainIndependentOfLibraryLevel(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	file := filepath.Join(t.TempDir(), "stdlib.json")
	const input = `{"SchemaVersion":2,"Metadata":{"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[
 {"Target":"bin/app","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
 {"VulnerabilityID":"TEST-1","PkgName":"stdlib","InstalledVersion":"v1.23.0","FixedVersion":"v1.24.1"},
 {"VulnerabilityID":"TEST-2","PkgName":"example.org/lib","InstalledVersion":"v1.23.0","FixedVersion":"v1.24.1"}]}]}`
	require.NoError(t, os.WriteFile(file, []byte(input), 0o600))
	for _, tc := range []struct {
		lib                     string
		flags                   []string
		stdlibStatus, libStatus string
	}{
		{"patch", []string{"--toolchain-patch-level=minor"}, "planned", "skipped"},
		{"minor", []string{"--toolchain-patch-level=patch"}, "skipped", "planned"},
		{"minor", nil, "skipped", "planned"},
		{"minor", []string{"--toolchain-patch-level"}, "skipped", "planned"},
		{"patch", []string{"--toolchain-patch-level", "minor"}, "planned", "skipped"},
	} {
		cmd := NewPatchCmd()
		cmd.SetArgs(append([]string{"-i", "example.invalid/app:1", "-r", file, "--dry-run", "--pkg-types=library", "--library-patch-level=" + tc.lib}, tc.flags...))
		out, err := captureStdout(t, cmd.Execute)
		require.NoError(t, err)
		var plan patch.PatchPlan
		require.NoError(t, json.Unmarshal([]byte(out), &plan))
		require.Len(t, plan.Entries, 2)
		require.Equal(t, tc.libStatus, plan.Entries[0].Status)
		require.Equal(t, tc.stdlibStatus, plan.Entries[1].Status)
	}
}

func TestExplicitToolchainLevelRejectsPositionals(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "1")
	for _, flags := range [][]string{
		{"--toolchain-patch-level=patch", "minor"},
		{"--toolchain-patch-level=patch", "--", "minor"},
		{"--toolchain-patch-level", "--", "minor"},
		{"--toolchain-patch-level=minor", "major"},
	} {
		cmd := NewPatchCmd()
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		cmd.SetArgs(append([]string{"--pkg-types=library"}, flags...))
		require.ErrorContains(t, cmd.Execute(), "unknown command", flags)
	}
}

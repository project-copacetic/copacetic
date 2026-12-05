package cmd

import (
	"context"
	"errors"
	"os"
	"testing"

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

func TestGitAuthFlagValidationAndModeGuards(t *testing.T) {
	t.Run("requires COPA_EXPERIMENTAL=1", func(t *testing.T) {
		t.Setenv("COPA_EXPERIMENTAL", "")
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{"--image", "example.com/app:1.0", "--git-auth", "github.com/org/=token:env:TOK"})
		assert.ErrorContains(t, cmd.Execute(), "unknown flag: --git-auth")
	})

	t.Run("rejected in bulk config mode", func(t *testing.T) {
		t.Setenv("COPA_EXPERIMENTAL", "1")
		t.Setenv("TEST_CMD_TOK", "tok")
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{"--config", "bulk.yaml", "--git-auth", "github.com/org/=token:env:TEST_CMD_TOK"})
		assert.ErrorContains(t, cmd.Execute(), "are not supported with --config")
	})

	t.Run("rejected in chart mode", func(t *testing.T) {
		t.Setenv("COPA_EXPERIMENTAL", "1")
		t.Setenv("TEST_CMD_TOK", "tok")
		cmd := NewPatchCmd()
		cmd.SetArgs([]string{
			"--chart", "reloader",
			"--chart-version", "1.2.1",
			"--chart-repo", "oci://example.com/charts",
			"--chart-registry", "oci://example.com/patched",
			"--push",
			"--git-auth", "github.com/org/=token:env:TEST_CMD_TOK",
		})
		assert.ErrorContains(t, cmd.Execute(), "are not supported with --chart")
	})

	t.Run("private Go module flags parse into options.GoModConfig", func(t *testing.T) {
		t.Setenv("COPA_EXPERIMENTAL", "1")
		netrcPath := t.TempDir() + "/netrc"
		require.NoError(t, os.WriteFile(netrcPath, []byte("machine proxy.corp.com login svc password tok\n"), 0o600))

		origPatchImage := patchImage
		var captured *types.Options
		patchImage = func(_ context.Context, opts *types.Options) error {
			captured = opts
			return nil
		}
		t.Cleanup(func() { patchImage = origPatchImage })

		cmd := NewPatchCmd()
		cmd.SetArgs([]string{
			"--image", "example.com/app:1.0",
			"--go-private", "github.com/myorg/*",
			"--go-proxy", "https://proxy.corp.com/go,off",
			"--go-noproxy", "none",
			"--go-nosumdb", "github.com/myorg/*",
			"--go-netrc-file", netrcPath,
		})
		require.NoError(t, cmd.Execute())
		require.NotNil(t, captured)
		require.NotNil(t, captured.GoModConfig)
		assert.True(t, captured.GoModConfig.HasNetrc())
		assert.Equal(t, "github.com/myorg/*", captured.GoModConfig.GoPrivate)
	})

	t.Run("repeatable --git-auth parses into options.GitAuth", func(t *testing.T) {
		t.Setenv("COPA_EXPERIMENTAL", "1")
		t.Setenv("TEST_CMD_TOK_1", "tok-1")
		t.Setenv("TEST_CMD_TOK_2", "Bearer tok-2")

		origPatchImage := patchImage
		var captured *types.Options
		patchImage = func(_ context.Context, opts *types.Options) error {
			captured = opts
			return nil
		}
		t.Cleanup(func() { patchImage = origPatchImage })

		cmd := NewPatchCmd()
		cmd.SetArgs([]string{
			"--image", "example.com/app:1.0",
			"--git-auth", "github.com/orgA/=token:env:TEST_CMD_TOK_1",
			"--git-auth", "gitlab.corp.com/team/=header:env:TEST_CMD_TOK_2",
		})
		require.NoError(t, cmd.Execute())
		require.NotNil(t, captured)
		require.NotNil(t, captured.GitAuth)
		assert.Len(t, captured.GitAuthSpecs, 2)
		m, ok := captured.GitAuth.Match("https://gitlab.corp.com/team/app")
		require.True(t, ok)
		assert.Equal(t, "copa-git-auth-1", m.SecretID)
	})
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

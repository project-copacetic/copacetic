package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/types"
)

func TestLifecycleFlagsValidateBeforePatch(t *testing.T) {
	old := patchImage
	t.Cleanup(func() { patchImage = old })
	patchImage = func(context.Context, *types.Options) error { t.Fatal("unexpected patch"); return nil }
	dir := t.TempDir()
	report := filepath.Join(dir, "vex.json")
	require.NoError(t, os.WriteFile(report, []byte("keep"), 0o600))
	require.NoError(t, os.Symlink(report, filepath.Join(dir, "link")))
	require.NoError(t, os.Link(report, filepath.Join(dir, "hardlink")))
	alias := filepath.Join(t.TempDir(), "work")
	require.NoError(t, os.Symlink(dir, alias))
	reportDir := t.TempDir()
	require.NoError(t, os.Symlink(report, filepath.Join(reportDir, "amd64.json")))
	for _, args := range [][]string{
		{"--lifecycle-output", report, "-r", reportDir},
		{"--lifecycle-providers=none,corp"},
		{"--lifecycle-providers=none", "--exit-on-eol"},
		{"--lifecycle-providers=depsdev", "--exit-on-eol"},
		{"--lifecycle-providers=../test"},
		{"--lifecycle-output", report, "-r", report, "--exit-on-eol"},
		{"--lifecycle-output", filepath.Join(dir, "link"), "-r", report},
		{"--lifecycle-output", report, "-r", dir},
		{"--lifecycle-output", report, "-o", report},
		{"--lifecycle-output", report, "-o", filepath.Join(dir, "link")},
		{"--lifecycle-output", report, "-o", filepath.Join(dir, "hardlink")},
		{"--lifecycle-output", report, "--oci-dir", dir},
		{"--lifecycle-output", report, "--working-folder", dir},
		{"--lifecycle-output", filepath.Join(alias, "new.json"), "-w", dir},
	} {
		cmd := NewPatchCmd()
		cmd.SilenceUsage = true
		cmd.SetArgs(append([]string{"--image", "example.org/app:1"}, args...))
		require.Error(t, cmd.Execute(), args)
	}
	data, err := os.ReadFile(report)
	require.NoError(t, err)
	require.Equal(t, "keep", string(data))
}

func TestLifecycleWritesSeparatelyOnNoUpdatesAndPolicyFailure(t *testing.T) {
	old := patchImage
	t.Cleanup(func() { patchImage = old })
	for _, outcome := range []error{types.ErrNoUpdatesFound, types.ErrLifecyclePolicy, errors.Join(types.ErrNoUpdatesFound, types.ErrLifecyclePolicy)} {
		dir := t.TempDir()
		file := filepath.Join(dir, "input.json")
		vex := filepath.Join(dir, "vex.json")
		patchImage = func(_ context.Context, opts *types.Options) error {
			require.Equal(t, "grype", opts.Scanner)
			require.Equal(t, vex, opts.Output)
			require.NotNil(t, opts.Lifecycle)
			r := lifecycle.NewResult(opts.Image, "linux/amd64")
			opts.Lifecycle.Record(r)
			return outcome
		}
		cmd := NewPatchCmd()
		cmd.SilenceUsage = true
		cmd.SetArgs([]string{"-i", "example.org/a:1", "--lifecycle-output", file, "--lifecycle-providers", "endoflife", "--scanner", "grype", "-o", vex})
		err := cmd.Execute()
		if outcome == types.ErrNoUpdatesFound {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, types.ErrLifecyclePolicy)
		}
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		require.Contains(t, string(data), `"state": "input"`)
		require.NoFileExists(t, vex)
	}
}

func TestNoUpdatesIsNotACLIError(t *testing.T) {
	old := patchImage
	t.Cleanup(func() { patchImage = old })
	patchImage = func(context.Context, *types.Options) error { return types.ErrNoUpdatesFound }
	cmd := NewPatchCmd()
	cmd.SetArgs([]string{"-i", "example.org/app:1"})
	require.NoError(t, cmd.Execute())
}

func TestNoUpdatesDoesNotHideLifecycleWriteFailure(t *testing.T) {
	old := patchImage
	t.Cleanup(func() { patchImage = old })
	file := filepath.Join(t.TempDir(), "report.json")
	patchImage = func(_ context.Context, opts *types.Options) error {
		opts.Lifecycle.Record(lifecycle.NewResult(opts.Image, "linux/amd64"))
		require.NoError(t, os.Mkdir(file, 0o700))
		return types.ErrNoUpdatesFound
	}
	cmd := NewPatchCmd()
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"-i", "example.org/app:1", "--lifecycle-output", file})
	err := cmd.Execute()
	require.ErrorContains(t, err, "write lifecycle output")
	require.NotErrorIs(t, err, types.ErrNoUpdatesFound)
}

func TestLifecycleInventoryRequiresOptIn(t *testing.T) {
	old := patchImage
	t.Cleanup(func() { patchImage = old })
	for _, tc := range []struct {
		args      []string
		inventory bool
	}{
		{[]string{"--lifecycle-providers", "endoflife"}, true},
		{nil, false},
		{[]string{"--exit-on-eol"}, false},
		{[]string{"-r", "empty.json"}, false},
		{[]string{"-r", "fixable.json", "--exit-on-eol"}, false},
		{[]string{"--lifecycle"}, true},
		{[]string{"--lifecycle-output", filepath.Join(t.TempDir(), "results.json")}, true},
	} {
		patchImage = func(_ context.Context, opts *types.Options) error {
			require.Equal(t, tc.inventory, opts.Lifecycle != nil, tc.args)
			return nil
		}
		cmd := NewPatchCmd()
		cmd.SetArgs(append([]string{"-i", "example.org/app:1"}, tc.args...))
		require.NoError(t, cmd.Execute())
	}
}

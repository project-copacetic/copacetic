package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Exercise the embedded script with real go version output, including a batch
// with non-Go executables and names that must never be parsed as shell syntax.
func TestDetectGoBatchesExecutables(t *testing.T) {
	root := t.TempDir()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("requires POSIX sh")
	}
	binDir := filepath.Join(root, "target", "usr", "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o700))
	app := "go app [1] $foo*"
	appPath := filepath.Join(binDir, app)
	require.NoError(t, os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/fixture\n\ngo 1.22\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))
	build := exec.CommandContext(t.Context(), "go", "build", "-o", appPath, ".")
	build.Dir = root
	build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))
	require.NoError(t, os.Chmod(appPath, 0o751))
	writeExecutable := func(path string, data []byte, mode os.FileMode) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, data, 0o600))
		require.NoError(t, os.Chmod(path, mode))
	}
	for _, name := range []string{"not-go", "also not go", "odd\nname", "*"} {
		writeExecutable(filepath.Join(binDir, name), []byte("not Go"), 0o700)
	}
	wrapper := filepath.Join(root, "go")
	writeExecutable(wrapper, []byte(`#!/bin/sh
if [ "$2" = -m ]; then
    echo detail >> "$CALLS"
else
    echo batch >> "$CALLS"
    if [ "$FAIL_BATCH" = yes ]; then exit 1; fi
fi
exec go "$@"
`), 0o700)
	script := strings.ReplaceAll(detectGoScript, "/target", root+"/target")
	for _, fail := range []string{"no", "yes"} {
		out, calls := filepath.Join(root, "out-"+fail), filepath.Join(root, "calls-"+fail)
		cmd := exec.CommandContext(t.Context(), "sh", "-c", script, "detect-go", out, wrapper)
		cmd.Env = append(os.Environ(), "CALLS="+calls, "FAIL_BATCH="+fail)
		log, err := cmd.CombinedOutput()
		require.NoError(t, err, string(log))
		data, err := os.ReadFile(out)
		require.NoError(t, err)
		bins := NewDetector().parseGoVersionOutput(string(data))
		require.Len(t, bins, 1)
		require.Equal(t, "/usr/bin/"+app, bins[0].Path)
		require.Equal(t, "751", bins[0].FileMode)
		require.NotEmpty(t, bins[0].FileOwner)
		require.Equal(t, "example.org/fixture", bins[0].ModulePath)
		data, err = os.ReadFile(calls)
		require.NoError(t, err)
		if fail == "no" {
			require.Equal(t, "batch\ndetail\n", string(data))
		} else {
			require.Equal(t, 5, strings.Count(string(data), "detail"))
		}
	}
}

package langmgr

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/stretchr/testify/require"
)

func TestToolingPythonRequirements(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	if exec.Command(python, "-I", "-c", "import pip._vendor.packaging.requirements").Run() != nil {
		t.Skip("pip unavailable")
	}
	site := t.TempDir()
	secondary := t.TempDir()
	write := func(name, version, requires string) {
		dir := filepath.Join(site, name+"-"+version+".dist-info")
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "METADATA"), []byte("Metadata-Version: 2.1\nName: "+name+"\nVersion: "+version+"\n"+requires), 0o600))
	}
	order := []string{site, secondary}
	run := func() pythonConflicts {
		path := filepath.Join(t.TempDir(), "requirements.json")
		out, err := exec.Command(python, "-I", "-c", pythonCheckRequirements, site, path, order[0], order[1]).CombinedOutput()
		require.NoError(t, err, string(out))
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		var conflicts pythonConflicts
		require.NoError(t, json.Unmarshal(data, &conflicts))
		return conflicts
	}
	write("app", "2.0", "Requires-Dist: example-lib>=2\nRequires-Dist: optional; extra == 'dev'\n")
	require.Contains(t, run()["app"], "no installed distribution")
	primary := site
	site = secondary
	write("example_lib", "2.0", "")
	site = primary
	require.Empty(t, run())
	// The dependency at the primary location takes precedence.
	write("example_lib", "1.0", "")
	require.Contains(t, run()["app"], "found 1.0")
	require.NoError(t, os.RemoveAll(filepath.Join(site, "example_lib-1.0.dist-info")))
	write("example_lib", "2.0", "")
	require.Empty(t, run())
	// A lower-priority installed copy cannot satisfy the requirement when
	// an incompatible version is found first.
	require.NoError(t, os.RemoveAll(filepath.Join(secondary, "example_lib-2.0.dist-info")))
	site = secondary
	write("example_lib", "1.0", "")
	site = primary
	require.Empty(t, run())
	order = []string{secondary, primary}
	require.Contains(t, run()["app"], "found 1.0")
}

func TestSplitPythonConflicts(t *testing.T) {
	pkgs := unversioned.LangUpdatePackages{{Name: "pip"}, {Name: "Wheel"}, {Name: "setuptools"}}
	remaining, skipped := splitPythonConflicts(pkgs, pythonConflicts{"wheel": "wheel requires packaging>=24.0"})
	require.Equal(t, unversioned.LangUpdatePackages{pkgs[0], pkgs[2]}, remaining)
	require.Equal(t, pkgs[1:2], skipped)
}

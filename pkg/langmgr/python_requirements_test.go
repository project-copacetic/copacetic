package langmgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
	write := func(name, version, requires string) {
		dir := filepath.Join(site, name+"-"+version+".dist-info")
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "METADATA"), []byte("Metadata-Version: 2.1\nName: "+name+"\nVersion: "+version+"\n"+requires), 0o600))
	}
	run := func() error { return exec.Command(python, "-I", "-c", pythonCheckRequirements, site).Run() }
	write("app", "2.0", "Requires-Dist: example-lib>=2\nRequires-Dist: optional; extra == 'dev'\n")
	require.Error(t, run())
	write("example_lib", "1.0", "")
	require.Error(t, run())
	require.NoError(t, os.RemoveAll(filepath.Join(site, "example_lib-1.0.dist-info")))
	write("example_lib", "2.0", "")
	require.NoError(t, run())
}

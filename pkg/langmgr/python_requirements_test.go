package langmgr

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	probe, err := exec.Command(python, "-I", "-S", "-c", pythonTargetEnvironment, site).Output()
	require.NoError(t, err)
	markers, _, _ := strings.Cut(string(probe), "\n")
	require.Contains(t, markers, "python_full_version")
	run := func() pythonConflicts {
		path := filepath.Join(t.TempDir(), "requirements.json")
		out, err := exec.Command(python, "-I", "-c", pythonCheckRequirements, site, path, markers, order[0], order[1]).CombinedOutput()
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
	markers = `{"python_full_version":"3.11.9","platform_machine":"aarch64","extra":""}`
	write("marked", "1.0", "Requires-Dist: compat-lib; python_full_version < '3.11.10' and platform_machine == 'aarch64'\n")
	require.Contains(t, run()["marked"], "compat-lib")
	markers = strings.Replace(markers, "3.11.9", "3.11.10", 1)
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

func TestPythonSiteLauncher(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	if out, err := exec.Command(python, "-I", "-m", "venv", dir).CombinedOutput(); err != nil {
		t.Skipf("venv unavailable: %s", out)
	}
	py := filepath.Join(dir, "bin", "python")
	run := func(cmd string, args ...string) string {
		t.Helper()
		out, err := exec.Command(cmd, args...).CombinedOutput() //nolint:gosec // test virtual environment
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	site := run(py, "-I", "-c", `import sysconfig; print(sysconfig.get_path("purelib"))`)
	require.Equal(t, "owned", run(py, "-I", "-c", pythonOwnsSite, site))
	require.Empty(t, run(py, "-I", "-c", pythonOwnsSite, dir))
	// Two offline wheels with different entry points. Keeping the old launcher
	// would leave it importing a function removed from the replacement.
	const buildWheel = `import sys,zipfile
path, fn, version = sys.argv[1:]
prefix = "copatest-" + version + ".dist-info/"
files = {
 "copatest.py": "def "+fn+"(): print('"+fn+"')\n",
 prefix+"METADATA": "Metadata-Version: 2.1\nName: copatest\nVersion: "+version+"\n",
 prefix+"WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
 prefix+"entry_points.txt": "[console_scripts]\ncopatest = copatest:"+fn+"\n",
}
files[prefix+"RECORD"] = "".join(name+",,\n" for name in list(files)+[prefix+"RECORD"])
with zipfile.ZipFile(path,"w") as archive:
    for name, content in files.items(): archive.writestr(name,content)
`
	for fn, version := range []string{"1.0", "2.0"} {
		name := []string{"old", "replacement"}[fn]
		wheel := filepath.Join(dir, "copatest-"+version+"-py3-none-any.whl")
		run(py, "-I", "-c", buildWheel, wheel, name, version)
		args := pythonSiteInstallArgs(py, []string{"--no-index", wheel})
		run(args[0], args[1:]...)
		require.Equal(t, name, run(filepath.Join(dir, "bin", "copatest")))
	}
}

package python

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPythonGuardrails_WheelLibcAndDualVenv verifies deterministic Python
// guardrails using local fixture images and synthetic reports:
//  1. Dual-venv path scoping updates only the reported venv and leaves the other untouched.
//  2. Tooling-container wheel libc validation rejects manylinux wheels copied onto Alpine musl.
func TestPythonGuardrails_WheelLibcAndDualVenv(t *testing.T) {
	t.Run("dual-venv path scoping leaves untouched venv intact", func(t *testing.T) {
		dir := t.TempDir()
		dockerfile := `FROM python:3.11-slim
RUN python3 -m venv /opt/venv-a && /opt/venv-a/bin/pip install --no-cache-dir urllib3==1.26.16 && \
    python3 -m venv /opt/venv-b && /opt/venv-b/bin/pip install --no-cache-dir urllib3==1.26.16
`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600))

		baseTag := "registry.invalid/copa-e2e/py-dual-venv:latest"
		patchedTag := "registry.invalid/copa-e2e/py-dual-venv:patched"
		t.Cleanup(func() {
			_ = exec.Command("docker", "rmi", "-f", baseTag, patchedTag).Run()
		})

		bOut, bErr := exec.Command("docker", "build", "-t", baseTag, dir).CombinedOutput()
		require.NoError(t, bErr, "docker build failed:\n%s", string(bOut))

		report := `{
  "SchemaVersion": 2,
  "ArtifactName": "` + baseTag + `",
  "ArtifactType": "container_image",
  "Metadata": {"OS": {"Family": "debian", "Name": "12"}, "ImageConfig": {"architecture": "amd64", "os": "linux"}},
  "Results": [{
    "Target": "Python",
    "Class": "lang-pkgs",
    "Type": "python-pkg",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2023-43804",
      "PkgName": "urllib3",
      "PkgPath": "opt/venv-a/lib/python3.11/site-packages/urllib3-1.26.16.dist-info/METADATA",
      "InstalledVersion": "1.26.16",
      "FixedVersion": "1.26.17"
    }]
  }]
}`
		repPath := filepath.Join(dir, "scan.json")
		require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

		out, err := runPatchImage(baseTag, patchedTag, repPath)
		if err != nil && (strings.Contains(out, "pull access denied") || strings.Contains(out, "repository does not exist")) {
			t.Skip("BuildKit driver cannot access locally-built images in this environment")
		}
		require.NoError(t, err, "copa patch failed:\n%s", out)

		// venv-a must be upgraded to the requested 1.26.17, venv-b must remain 1.26.16.
		checkOut, checkErr := exec.Command("docker", "run", "--rm", patchedTag, "sh", "-c",
			`/opt/venv-a/bin/python -c 'import urllib3; print(urllib3.__version__)' && /opt/venv-b/bin/python -c 'import urllib3; print(urllib3.__version__)'`).CombinedOutput()
		require.NoError(t, checkErr, "container check failed:\n%s", string(checkOut))
		lines := strings.Split(strings.TrimSpace(string(checkOut)), "\n")
		require.Len(t, lines, 2)
		assert.Equal(t, "1.26.17", lines[0], "venv-a should be upgraded")
		assert.Equal(t, "1.26.16", lines[1], "venv-b must remain untouched")
	})

	t.Run("tooling path rejects manylinux wheel on Alpine musl target", func(t *testing.T) {
		dir := t.TempDir()
		// Alpine target with a synthetic cryptography dist-info (no pip needed — explicit
		// site-packages path invokes Debian python:3.11-slim tooling container).
		dockerfile := `FROM python:3.11-alpine
RUN mkdir -p /opt/nopip/lib/python3.11/site-packages/cryptography-43.0.0.dist-info && \
    printf 'Metadata-Version: 2.1\nName: cryptography\nVersion: 43.0.0\n' > /opt/nopip/lib/python3.11/site-packages/cryptography-43.0.0.dist-info/METADATA
`
		require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600))

		baseTag := "registry.invalid/copa-e2e/py-alpine-libc:latest"
		patchedTag := "registry.invalid/copa-e2e/py-alpine-libc:patched"
		t.Cleanup(func() {
			_ = exec.Command("docker", "rmi", "-f", baseTag, patchedTag).Run()
		})

		bOut, bErr := exec.Command("docker", "build", "-t", baseTag, dir).CombinedOutput()
		require.NoError(t, bErr, "docker build failed:\n%s", string(bOut))

		report := `{
  "SchemaVersion": 2,
  "ArtifactName": "` + baseTag + `",
  "ArtifactType": "container_image",
  "Metadata": {"OS": {"Family": "alpine", "Name": "3.20"}, "ImageConfig": {"architecture": "amd64", "os": "linux"}},
  "Results": [{
    "Target": "Python",
    "Class": "lang-pkgs",
    "Type": "python-pkg",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2024-12797",
      "PkgName": "cryptography",
      "PkgPath": "opt/nopip/lib/python3.11/site-packages/cryptography-43.0.0.dist-info/METADATA",
      "InstalledVersion": "43.0.0",
      "FixedVersion": "43.0.1"
    }]
  }]
}`
		repPath := filepath.Join(dir, "scan.json")
		require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

		out, err := runPatchImage(baseTag, patchedTag, repPath)
		if err != nil && (strings.Contains(out, "pull access denied") || strings.Contains(out, "repository does not exist")) {
			t.Skip("BuildKit driver cannot access locally-built images in this environment")
		}
		require.Error(t, err, "expected wheel libc guard to reject manylinux wheel on Alpine musl:\n%s", out)
		assert.Contains(t, out, "incompatible with target libc (musl")
	})
}

// A venv without pip forces staging in a separate tooling image. On amd64 CI
// both the installer and the exported native extension must run under ARM64.
func TestPythonNativeWheelCopyARM64(t *testing.T) {
	if buildkitAddr != "" && !strings.HasPrefix(buildkitAddr, "docker://") {
		t.Skip("fixture requires the Docker daemon's local image store")
	}
	const dockerfile = `FROM python:3.11-slim
RUN python -m venv --without-pip /opt/venv && \
    python -m pip install --no-cache-dir --only-binary=:all: --no-deps \
    --target /opt/venv/lib/python3.11/site-packages orjson==3.10.15
`
	repo := fmt.Sprintf("registry.invalid/copa-e2e/native-wheel-%d", time.Now().UnixNano())
	base, patched := repo+":base", repo+":patched"
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", patched, base).Run() })
	build := exec.Command("docker", "build", "--platform=linux/arm64", "--provenance=false", "-t", base, "-")
	build.Stdin = strings.NewReader(dockerfile)
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	check := func(image, version string) {
		t.Helper()
		const probe = `import orjson, orjson.orjson, platform
assert platform.machine() == "aarch64"
assert orjson.orjson.__file__.endswith(".so")
assert orjson.loads(orjson.dumps([42])) == [42]
print(orjson.__version__)`
		cmd := exec.Command("docker", "run", "--platform=linux/arm64", "--pull=never", "--rm", "--network=none", image, "/opt/venv/bin/python", "-I", "-c", probe)
		result, err := cmd.CombinedOutput()
		require.NoError(t, err, string(result))
		require.Equal(t, version, strings.TrimSpace(string(result)))
	}
	check(base, "3.10.15")
	const report = `{"SchemaVersion":2,"Metadata":{"ImageConfig":{"architecture":"arm64","os":"linux"}},
 "Results":[{"Target":"Python","Class":"lang-pkgs","Type":"python-pkg","Vulnerabilities":[{
 "VulnerabilityID":"TEST-ORJSON","PkgName":"orjson","InstalledVersion":"3.10.15","FixedVersion":"3.10.16",
 "PkgPath":"opt/venv/lib/python3.11/site-packages/orjson-3.10.15.dist-info/METADATA"}]}]}`
	path := filepath.Join(t.TempDir(), "scan.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	patchImage(t, base, "patched", path, "--library-patch-level=patch")
	check(patched, "3.10.16")
}

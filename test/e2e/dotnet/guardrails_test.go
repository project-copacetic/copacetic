package dotnet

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

// TestDotNetGuardrails_NonDepsJsonTargetSkipped verifies that a non-empty .NET
// PkgPath that does not point to a *.deps.json manifest (e.g. a single-file or
// Native AOT binary) is skipped cleanly instead of falling back to another app's
// *.deps.json in the image.
func TestDotNetGuardrails_NonDepsJsonTargetSkipped(t *testing.T) {
	dir := t.TempDir()
	dockerfile := `FROM mcr.microsoft.com/dotnet/runtime:8.0-alpine
RUN mkdir -p /other && printf '{"targets":{"net8.0":{"Newtonsoft.Json/12.0.1":{}}}}' > /other/Other.deps.json
RUN mkdir -p /app && printf 'ELF-SINGLEFILE' > /app/MySingleFileApp
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600))

	baseTag := "registry.invalid/copa-e2e/dotnet-singlefile-guard:latest"
	patchedTag := "registry.invalid/copa-e2e/dotnet-singlefile-guard:patched"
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
    "Target": ".NET",
    "Class": "lang-pkgs",
    "Type": "dotnet-core",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2024-21907",
      "PkgName": "Newtonsoft.Json",
      "PkgPath": "app/MySingleFileApp",
      "InstalledVersion": "12.0.1",
      "FixedVersion": "13.0.1"
    }]
  }]
}`
	repPath := filepath.Join(dir, "scan.json")
	require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

	args := []string{
		"patch",
		"-i=" + baseTag,
		"-r=" + repPath,
		"-t=" + patchedTag,
		"--pkg-types=library",
		"--library-patch-level=major",
		"--timeout=10m",
		"--debug",
		"--ignore-errors",
	}
	if buildkitAddr != "" {
		args = append(args, "-a="+buildkitAddr)
	}
	cmd := exec.Command(copaPath, args...) //#nosec G204
	cmd.Env = append(os.Environ(), "COPA_EXPERIMENTAL=1")
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil && (strings.Contains(out, "pull access denied") || strings.Contains(out, "repository does not exist")) {
		t.Skip("BuildKit driver cannot access locally-built images in this environment")
	}
	require.NoError(t, err, out)
	assert.Contains(t, out, "unsupported .NET package path")
	check, err := exec.Command("docker", "run", "--rm", patchedTag, "cat", "/other/Other.deps.json").CombinedOutput()
	require.NoError(t, err, string(check))
	assert.Equal(t, `{"targets":{"net8.0":{"Newtonsoft.Json/12.0.1":{}}}}`, string(check))
}

// Report only the JWT package. The runtime probe checks the four unreported
// siblings too, in both the active .deps.json target and the loaded assemblies.
func TestDotNetIdentityModelLockstep(t *testing.T) {
	if buildkitAddr != "" && !strings.HasPrefix(buildkitAddr, "docker://") {
		t.Skip("fixture requires the Docker daemon's local image store")
	}
	repo := fmt.Sprintf("registry.invalid/copa-e2e/identitymodel-%d", time.Now().UnixNano())
	base, patched := repo+":base", repo+":patched"
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", patched, base).Run() })
	out, err := exec.Command("docker", "build", "--provenance=false", "-t", base, "./testdata/identitymodel").CombinedOutput()
	require.NoError(t, err, string(out))

	check := func(image, version string) {
		t.Helper()
		result, err := exec.Command("docker", "run", "--pull=never", "--rm", "--network=none", image, version).CombinedOutput()
		require.NoError(t, err, string(result))
		require.Contains(t, string(result), "System.IdentityModel.Tokens.Jwt "+version)
	}
	check(base, "8.0.1")
	const report = `{"SchemaVersion":2,"Results":[{
 "Target":"app/Probe.deps.json","Class":"lang-pkgs","Type":"dotnet-core","Vulnerabilities":[{
 "VulnerabilityID":"TEST-JWT","PkgName":"System.IdentityModel.Tokens.Jwt","InstalledVersion":"8.0.1","FixedVersion":"8.0.2"}]}]}`
	path := filepath.Join(t.TempDir(), "scan.json")
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	patchImage(t, base, "patched", path, "patch")
	check(patched, "8.0.2")
}

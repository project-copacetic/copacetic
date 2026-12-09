package dotnet

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	assert.Contains(t, out, "is not a *.deps.json manifest", "expected non-.deps.json target to be skipped with clear warning:\n%s", out)
}

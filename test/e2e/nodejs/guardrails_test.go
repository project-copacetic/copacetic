package nodejs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runCopaPatch executes copa patch against a local fixture image and synthetic
// report, returning combined output and error so guardrail tests can verify
// both successful scoped patches and intentional refusals.
func runCopaPatch(image, tag, reportFile string, extraArgs ...string) (string, error) {
	args := []string{
		"patch",
		"-i=" + image,
		"-r=" + reportFile,
		"-t=" + tag,
		"--pkg-types=library",
		"--timeout=10m",
		"--debug",
	}
	args = append(args, extraArgs...)
	if buildkitAddr != "" {
		args = append(args, "-a="+buildkitAddr)
	}
	cmd := exec.Command(copaPath, args...) //#nosec G204
	cmd.Env = append(os.Environ(), "COPA_EXPERIMENTAL=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func skipIfNoLocalImageAccess(t *testing.T, out string, err error) {
	t.Helper()
	if err != nil && (strings.Contains(out, "pull access denied") || strings.Contains(out, "repository does not exist")) {
		t.Skip("BuildKit driver cannot access locally-built images in this environment")
	}
}

// TestNodeJSGuardrails_NestedPreservedAndNativeAddonRefused verifies two core
// Node.js safety guardrails against deterministic local fixtures:
//  1. Nested node_modules inside a patched package are preserved across tarball replacement.
//  2. Tarball replacement refuses to wipe a package-owned compiled *.node native addon.
//  3. Vendored/compiled subpaths (e.g. next/dist/compiled/cookie) are rejected.
func TestNodeJSGuardrails_NestedPreservedAndNativeAddonRefused(t *testing.T) {
	dir := t.TempDir()

	// Build a minimal fixture image containing:
	// - /app/node_modules/minimist@1.2.5 with a nested node_modules/pinned-child/package.json
	// - /app/node_modules/fake-native@1.0.0 owning build/Release/addon.node
	// - /app/node_modules/next/dist/compiled/cookie/package.json (vendored subpath)
	dockerfile := `FROM node:20-alpine
WORKDIR /app
RUN mkdir -p /app/node_modules/minimist/node_modules/pinned-child \
             /app/node_modules/fake-native/build/Release \
             /app/node_modules/next/dist/compiled/cookie && \
    printf '{"name":"guardrail-app","version":"1.0.0","dependencies":{"minimist":"^1.2.5"}}\n' > /app/package.json && \
    printf '{"name":"minimist","version":"1.2.5"}\n' > /app/node_modules/minimist/package.json && \
    printf '{"name":"pinned-child","version":"0.1.0"}\n' > /app/node_modules/minimist/node_modules/pinned-child/package.json && \
    printf '{"name":"fake-native","version":"1.0.0"}\n' > /app/node_modules/fake-native/package.json && \
    printf 'ELF-DUMMY' > /app/node_modules/fake-native/build/Release/addon.node && \
    printf '{"name":"cookie","version":"0.4.1"}\n' > /app/node_modules/next/dist/compiled/cookie/package.json
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o600))

	baseTag := "registry.invalid/copa-e2e/node-guardrails:latest"
	patchedTag := "registry.invalid/copa-e2e/node-guardrails:patched"
	t.Cleanup(func() {
		_ = exec.Command("docker", "rmi", "-f", baseTag, patchedTag).Run()
	})

	buildOut, buildErr := exec.Command("docker", "build", "-t", baseTag, dir).CombinedOutput()
	require.NoError(t, buildErr, "docker build failed:\n%s", string(buildOut))

	// Case 1: Path-scoped minimist 1.2.5 -> 1.2.6 preserves nested node_modules/pinned-child.
	t.Run("preserves nested node_modules", func(t *testing.T) {
		report := `{
  "SchemaVersion": 2,
  "ArtifactName": "` + baseTag + `",
  "ArtifactType": "container_image",
  "Metadata": {"OS": {"Family": "alpine", "Name": "3.20"}, "ImageConfig": {"architecture": "amd64", "os": "linux"}},
  "Results": [{
    "Target": "Node.js",
    "Class": "lang-pkgs",
    "Type": "node-pkg",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2021-44906",
      "PkgName": "minimist",
      "PkgPath": "app/node_modules/minimist/package.json",
      "InstalledVersion": "1.2.5",
      "FixedVersion": "1.2.6"
    }]
  }]
}`
		repPath := filepath.Join(dir, "nested-report.json")
		require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

		out, err := runCopaPatch(baseTag, patchedTag, repPath)
		skipIfNoLocalImageAccess(t, out, err)
		require.NoError(t, err, "copa patch failed:\n%s", out)

		// Verify minimist upgraded and nested pinned-child survived untouched.
		checkScript := `const fs=require('fs');` +
			`const a=JSON.parse(fs.readFileSync('/app/node_modules/minimist/package.json')).version;` +
			`const b=JSON.parse(fs.readFileSync('/app/node_modules/minimist/node_modules/pinned-child/package.json')).version;` +
			`console.log(a+'|'+b)`
		checkOut, checkErr := exec.Command("docker", "run", "--rm", patchedTag, "node", "-e", checkScript).CombinedOutput()
		require.NoError(t, checkErr, "container check failed:\n%s", string(checkOut))
		got := strings.TrimSpace(string(checkOut))
		assert.True(t, strings.HasPrefix(got, "1.2.") && !strings.HasPrefix(got, "1.2.5|") && strings.HasSuffix(got, "|0.1.0"),
			"expected minimist upgraded beyond 1.2.5 within 1.2.x and preserved nested pinned-child 0.1.0, got %q", got)
	})

	// Case 2: Vendored subpath (next/dist/compiled/cookie) is rejected by strict root-path guard.
	t.Run("rejects vendored compiled subpath", func(t *testing.T) {
		report := `{
  "SchemaVersion": 2,
  "ArtifactName": "` + baseTag + `",
  "ArtifactType": "container_image",
  "Metadata": {"OS": {"Family": "alpine", "Name": "3.20"}, "ImageConfig": {"architecture": "amd64", "os": "linux"}},
  "Results": [{
    "Target": "Node.js",
    "Class": "lang-pkgs",
    "Type": "node-pkg",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2024-47764",
      "PkgName": "cookie",
      "PkgPath": "app/node_modules/next/dist/compiled/cookie/package.json",
      "InstalledVersion": "0.4.1",
      "FixedVersion": "0.7.0"
    }]
  }]
}`
		repPath := filepath.Join(dir, "vendored-report.json")
		require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

		out, err := runCopaPatch(baseTag, patchedTag, repPath, "--library-patch-level=minor")
		skipIfNoLocalImageAccess(t, out, err)
		require.Error(t, err, "expected vendored subpath to be rejected:\n%s", out)
		assert.Contains(t, out, "invalid Node.js package path")
	})

	// Case 3: Native addon removal guard refuses to wipe package-owned *.node binary.
	t.Run("refuses to wipe package-owned native addon", func(t *testing.T) {
		// Point minimist-tarball-backed update at a package dir that owns a *.node file
		// by renaming fake-native's name check via minimist dir that also owns a .node binary.
		nativeTag := "registry.invalid/copa-e2e/node-native-guard:latest"
		t.Cleanup(func() {
			_ = exec.Command("docker", "rmi", "-f", nativeTag).Run()
		})
		nativeDF := fmt.Sprintf(`FROM %s
RUN mkdir -p /app/node_modules/minimist/build/Release && printf 'ELF-DUMMY' > /app/node_modules/minimist/build/Release/addon.node
`, baseTag)
		nativeDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(nativeDir, "Dockerfile"), []byte(nativeDF), 0o600))
		bOut, bErr := exec.Command("docker", "build", "-t", nativeTag, nativeDir).CombinedOutput()
		require.NoError(t, bErr, "docker build failed:\n%s", string(bOut))

		report := `{
  "SchemaVersion": 2,
  "ArtifactName": "` + nativeTag + `",
  "ArtifactType": "container_image",
  "Metadata": {"OS": {"Family": "alpine", "Name": "3.20"}, "ImageConfig": {"architecture": "amd64", "os": "linux"}},
  "Results": [{
    "Target": "Node.js",
    "Class": "lang-pkgs",
    "Type": "node-pkg",
    "Vulnerabilities": [{
      "VulnerabilityID": "CVE-2021-44906",
      "PkgName": "minimist",
      "PkgPath": "app/node_modules/minimist/package.json",
      "InstalledVersion": "1.2.5",
      "FixedVersion": "1.2.6"
    }]
  }]
}`
		repPath := filepath.Join(nativeDir, "native-report.json")
		require.NoError(t, os.WriteFile(repPath, []byte(report), 0o600))

		out, err := runCopaPatch(nativeTag, patchedTag, repPath)
		skipIfNoLocalImageAccess(t, out, err)
		require.Error(t, err, "expected native-addon removal guard to refuse tarball swap:\n%s", out)
		assert.Contains(t, out, "installed native addon(s) would be removed")
	})
}

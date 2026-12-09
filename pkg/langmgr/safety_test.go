package langmgr

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodePackageDirFromPkgPath(t *testing.T) {
	tests := []struct {
		name    string
		pkgPath string
		want    string
	}{
		{
			name:    "nested transitive package.json",
			pkgPath: "app/node_modules/a/node_modules/minimatch/package.json",
			want:    "/app/node_modules/a/node_modules/minimatch",
		},
		{
			name:    "scoped package",
			pkgPath: "/var/lib/ghost/node_modules/@babel/runtime/package.json",
			want:    "/var/lib/ghost/node_modules/@babel/runtime",
		},
		{
			name:    "no node_modules",
			pkgPath: "app/package.json",
			want:    "",
		},
		{
			name:    "traversal escaping node_modules",
			pkgPath: "/app/node_modules/../../etc/passwd/package.json",
			want:    "",
		},
		{
			name:    "vendored compiled subpath rejected (e.g. Next.js dist/compiled)",
			pkgPath: "app/node_modules/next/dist/compiled/cookie/package.json",
			want:    "",
		},
		{
			name:    "scoped package vendored subpath rejected",
			pkgPath: "app/node_modules/@scope/pkg/dist/vendor/foo/package.json",
			want:    "",
		},
		{
			name:    "bare scope directory without package name rejected",
			pkgPath: "app/node_modules/@scope/package.json",
			want:    "",
		},
		{
			name:    "empty",
			pkgPath: "",
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nodePackageDirFromPkgPath(tt.pkgPath))
		})
	}
}

func TestBuildScopedNodeReplaceArgs_UsesPositionalArgsAndValidShellSyntax(t *testing.T) {
	// Pass a hostile path and installed version containing shell metacharacters
	// to prove they are passed as positional argv elements and NEVER interpolated
	// into the shell script.
	hostileDir := "/app/node_modules/$(touch /tmp/pwn);'bad'"
	args := buildScopedNodeReplaceArgs(hostileDir, "minimatch", "3.0.4$(id)", "3.0.5")
	require.GreaterOrEqual(t, len(args), 9)
	assert.Equal(t, "sh", args[0])
	assert.Equal(t, "-c", args[1])
	script := args[2]
	assert.NotContains(t, script, hostileDir, "report PkgPath must never be interpolated into script")
	assert.NotContains(t, script, "3.0.4$(id)", "report InstalledVersion must never be interpolated into script")
	assert.Contains(t, script, "ACTUAL_NAME=", "must verify package.json name matches target package")
	assert.Equal(t, hostileDir, args[4])
	assert.Equal(t, "3.0.4$(id)", args[6])

	// Verify both static shell scripts parse cleanly under sh -n.
	if shPath, err := exec.LookPath("sh"); err == nil {
		for name, s := range map[string]string{
			"scopedNodeReplaceScript":           script,
			"scopedNodeTransitiveReplaceScript": buildScopedNodeTransitiveReplaceArgs("/app", "minimatch", "3.0.4$(id)", "3.0.5")[2],
		} {
			cmd := exec.Command(shPath, "-n")
			cmd.Stdin = strings.NewReader(s)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s failed sh -n: %s", name, string(out))
		}
	}
}

func TestVerifyGoDirectivePreserved(t *testing.T) {
	before := []byte("module example.com/app\n\ngo 1.21.0\n\nrequire github.com/foo/bar v1.0.0\n")
	same := []byte("module example.com/app\n\ngo 1.21.0\n\nrequire github.com/foo/bar v1.0.1\n")
	bumped := []byte("module example.com/app\n\ngo 1.23.0\n\nrequire github.com/foo/bar v1.0.1\n")

	require.NoError(t, verifyGoDirectivePreserved(before, same))
	err := verifyGoDirectivePreserved(before, bumped)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bumped from 1.21.0 to 1.23.0")
}

func TestBuildDotnetAssetsAndCopyScripts(t *testing.T) {
	extractScript := buildDotnetExtractPlannedAssetsScript([]string{"SSH.NET"})
	assert.Contains(t, extractScript, `.runtime // {} | keys[]`)
	assert.Contains(t, extractScript, `/output/.copa-planned-dlls`)
	assert.Contains(t, extractScript, `/output/.copa-planned-native-assets`)

	copyScript := buildDotnetCopyDLLsScript([]string{"SSH.NET"})
	assert.Contains(t, copyScript, `done < /output/.copa-planned-dlls`)
	assert.Contains(t, copyScript, `grep -Fxq "$pkg" /tmp/copa-copied-pkgs`)
	assert.Contains(t, copyScript, `done < /output/.copa-planned-native-assets`)
	assert.NotContains(t, copyScript, `cp -rf /output/runtimes`)
	assert.NotContains(t, copyScript, `for dll in *.dll; do`)
}

func TestExplicitSitePackagesTargetDir_HandlesBareSiteAndDistPackagesPaths(t *testing.T) {
	assert.Equal(t, "/usr/lib/python3.11/site-packages", explicitSitePackagesTargetDir("/usr/lib/python3.11/site-packages"))
	assert.Equal(t, "/usr/lib/python3.11/site-packages", explicitSitePackagesTargetDir("usr/lib/python3.11/site-packages/foo-1.0.dist-info/METADATA"))
	assert.Equal(t, "/usr/lib/python3/dist-packages", explicitSitePackagesTargetDir("/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA"))
	assert.Equal(t, "", explicitSitePackagesTargetDir(""))

	// Vendored packages under dist-packages must also be detected as nested.
	assert.True(t, isNestedSitePackage("/usr/lib/python3/dist-packages/setuptools/_vendor/wheel-0.45.1.dist-info/METADATA"))
	assert.Equal(t, "setuptools", extractVendorParent("/usr/lib/python3/dist-packages/setuptools/_vendor/wheel-0.45.1.dist-info/METADATA"))
	assert.False(t, isNestedSitePackage("/usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA"))
}

func writeTestNpmTarball(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
}

func TestReplacePkgDir_SymlinkRootModeAndSymlinkedNativeAddon(t *testing.T) {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}

	t.Run("preserves target directory mode for symlinked package root", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real-pkg")
		require.NoError(t, os.MkdirAll(realDir, 0o750))
		require.NoError(t, os.Chmod(realDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(realDir, "package.json"), []byte(`{"name":"demo","version":"1.0.0"}`), 0o644))
		linkDir := filepath.Join(tmp, "pkg-link")
		require.NoError(t, os.Symlink(realDir, linkDir))

		tarPath := filepath.Join(tmp, "demo-1.0.1.tgz")
		writeTestNpmTarball(t, tarPath, map[string]string{
			"package/package.json": `{"name":"demo","version":"1.0.1"}`,
		})

		script := "set -eu\n" + scopedNodeCommonHelpers + "\nreplace_pkg_dir \"$1\" \"$2\" \"$3\" \"$4\"\n"
		cmd := exec.Command(shPath, "-c", script, "test-replace", linkDir, "demo", "1.0.1", tarPath)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "replace_pkg_dir failed: %s", string(out))

		fi, err := os.Stat(linkDir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o750), fi.Mode().Perm(), "replaced directory must preserve target 0750 mode, not symlink 0777")
	})

	t.Run("refuses tarball dropping symlinked .node native binding", func(t *testing.T) {
		tmp := t.TempDir()
		pkgDir := filepath.Join(tmp, "native-pkg")
		require.NoError(t, os.MkdirAll(filepath.Join(pkgDir, "build", "Release"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"native-pkg","version":"1.0.0"}`), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(pkgDir, "build", "Release", "binding.bin"), []byte("ELF"), 0o644))
		require.NoError(t, os.Symlink("binding.bin", filepath.Join(pkgDir, "build", "Release", "addon.node")))

		tarPath := filepath.Join(tmp, "native-pkg-1.0.1.tgz")
		writeTestNpmTarball(t, tarPath, map[string]string{
			"package/package.json": `{"name":"native-pkg","version":"1.0.1"}`,
		})

		script := "set -eu\n" + scopedNodeCommonHelpers + "\nreplace_pkg_dir \"$1\" \"$2\" \"$3\" \"$4\"\n"
		cmd := exec.Command(shPath, "-c", script, "test-replace", pkgDir, "native-pkg", "1.0.1", tarPath)
		out, err := cmd.CombinedOutput()
		require.Error(t, err, "must refuse tarball that drops symlinked addon.node")
		assert.Contains(t, string(out), "build/Release/addon.node")
	})
}

func TestPythonToolingImageState_BindsTargetPlatform(t *testing.T) {
	arm64 := ispec.Platform{OS: "linux", Architecture: "arm64"}
	pm := &pythonManager{
		config: &buildkit.Config{Platform: &arm64},
	}
	st := pm.toolingImageState("docker.io/library/python:3.11-slim").Run(
		llb.Args([]string{"pip", "install", "--target", "/copa-pkgs", "urllib3==1.26.17"}),
	).Root()

	// Marshal with host platform amd64 (mirroring ExtractFileFromState); every op
	// in the tooling graph must still carry linux/arm64.
	def, err := st.Marshal(context.Background(), llb.LinuxAmd64)
	require.NoError(t, err)
	require.NotEmpty(t, def.Def)

	foundArm64 := false
	for _, dt := range def.Def {
		if strings.Contains(string(dt), "arm64") {
			foundArm64 = true
		}
		assert.NotContains(t, string(dt), "amd64", "tooling LLB ops must not fall back to host amd64")
	}
	assert.True(t, foundArm64, "tooling LLB ops must target configured arm64 platform")
}

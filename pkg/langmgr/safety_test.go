package langmgr

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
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

func TestScopedNodeTree(t *testing.T) {
	u := unversioned.UpdatePackage{Name: "minimatch", InstalledVersion: "3.0.4", FixedVersion: "3.0.5", PkgPath: "app/node_modules/a/node_modules/minimatch/package.json"}
	root, item, err := npmTarget(&u)
	require.NoError(t, err)
	assert.Equal(t, "/app", root)
	assert.Equal(t, "path:3.0.4:node_modules/a/node_modules/minimatch", item.Select)
	assert.NotContains(t, npmReplaceSh, u.PkgPath)
	assert.Contains(t, npmReplaceSh, "p.name!==process.argv[2]")
	u.PkgPath = "/app/node_modules/../node_modules/minimatch/package.json"
	_, _, err = npmTarget(&u)
	require.Error(t, err)
	u.PkgPath = "/app/node_modules/minimatch/package.json"
	u.InstalledVersion = "1.0.0\nother"
	_, _, err = npmTarget(&u)
	require.Error(t, err)
	if shPath, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(npmReplaceSh)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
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

func TestNodeLibOwnership(t *testing.T) {
	var report npmReport
	updates := unversioned.LangUpdatePackages{
		{Name: "demo", InstalledVersion: "1.0.0", PkgPath: "opt/app/lib/node_modules/demo/package.json"},
		{Name: "npm", InstalledVersion: "1.0.0", PkgPath: "usr/local/lib/node_modules/npm/package.json"},
	}
	require.Equal(t, updates[:1], report.appDependencies(updates))
	require.Equal(t, []string{"npm"}, report.appRoots)
	for prefix, want := range map[string]string{"opt/app/lib": "/opt/app/lib", "usr/local/lib": "/usr/local/lib/node_modules/parent"} {
		u := updates[0]
		u.PkgPath = prefix + "/node_modules/parent/node_modules/demo/package.json"
		root, _, err := npmTarget(&u)
		require.NoError(t, err)
		require.Equal(t, want, root)
	}
}

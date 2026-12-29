package langmgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
)

func TestIsValidDotnetVersion(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected bool
	}{
		{
			name:     "valid semantic version",
			version:  "1.2.3",
			expected: true,
		},
		{
			name:     "valid semantic version with prerelease",
			version:  "1.2.3-alpha",
			expected: true,
		},
		{
			name:     "valid semantic version with build metadata",
			version:  "1.2.3+build.1",
			expected: true,
		},
		{
			name:     "valid 4-part NuGet version",
			version:  "1.2.3.4",
			expected: true,
		},
		{
			name:     "valid 4-part version with prerelease",
			version:  "1.0.0.0-preview",
			expected: true,
		},
		{
			name:     "valid 4-part version with build metadata",
			version:  "1.2.3.4+build",
			expected: true,
		},
		{
			name:     "invalid version",
			version:  "invalid-version",
			expected: false,
		},
		{
			name:     "empty version",
			version:  "",
			expected: false,
		},
		{
			name:     "invalid 5-part version",
			version:  "1.2.3.4.5",
			expected: false,
		},
		{
			name:     "invalid 2-part version",
			version:  "1.2",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isValidDotnetVersion(tt.version)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestIsLessThanDotnetVersion(t *testing.T) {
	tests := []struct {
		name     string
		v1       string
		v2       string
		expected bool
	}{
		{
			name:     "v1 is less than v2",
			v1:       "1.2.3",
			v2:       "1.2.4",
			expected: true,
		},
		{
			name:     "v1 is greater than v2",
			v1:       "1.2.4",
			v2:       "1.2.3",
			expected: false,
		},
		{
			name:     "v1 equals v2",
			v1:       "1.2.3",
			v2:       "1.2.3",
			expected: false,
		},
		{
			name:     "major version difference",
			v1:       "1.2.3",
			v2:       "2.0.0",
			expected: true,
		},
		{
			name:     "4-part version comparison - less than",
			v1:       "1.0.0.0",
			v2:       "1.0.0.1",
			expected: true,
		},
		{
			name:     "4-part version comparison - greater than",
			v1:       "1.0.0.2",
			v2:       "1.0.0.1",
			expected: false,
		},
		{
			name:     "4-part version comparison - equal",
			v1:       "1.2.3.4",
			v2:       "1.2.3.4",
			expected: false,
		},
		{
			name:     "mixed 3-part and 4-part comparison",
			v1:       "1.0.0",
			v2:       "1.0.0.1",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isLessThanDotnetVersion(tt.v1, tt.v2)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestGetUniqueLatestUpdates_Dotnet(t *testing.T) {
	dotnetComparer := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}

	tests := []struct {
		name          string
		updates       unversioned.LangUpdatePackages
		ignoreErrors  bool
		expected      unversioned.LangUpdatePackages
		expectedError bool
	}{
		{
			name: "single package with valid version",
			updates: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: "13.0.1"},
			},
			ignoreErrors: false,
			expected: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: "13.0.1"},
			},
			expectedError: false,
		},
		{
			name: "multiple versions of same package",
			updates: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: "13.0.1"},
				{Name: "Newtonsoft.Json", FixedVersion: "13.0.2"},
			},
			ignoreErrors: false,
			expected: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: "13.0.2"},
			},
			expectedError: false,
		},
		{
			name: "invalid version with ignore errors",
			updates: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: "invalid"},
				{Name: "Microsoft.Extensions.Logging", FixedVersion: "6.0.0"},
			},
			ignoreErrors: true,
			expected: unversioned.LangUpdatePackages{
				{Name: "Microsoft.Extensions.Logging", FixedVersion: "6.0.0"},
			},
			expectedError: false,
		},
		{
			name: "empty fixed version should be skipped",
			updates: unversioned.LangUpdatePackages{
				{Name: "Newtonsoft.Json", FixedVersion: ""},
				{Name: "Microsoft.Extensions.Logging", FixedVersion: "6.0.0"},
			},
			ignoreErrors: false,
			expected: unversioned.LangUpdatePackages{
				{Name: "Microsoft.Extensions.Logging", FixedVersion: "6.0.0"},
			},
			expectedError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := GetUniqueLatestUpdates(tt.updates, dotnetComparer, tt.ignoreErrors)

			if tt.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Len(t, result, len(tt.expected))

				// Convert to maps for easier comparison
				resultMap := make(map[string]string)
				for _, pkg := range result {
					resultMap[pkg.Name] = pkg.FixedVersion
				}

				expectedMap := make(map[string]string)
				for _, pkg := range tt.expected {
					expectedMap[pkg.Name] = pkg.FixedVersion
				}

				assert.Equal(t, expectedMap, resultMap)
			}
		})
	}
}

func TestGetLanguageManagers_DotnetAndPython(t *testing.T) {
	config := &buildkit.Config{}

	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{Name: "Newtonsoft.Json", FixedVersion: "13.0.3", Type: utils.DotNetPackages},
			{Name: "requests", FixedVersion: "2.31.0", Type: utils.PythonPackages},
		},
	}

	managers := GetLanguageManagers(config, testWorkingFolder, manifest, "", "", "")
	// Expect two managers (order not strictly guaranteed)
	assert.Len(t, managers, 2)

	var sawDotnet, sawPython bool
	for _, m := range managers {
		switch m.(type) {
		case *dotnetManager:
			sawDotnet = true
		case *pythonManager:
			sawPython = true
		}
	}
	assert.True(t, sawDotnet, "expected dotnetManager to be returned")
	assert.True(t, sawPython, "expected pythonManager to be returned")
}

func TestGetLanguageManagers_None(t *testing.T) {
	config := &buildkit.Config{}
	manifest := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{}}
	managers := GetLanguageManagers(config, testWorkingFolder, manifest, "", "", "")
	assert.Len(t, managers, 0)
}

func TestGetLanguageManagers_DotnetOnly(t *testing.T) {
	config := &buildkit.Config{}
	manifest := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{{Name: "Newtonsoft.Json", FixedVersion: "13.0.3", Type: utils.DotNetPackages}}}
	managers := GetLanguageManagers(config, testWorkingFolder, manifest, "", "", "")
	assert.Len(t, managers, 1)
	_, ok := managers[0].(*dotnetManager)
	assert.True(t, ok, "expected first manager to be dotnetManager")
}

func TestBuildUpdateDepsJsonScript_FiltersUnsafeUpdates(t *testing.T) {
	dnm := &dotnetManager{}
	updates := unversioned.LangUpdatePackages{
		{
			Name:             "Newtonsoft.Json",
			InstalledVersion: "12.0.3",
			FixedVersion:     "13.0.1",
		},
		{
			Name:             `bad"; touch /tmp/pwned; #`,
			InstalledVersion: "1.0.0",
			FixedVersion:     "1.0.1",
		},
		{
			Name:             "System.Text.Json",
			InstalledVersion: `1.0.0"; touch /tmp/pwned; #`,
			FixedVersion:     "1.0.1",
		},
	}

	script := dnm.buildUpdateDepsJsonScript(updates)
	assert.Contains(t, script, "Newtonsoft.Json")
	assert.NotContains(t, script, "touch /tmp/pwned")
	assert.NotContains(t, script, `bad";`)
	assert.NotContains(t, script, `1.0.0";`)
}

func TestBuildUpdateDepsJsonScript_NoValidUpdates(t *testing.T) {
	dnm := &dotnetManager{}
	updates := unversioned.LangUpdatePackages{
		{
			Name:             `bad"; touch /tmp/pwned; #`,
			InstalledVersion: "1.0.0",
			FixedVersion:     "1.0.1",
		},
	}

	script := dnm.buildUpdateDepsJsonScript(updates)
	assert.Equal(t, `echo "No valid updates to apply to deps.json"`, script)
}

func TestBuildPatchCsproj(t *testing.T) {
	refs := `    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />` + "\n" +
		`    <PackageReference Include="NuGet.Packaging" Version="7.3.1" />` + "\n"

	got := buildPatchCsproj("net8.0", refs)

	assert.Contains(t, got, `<TargetFramework>net8.0</TargetFramework>`,
		"target framework should be included")
	assert.Contains(t, got, `<OutputType>Library</OutputType>`,
		"output type should be Library")
	assert.Contains(t, got, `<NoWarn>NU1605</NoWarn>`,
		"NU1605 must be suppressed so transitive-dependency minimums do not fail restore")
	assert.Contains(t, got,
		`<PackageReference Include="Newtonsoft.Json" Version="13.0.1" />`,
		"Newtonsoft.Json reference should be present")
	assert.Contains(t, got,
		`<PackageReference Include="NuGet.Packaging" Version="7.3.1" />`,
		"NuGet.Packaging reference should be present")

	assert.True(t, strings.Contains(got, "</Project>"), "project should be closed")
	propStart := strings.Index(got, "<PropertyGroup>")
	propEnd := strings.Index(got, "</PropertyGroup>")
	noWarn := strings.Index(got, "<NoWarn>NU1605</NoWarn>")
	assert.True(t, propStart >= 0 && propEnd > propStart && noWarn > propStart && noWarn < propEnd,
		"<NoWarn> must live inside <PropertyGroup>")
}

func TestBuildPatchCsproj_EmptyPackageRefs(t *testing.T) {
	got := buildPatchCsproj("net9.0", "")
	assert.Contains(t, got, `<TargetFramework>net9.0</TargetFramework>`)
	assert.Contains(t, got, `<NoWarn>NU1605</NoWarn>`)
	assert.Contains(t, got, "<ItemGroup>\n  </ItemGroup>",
		"empty ItemGroup should still be well-formed")
}

func TestBuildUpdateDepsJsonScript_ResolvesActualVersion(t *testing.T) {
	dnm := &dotnetManager{}
	updates := unversioned.LangUpdatePackages{
		{
			Name:             "Newtonsoft.Json",
			InstalledVersion: "12.0.1",
			FixedVersion:     "13.0.1",
			Type:             "dotnet-core",
		},
	}

	got := dnm.buildUpdateDepsJsonScript(updates)

	assert.Contains(t, got, `RESOLVED_KEY=`,
		"script must resolve the actual package key from the generated deps.json")
	assert.Contains(t, got, `select(startswith($name + "/"))`,
		"script must look up by Name prefix, not Name/TrivyPin")
	assert.Contains(t, got, `RESOLVED_VERSION="${RESOLVED_KEY#Newtonsoft.Json/}"`,
		"script must strip the package name prefix to extract the resolved version")
	assert.Contains(t, got, `--arg newKey "$RESOLVED_KEY"`,
		"targets insertion must use the resolved key, not Name/TrivyPin")
	assert.Contains(t, got, `--arg newKey "$RESOLVED_LIB_KEY"`,
		"libraries insertion must use the resolved key, not Name/TrivyPin")
	assert.Contains(t, got, `--arg ver "$RESOLVED_VERSION"`,
		"dependency version updates must use the resolved version, not Trivy's pin")
	assert.Contains(t, got, `"Newtonsoft.Json/12.0.1"`,
		"old entry must still be deleted using the installed version from Trivy")
}

func TestBuildUpdateDepsJsonScript_HardcodedTrivyPinRemoved(t *testing.T) {
	dnm := &dotnetManager{}
	updates := unversioned.LangUpdatePackages{
		{
			Name:             "NuGet.Packaging",
			InstalledVersion: "6.11.1",
			FixedVersion:     "7.3.1",
			Type:             "dotnet-core",
		},
	}

	got := dnm.buildUpdateDepsJsonScript(updates)

	assert.NotContains(t, got, `"NuGet.Packaging/7.3.1": $newTarget`,
		"new target entry must not hardcode Trivy's requested version - transitive deps can force a higher one")
	assert.NotContains(t, got, `"NuGet.Packaging/7.3.1": $newLib`,
		"new library entry must not hardcode Trivy's requested version")
	assert.NotContains(t, got,
		`jq '(.targets[][].dependencies // {}) |= with_entries(if .key == "NuGet.Packaging" then .value = "7.3.1"`,
		"dependency version rewrite must not hardcode Trivy's requested version")
}

func TestBuildUpdateDepsJsonScript_EmptyUpdates(t *testing.T) {
	dnm := &dotnetManager{}
	got := dnm.buildUpdateDepsJsonScript(unversioned.LangUpdatePackages{})
	assert.Equal(t, `echo "No updates to apply to deps.json"`, got,
		"empty updates should produce a no-op script")
}

func TestDotnetManifestReadback(t *testing.T) {
	updates := unversioned.LangUpdatePackages{{Name: "Example", InstalledVersion: "1.0.0", FixedVersion: "1.1.0"}}
	for _, version := range []string{"", "1.0.0", "1.1.0-beta"} {
		require.Error(t, validateResolvedDotnetVersions(updates, map[string]string{"example": version}))
	}
	require.NoError(t, validateResolvedDotnetVersions(updates, map[string]string{"example": "1.2.0"}))
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq unavailable")
	}
	original := `{"targets":{"net":{"Example/1.0.0":{},"App/1":{"dependencies":{"Example":"1.0.0"}}}},"libraries":{"Example/1.0.0":{}}}`
	generated := `{"targets":{"net":{"Example/1.2.0":{}}},"libraries":{"Example/1.2.0":{}}}`
	for _, tc := range []struct {
		name, generated string
		valid           bool
	}{
		{"resolved", generated, true},
		{"wrong-library", strings.Replace(generated, `"libraries":{"Example/1.2.0"`, `"libraries":{"Example/1.3.0"`, 1), false},
		{"missing-target", strings.Replace(generated, `"Example/1.2.0":{}`, `"Example/1.2.0":null`, 1), false},
		{"unsatisfied", strings.Replace(generated, `"Example/1.2.0":{}`, `"Example/1.2.0":{"dependencies":{"Other":"3.0.0"}}`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			script := (&dotnetManager{}).buildUpdateDepsJsonScript(updates)
			script = strings.NewReplacer("/output/", "./", "/runtime-tmp/", "./", "/tmp/copa-resolved-keys", "./keys").Replace(script)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "original.deps.json"), []byte(original), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "patch.deps.json"), []byte(tc.generated), 0o600))
			cmd := exec.Command("sh", "-c", script) //nolint:gosec // exercise the generated manifest updater in a temporary directory
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			if !tc.valid {
				require.Error(t, err, string(output))
				return
			}
			require.NoError(t, err, string(output))
			data, err := os.ReadFile(filepath.Join(dir, ".copa-resolved-versions"))
			require.NoError(t, err)
			assert.Equal(t, "Example/1.2.0\n", string(data))
		})
	}
}

func TestDotnetRequiredRuntimeAssets(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq unavailable")
	}
	for _, rid := range []string{"linux-x64", "linux-arm64", "win-x64", "unix-x64"} {
		t.Run(rid, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"app", "output", "tmp"} {
				require.NoError(t, os.Mkdir(filepath.Join(dir, sub), 0o700))
			}
			write := func(name, data string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
			}
			write("tmp/app_dir", dir+"/app")
			write("tmp/deps_file_path", "")
			write("app/Demo.dll", "old")
			write("output/Demo.dll", "new")
			write("output/patch.deps.json", strings.ReplaceAll(`{"targets":{"net":{"Demo/1":{"runtime":{"lib/Demo.dll":{}},
 "runtimeTargets":{"runtimes/RID/native/new.so":{"rid":"RID","assetType":"native"}}}}}}`, "RID", rid))
			extract := buildDotnetExtractPlannedAssetsScript([]string{"Demo"})
			copyAssets := buildDotnetCopyDLLsScript([]string{"Demo"})
			script := extract + "\n" + strings.Replace(copyAssets, "dotnet --info", "echo RID: linux-x64", 1)
			script = strings.NewReplacer("/output", dir+"/output", "/tmp/", dir+"/tmp/").Replace(script)
			cmd := exec.Command("sh", "-c", script) //nolint:gosec // generated fixture script
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			if rid == "linux-x64" || rid == "unix-x64" {
				require.Error(t, err)
				require.Contains(t, string(out), "Required runtime asset")
			} else {
				require.NoError(t, err, string(out))
			}
		})
	}
}

func TestUnsupportedDotnetPathNeverTriggersDiscovery(t *testing.T) {
	state := llb.Scratch()
	for _, pkgPath := range []string{"/app-b/Foo.dll", "app-b/../app-a/App.deps.json", "/app/Bad\nName.deps.json"} {
		for _, ignore := range []bool{false, true} {
			manager := &dotnetManager{}
			updates := unversioned.LangUpdatePackages{{Name: "Foo", PkgPath: pkgPath, FixedVersion: "2.0.0"}}
			got, _, err := manager.upgradePackages(t.Context(), &state, updates, ignore)
			if ignore {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "unsupported .NET package path")
			}
			require.Same(t, &state, got)
			outcomes := manager.LastTargetOutcomes()
			require.Len(t, outcomes, 1)
			require.Equal(t, unversioned.TargetStatusFailed, outcomes[0].Status)
			require.Equal(t, pkgPath, outcomes[0].PkgPath)
		}
	}
}

func TestPathlessDotnetDiscovery(t *testing.T) {
	dir := t.TempDir()
	script := strings.NewReplacer("find / -path", "find . -path", "^/tmp/", "^/tmp/", "/tmp/", "./").Replace(dotnetFindDepsScript)
	for _, file := range []string{"", "App.deps.json", "Other.deps.json"} {
		if file != "" {
			require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte("{}"), 0o600))
		}
		cmd := exec.Command("sh", "-c", script, "discover", "") //nolint:gosec // generated fixture script
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if file == "App.deps.json" {
			require.NoError(t, err, string(out))
		} else {
			require.Error(t, err, string(out))
		}
	}
}

// An application has one version of a package, so two reported ones must not become one update.
func TestDotnetVersionsOfOneApplicationAreNotMerged(t *testing.T) {
	row := func(name, installed, fixed string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: name, Type: utils.DotNetPackages, InstalledVersion: installed, FixedVersion: fixed, PkgPath: "app/App.deps.json"}
	}
	dnm := &dotnetManager{}
	state := llb.Scratch()
	got, unpatched, err := dnm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{
		row("Lib", "1.2.3", "1.2.4"), row("lib", "2.0.0", "2.0.7"), row("Newer", "1.2.3", "1.2.4"), row("Newer", "2.0.0", ""),
	}}, false)
	require.NoError(t, err)
	assert.Same(t, &state, got)
	assert.ElementsMatch(t, []string{"Lib", "lib", "Newer"}, unpatched)
	require.Len(t, dnm.targetOutcomes, 3)
	for _, outcome := range dnm.targetOutcomes {
		assert.Equal(t, unversioned.TargetStatusSkipped, outcome.Status)
	}
}

func TestEquivalentFixesAreNotAmbiguous(t *testing.T) {
	row := func(installed, fixed string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: "lib", InstalledVersion: installed, FixedVersion: fixed}
	}
	target := func(u *unversioned.UpdatePackage) string { return u.Name }
	for _, tt := range []struct {
		lessThan  func(string, string) bool
		fixes     [2]string
		ambiguous bool
	}{
		{isLessThanDotnetVersion, [2]string{"1.2.4", "1.2.4.0"}, false},
		{isLessThanDotnetVersion, [2]string{"1.2.4", "1.2.4.1"}, true},
		{isLessThanDotnetVersion, [2]string{"1.2.3.4-alpha.1", "1.2.3.4"}, true},
		{isLessThanPythonVersion, [2]string{"1.2", "1.2.0"}, false},
		{isLessThanPythonVersion, [2]string{"1.2", ""}, true},
	} {
		distinct, ambiguous := splitAmbiguousUpdates(unversioned.LangUpdatePackages{row("1.0", tt.fixes[0]), row("1.1", tt.fixes[1])}, tt.lessThan, target)
		assert.Len(t, ambiguous, map[bool]int{true: 2}[tt.ambiguous], tt.fixes)
		assert.Len(t, distinct, map[bool]int{false: 2}[tt.ambiguous], tt.fixes)
	}
}

// The prerelease of a version with four parts does not have its fix.
func TestDotnetPrereleaseIsNotItsRelease(t *testing.T) {
	assert.True(t, isLessThanDotnetVersion("1.2.3.4-alpha.1", "1.2.3.4"))
	assert.False(t, isLessThanDotnetVersion("1.2.3.4", "1.2.3.4-alpha.1"))
	updates := unversioned.LangUpdatePackages{{Name: "Lib", InstalledVersion: "1.2.3.3", FixedVersion: "1.2.3.4"}}
	require.Error(t, validateResolvedDotnetVersions(updates, map[string]string{"lib": "1.2.3.4-alpha.1"}))
	require.NoError(t, validateResolvedDotnetVersions(updates, map[string]string{"lib": "1.2.3.4"}))
}

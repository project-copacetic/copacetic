package langmgr

import (
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiffPackageInventory_DetectsCollateralChangesAndDowngrades(t *testing.T) {
	pyCmp := VersionComparer{isValidPythonVersion, isLessThanPythonVersion}

	before := map[string]string{
		"requests": "2.31.0",
		"urllib3":  "2.0.7",
		"certifi":  "2024.2.2",
	}
	after := map[string]string{
		"requests": "2.31.1", // planned upgrade -> ok
		"urllib3":  "2.0.6",  // downgrade -> violation
		"idna":     "3.7",    // unexpected add -> violation
		// certifi removed -> violation
	}
	allowed := map[string]bool{"requests": true}

	violations := DiffPackageInventory(before, after, allowed, pyCmp, normalizePythonPackageName)
	require.Len(t, violations, 3)

	byName := map[string]InventoryViolation{}
	for _, v := range violations {
		byName[v.Name] = v
	}
	assert.Equal(t, ViolationUnexpectedRemove, byName["certifi"].Kind)
	assert.Equal(t, ViolationUnexpectedAdd, byName["idna"].Kind)
	assert.Equal(t, ViolationDowngrade, byName["urllib3"].Kind)
	assert.ErrorContains(t, FormatInventoryViolations("python", violations), "downgraded urllib3")
}

func TestDiffPackageInventory_AllowsPlannedUpgradesCleanly(t *testing.T) {
	goCmp := VersionComparer{isValidGoVersion, isLessThanGoVersion}
	before := map[string]string{
		"golang.org/x/net":  "v0.21.0",
		"golang.org/x/text": "v0.14.0",
	}
	after := map[string]string{
		"golang.org/x/net":  "v0.23.0",
		"golang.org/x/text": "v0.14.0",
	}
	allowed := map[string]bool{"golang.org/x/net": true}

	violations := DiffPackageInventory(before, after, allowed, goCmp, nil)
	assert.Empty(t, violations)
	assert.NoError(t, FormatInventoryViolations("go", violations))
}

func TestParseNativeInventories(t *testing.T) {
	pipInv, err := ParsePipFreezeInventory([]byte("Requests==2.32.3\npython_dotenv==1.0.1\n# comment\n"))
	require.NoError(t, err)
	assert.Equal(t, "2.32.3", pipInv["requests"])
	assert.Equal(t, "1.0.1", pipInv["python-dotenv"])

	_, err = ParsePipFreezeInventory([]byte("==1.0.0\n"))
	require.Error(t, err)

	goInv, err := ParseGoModInventory([]byte("module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/net v0.23.0\n"))
	require.NoError(t, err)
	assert.Equal(t, "v0.23.0", goInv["golang.org/x/net"])

	dotnetJSON := `{
		"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"},
		"targets": {
			".NETCoreApp,Version=v8.0": {
				"System.IdentityModel.Tokens.Jwt/7.1.2": {},
				"Microsoft.IdentityModel.Tokens/7.1.2": {},
				"Newtonsoft.Json/13.0.3": {}
			}
		}
	}`
	dnInv, err := ParseDotnetDepsInventory([]byte(dotnetJSON))
	require.NoError(t, err)
	assert.Equal(t, "7.1.2", dnInv["System.IdentityModel.Tokens.Jwt"])
	assert.Equal(t, "7.1.2", dnInv["Microsoft.IdentityModel.Tokens"])
	assert.Equal(t, "13.0.3", dnInv["Newtonsoft.Json"])
}

func TestExpandLockstepFamilies_DotnetIdentityModel(t *testing.T) {
	dnCmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	installed := map[string]string{
		"System.IdentityModel.Tokens.Jwt": "7.0.3",
		"Microsoft.IdentityModel.Tokens":  "7.0.3",
		"Microsoft.IdentityModel.Logging": "7.0.3",
		"Microsoft.Extensions.Logging":    "8.0.0", // unrelated prefix — must NOT be touched
	}
	updates := unversioned.LangUpdatePackages{
		{
			Name:             "System.IdentityModel.Tokens.Jwt",
			InstalledVersion: "7.0.3",
			FixedVersion:     "7.1.2",
			Type:             utils.DotNetPackages,
			PkgPath:          "app/MyApp.deps.json",
		},
	}

	res, err := ExpandLockstepFamilies(utils.DotNetPackages, updates, installed, nil, dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Logging", "Microsoft.IdentityModel.Tokens"}, res.AddedSiblings)
	assert.Len(t, res.ExpandedUpdates, 3)

	// Conflicting target versions within the same family must be rejected.
	conflict := unversioned.LangUpdatePackages{
		{Name: "System.IdentityModel.Tokens.Jwt", InstalledVersion: "7.0.3", FixedVersion: "7.1.2", Type: utils.DotNetPackages},
		{Name: "Microsoft.IdentityModel.Tokens", InstalledVersion: "7.0.3", FixedVersion: "7.4.0", Type: utils.DotNetPackages},
	}
	_, err = ExpandLockstepFamilies(utils.DotNetPackages, conflict, installed, nil, dnCmp, utils.PatchTypeMinor)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflicting target versions")

	// Refuses to downgrade a sibling already at a newer version.
	newerSibling := map[string]string{
		"System.IdentityModel.Tokens.Jwt": "7.0.3",
		"Microsoft.IdentityModel.Tokens":  "7.4.0",
	}
	_, err = ExpandLockstepFamilies(utils.DotNetPackages, updates, newerSibling, nil, dnCmp, utils.PatchTypeMinor)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to downgrade sibling")

	// Does NOT pull a sibling on a different major version line (e.g., ADAL 5.2.9 -> 7.1.2).
	differentMajor := map[string]string{
		"System.IdentityModel.Tokens.Jwt":                 "7.0.3",
		"Microsoft.IdentityModel.Tokens":                  "7.0.3",
		"Microsoft.IdentityModel.Clients.ActiveDirectory": "5.2.9",
	}
	res, err = ExpandLockstepFamilies(utils.DotNetPackages, updates, differentMajor, nil, dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Tokens"}, res.AddedSiblings)

	// Respects excluded/skipped siblings (FixedVersion == "") and does not re-add them.
	withExcluded := unversioned.LangUpdatePackages{
		{Name: "System.IdentityModel.Tokens.Jwt", InstalledVersion: "7.0.3", FixedVersion: "7.1.2", Type: utils.DotNetPackages},
		{Name: "Microsoft.IdentityModel.Logging", InstalledVersion: "7.0.3", FixedVersion: "", Type: utils.DotNetPackages},
	}
	res, err = ExpandLockstepFamilies(utils.DotNetPackages, withExcluded, installed, nil, dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Tokens"}, res.AddedSiblings)

	// Production path: GetUniqueLatestUpdates strips FixedVersion == "" rows,
	// so collectExcludedDotnetNamesByDepsPath must preserve exclusions per
	// deps.json and prevent ExpandLockstepFamilies from re-adding them.
	rawDotnetUpdates := unversioned.LangUpdatePackages{
		{Name: "System.IdentityModel.Tokens.Jwt", InstalledVersion: "7.0.3", FixedVersion: "7.1.2", Type: utils.DotNetPackages, PkgPath: "app/MyApp.deps.json"},
		{Name: "Microsoft.IdentityModel.Logging", InstalledVersion: "7.0.3", FixedVersion: "", Type: utils.DotNetPackages, PkgPath: "app/MyApp.deps.json"},
	}
	excludedByDeps := collectExcludedDotnetNamesByDepsPath(rawDotnetUpdates)
	uniqueUpdates, err := GetUniqueLatestUpdates(rawDotnetUpdates, dnCmp, false)
	require.NoError(t, err)
	require.Len(t, uniqueUpdates, 1, "GetUniqueLatestUpdates drops empty-FixedVersion rows")
	res, err = ExpandLockstepFamilies(utils.DotNetPackages, uniqueUpdates, installed, excludedByDeps["/app/MyApp.deps.json"], dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Tokens"}, res.AddedSiblings, "excluded sibling must stay excluded after GetUniqueLatestUpdates")

	// Separate major lines updated together in the same prefix family must not conflict.
	multiMajorUpdates := unversioned.LangUpdatePackages{
		{Name: "Microsoft.IdentityModel.Clients.ActiveDirectory", InstalledVersion: "5.2.8", FixedVersion: "5.2.9", Type: utils.DotNetPackages},
		{Name: "System.IdentityModel.Tokens.Jwt", InstalledVersion: "7.0.3", FixedVersion: "7.1.2", Type: utils.DotNetPackages},
	}
	res, err = ExpandLockstepFamilies(utils.DotNetPackages, multiMajorUpdates, differentMajor, nil, dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Tokens"}, res.AddedSiblings)

	// Same-major ADAL (5.2.9) must NEVER be lockstep-coupled with IdentityModel 5.x
	// (e.g. Microsoft.IdentityModel.Tokens 5.6.0 -> 5.7.0; ADAL ends at 5.3.0).
	sameMajorADAL := map[string]string{
		"Microsoft.IdentityModel.Tokens":                  "5.6.0",
		"Microsoft.IdentityModel.Logging":                 "5.6.0",
		"Microsoft.IdentityModel.Clients.ActiveDirectory": "5.2.9",
	}
	sameMajorUpdates := unversioned.LangUpdatePackages{
		{Name: "Microsoft.IdentityModel.Tokens", InstalledVersion: "5.6.0", FixedVersion: "5.7.0", Type: utils.DotNetPackages},
	}
	res, err = ExpandLockstepFamilies(utils.DotNetPackages, sameMajorUpdates, sameMajorADAL, nil, dnCmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	assert.Equal(t, []string{"Microsoft.IdentityModel.Logging"}, res.AddedSiblings, "ADAL must be excluded from lockstep expansion even on the same major line")

	// Single-file/AOT excluded rows must NOT leak into the global "" exclusion bucket
	// and suppress siblings in another app's *.deps.json, whereas genuinely pathless
	// exclusions still apply globally.
	mixedExclusions := unversioned.LangUpdatePackages{
		{Name: "Microsoft.IdentityModel.Logging", InstalledVersion: "7.0.3", FixedVersion: "", Type: utils.DotNetPackages, PkgPath: "app/MySingleFileApp"},
		{Name: "Microsoft.IdentityModel.Tokens", InstalledVersion: "7.0.3", FixedVersion: "", Type: utils.DotNetPackages, PkgPath: ""},
	}
	excl := collectExcludedDotnetNamesByDepsPath(mixedExclusions)
	assert.False(t, excl[""]["microsoft.identitymodel.logging"], "non-deps.json artifact must not leak into global exclusions")
	assert.True(t, excl[""]["microsoft.identitymodel.tokens"], "genuinely pathless exclusion must remain in global bucket")
}

func TestIdentityModelMajorUpgrade(t *testing.T) {
	const (
		jwt     = "System.IdentityModel.Tokens.Jwt"
		tokens  = "Microsoft.IdentityModel.Tokens"
		logging = "Microsoft.IdentityModel.Logging"
	)
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	installed := map[string]string{
		jwt:                                 "7.7.1",
		tokens:                              "7.7.1",
		logging:                             "7.6.0",
		"Microsoft.IdentityModel.Protocols": "6.1.0",
	}
	rows := unversioned.LangUpdatePackages{{Type: utils.DotNetPackages, Name: jwt, InstalledVersion: "7.7.1", FixedVersion: "8.0.2", PkgPath: "app/Probe.deps.json"}}
	plan, err := ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Equal(t, []string{logging, tokens}, plan.AddedSiblings)
	for _, sibling := range plan.ExpandedUpdates[1:] {
		require.Equal(t, installed[sibling.Name], sibling.InstalledVersion)
		require.Equal(t, rows[0].FixedVersion, sibling.FixedVersion)
		require.Equal(t, rows[0].PkgPath, sibling.PkgPath)
	}
	observed := map[string]string{"system.identitymodel.tokens.jwt": "8.0.2", "microsoft.identitymodel.logging": "8.0.2", "microsoft.identitymodel.tokens": "8.0.2"}
	require.NoError(t, validateResolvedDotnetVersions(plan, installed, observed, utils.PatchTypeMajor))
	observed["microsoft.identitymodel.logging"] = "8.0.3"
	require.ErrorContains(t, validateResolvedDotnetVersions(plan, installed, observed, utils.PatchTypeMajor), "conflicting target versions")

	for _, level := range []string{"", utils.PatchTypePatch, utils.PatchTypeMinor} {
		_, err = ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, level)
		require.ErrorContains(t, err, "exceeds the library patch level")
	}
	plan, err = ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, map[string]bool{logging: true}, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Equal(t, []string{tokens}, plan.AddedSiblings)

	// Prefer the active manifest over a stale report, even if the casing differs.
	rows[0].Name = "system.identitymodel.tokens.jwt"
	rows[0].InstalledVersion = "6.1.0"
	plan, err = ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Equal(t, []string{logging, tokens}, plan.AddedSiblings)
	// Both splitting an installed line and converging on conflicting 8.x pins are invalid.
	for _, other := range []unversioned.UpdatePackage{
		{Name: tokens, InstalledVersion: "7.7.1", FixedVersion: "7.7.2"},
		{Name: "Microsoft.IdentityModel.Protocols", InstalledVersion: "6.1.0", FixedVersion: "8.0.3"},
	} {
		_, err = ExpandLockstepFamilies(utils.DotNetPackages, append(rows, other), installed, nil, cmp, utils.PatchTypeMajor)
		require.ErrorContains(t, err, "conflicting target versions")
	}
}

func TestIdentityModelDestinationMajor(t *testing.T) {
	const jwt = "System.IdentityModel.Tokens.Jwt"
	const tokens = "Microsoft.IdentityModel.Tokens"
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	rows := unversioned.LangUpdatePackages{{Name: jwt, InstalledVersion: "7.7.1", FixedVersion: "8.0.2"}}
	installed := map[string]string{jwt: "7.7.1", tokens: "8.0.3"}
	_, err := ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, utils.PatchTypeMajor)
	require.ErrorContains(t, err, "refusing to downgrade sibling")

	installed[tokens] = "8.0.1"
	plan, err := ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Equal(t, []string{tokens}, plan.AddedSiblings)
	plan, err = ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, map[string]bool{tokens: true}, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Empty(t, plan.AddedSiblings)

	// A sibling aligned at planning time may fall behind during restore.
	installed[tokens] = "8.0.2"
	plan, err = ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, cmp, utils.PatchTypeMajor)
	require.NoError(t, err)
	require.Empty(t, plan.AddedSiblings)
	observed := map[string]string{"system.identitymodel.tokens.jwt": "8.0.3"}
	require.ErrorContains(t, validateResolvedDotnetVersions(plan, installed, observed, utils.PatchTypeMajor), "unaligned siblings")
}

func TestDotnetReadbackPreservesManifestExclusions(t *testing.T) {
	const jwt = "System.IdentityModel.Tokens.Jwt"
	const protocols = "Microsoft.IdentityModel.Protocols"
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	excluded := collectExcludedDotnetNamesByDepsPath(unversioned.LangUpdatePackages{
		{Type: utils.DotNetPackages, Name: protocols, PkgPath: "app/One.deps.json"},
	})
	installed := map[string]string{jwt: "8.0.1", protocols: "8.0.3"}
	row := unversioned.UpdatePackage{Type: utils.DotNetPackages, Name: jwt, InstalledVersion: "8.0.1", FixedVersion: "8.0.2", PkgPath: "/app/One.deps.json"}
	plan, err := ExpandLockstepFamilies(utils.DotNetPackages, unversioned.LangUpdatePackages{row}, installed, excluded[row.PkgPath], cmp, utils.PatchTypePatch)
	require.NoError(t, err)
	require.Empty(t, plan.AddedSiblings)
	observed := map[string]string{"system.identitymodel.tokens.jwt": "8.0.2"}
	require.NoError(t, validateResolvedDotnetVersions(plan, installed, observed, utils.PatchTypePatch))

	// The exclusion applies only to One. Two must still reject the downgrade.
	row.PkgPath = "/app/Two.deps.json"
	_, err = ExpandLockstepFamilies(utils.DotNetPackages, unversioned.LangUpdatePackages{row}, installed, excluded[row.PkgPath], cmp, utils.PatchTypePatch)
	require.ErrorContains(t, err, "refusing to downgrade sibling")
}

func TestLockstepHonorsSiblingPatchLevel(t *testing.T) {
	updates := unversioned.LangUpdatePackages{{Name: "System.IdentityModel.Tokens.Jwt", InstalledVersion: "7.4.0", FixedVersion: "7.4.1"}}
	inventory := map[string]string{"Microsoft.IdentityModel.Tokens": "7.1.0"}
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	_, err := ExpandLockstepFamilies(utils.DotNetPackages, updates, inventory, nil, cmp, utils.PatchTypePatch)
	require.ErrorContains(t, err, "exceeds the library patch level")
	plan, err := ExpandLockstepFamilies(utils.DotNetPackages, updates, inventory, nil, cmp, utils.PatchTypeMinor)
	require.NoError(t, err)
	require.Len(t, plan.ExpandedUpdates, 2)
}

func TestPythonInventoryAcrossInstallers(t *testing.T) {
	specs := []string{"my_pkg==1.0.1"}
	original := []byte("my-pkg==1.0.0\nother==2.0.0\n")
	require.NoError(t, verifyPythonInventory(original, []byte("my-pkg==1.0.1\nother==2.0.0\n"), specs))
	for _, bad := range []string{"my-pkg==1.0.1", "my-pkg==1.0.1\nother==1.0.0", "broken", "my-pkg==1.0.1\nother==2.0.0\nextra==1.0"} {
		require.Error(t, verifyPythonInventory(original, []byte(bad), specs))
	}
}

func TestLockstepNuGetVersionIdentity(t *testing.T) {
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	for _, tc := range []struct {
		left, right string
		equivalent  bool
	}{
		{"7.1.2", "7.1.2.0", true},
		{"7.1.2+build.1", "07.01.002+build.2", true},
		{"7.1.2-preview.1", "7.1.2.0-PREVIEW.1", true},
		{"7.1.2", "7.1.2.1", false},
		{"7.1.2", "7.1.2.0-preview.1", false},
		{"7.1.2-preview.1", "7.1.2-preview.2", false},
	} {
		t.Run(tc.left+" vs "+tc.right, func(t *testing.T) {
			rows := unversioned.LangUpdatePackages{
				{Name: "Microsoft.IdentityModel.Tokens", Type: utils.DotNetPackages, FixedVersion: tc.left},
				{Name: "Microsoft.IdentityModel.Logging", Type: utils.DotNetPackages, FixedVersion: tc.right},
			}
			plan, err := ExpandLockstepFamilies(utils.DotNetPackages, rows, nil, nil, cmp, utils.PatchTypePatch)
			if !tc.equivalent {
				require.ErrorContains(t, err, "conflicting target versions")
				return
			}
			require.NoError(t, err)
			require.Equal(t, rows, plan.ExpandedUpdates)
			inventory := map[string]string{rows[1].Name: tc.right}
			plan, err = ExpandLockstepFamilies(utils.DotNetPackages, rows[:1], inventory, nil, cmp, utils.PatchTypePatch)
			require.NoError(t, err)
			require.Empty(t, plan.AddedSiblings, "equivalent installed sibling must remain untouched")
		})
	}
}

func TestDotnetLockstepReadback(t *testing.T) {
	const jwt = "System.IdentityModel.Tokens.Jwt"
	const tokens = "Microsoft.IdentityModel.Tokens"
	rows := unversioned.LangUpdatePackages{{Type: utils.DotNetPackages, Name: jwt, InstalledVersion: "7.1.0", FixedVersion: "7.1.1"}}
	for _, tc := range []struct {
		name, installedSibling, jwtVersion, tokensVersion, level string
		ok                                                       bool
	}{
		{"aligned higher patch", "7.1.0", "7.1.2", "7.1.2.0", "patch", true},
		{"split after restore", "7.1.0", "7.1.1", "7.1.2", "patch", false},
		{"aligned but above cap", "7.1.0", "7.2.0", "7.2.0", "patch", false},
		{"aligned within minor policy", "7.1.0", "7.2.0", "7.2.0", "minor", true},
		{"previously aligned sibling left behind", "7.1.1", "7.1.2", "", "patch", false},
		{"sibling already aligned", "7.1.1", "7.1.1", "", "patch", true},
		{"plugin implicit sibling cap", "7.1.0", "7.2.0", "7.2.0", "", false},
		{"sibling restored on another major", "7.1.0", "7.1.1", "8.0.0", "major", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installed := map[string]string{jwt: "7.1.0", tokens: tc.installedSibling}
			plan, err := ExpandLockstepFamilies(utils.DotNetPackages, rows, installed, nil, VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}, tc.level)
			require.NoError(t, err)
			observed := map[string]string{"system.identitymodel.tokens.jwt": tc.jwtVersion}
			if tc.tokensVersion != "" {
				observed["microsoft.identitymodel.tokens"] = tc.tokensVersion
			}
			err = validateResolvedDotnetVersions(plan, installed, observed, tc.level)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

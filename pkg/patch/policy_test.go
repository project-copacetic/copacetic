package patch

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/types/v1alpha2"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildPatchPlan_EmitsPlannedSkippedAndBehaviorWarnings(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:             "any-http-lib",
				InstalledVersion: "1.0.0",
				FixedVersion:     "1.0.1",
				VulnerabilityID:  "CVE-2026-1001",
				AdvisoryTitle:    "Cookie header not stripped on cross-origin redirects",
				AdvisoryURL:      "https://avd.aquasec.com/nvd/cve-2026-1001",
				Type:             utils.PythonPackages,
				Class:            utils.LangPackages,
				CweIDs:           []string{"CWE-200"},
			},
			{
				Name:             "python-multipart",
				InstalledVersion: "0.0.12",
				FixedVersion:     "",
				VulnerabilityID:  "CVE-2024-53981",
				Type:             utils.PythonPackages,
				Class:            utils.LangPackages,
			},
			{
				Name:             "serde",
				InstalledVersion: "1.0.0",
				FixedVersion:     "1.0.1",
				VulnerabilityID:  "CVE-2026-0001",
				Type:             "cargo", // unsupported -> must be skipped
				Class:            utils.LangPackages,
			},
		},
	}

	plan := BuildPatchPlan("example.io/app:1.0", "linux/amd64", manifest, "")
	var buf bytes.Buffer
	require.NoError(t, WritePatchPlan(&buf, plan))

	var decoded PatchPlan
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	require.Len(t, decoded.Entries, 3)

	assert.Equal(t, "serde", decoded.Entries[0].Name)
	assert.Equal(t, "skipped", decoded.Entries[0].Status)
	assert.Equal(t, "", decoded.Entries[0].TargetVersion)

	assert.Equal(t, "any-http-lib", decoded.Entries[1].Name)
	assert.Equal(t, "planned", decoded.Entries[1].Status)
	assert.Equal(t, "1.0.1", decoded.Entries[1].TargetVersion)
	require.Len(t, decoded.Entries[1].BehaviorWarnings, 1)
	assert.Equal(t, "advisory_summary", decoded.Entries[1].BehaviorWarnings[0].Evidence)
	assert.Equal(t, "CVE-2026-1001", decoded.Entries[1].BehaviorWarnings[0].AdvisoryID)
	assert.Contains(t, decoded.Entries[1].BehaviorWarnings[0].Summary, "Cookie header")
	assert.NotEmpty(t, decoded.Entries[1].BehaviorWarnings[0].RolloutHint)

	assert.Equal(t, "python-multipart", decoded.Entries[2].Name)
	assert.Equal(t, "skipped", decoded.Entries[2].Status)

	// Verify human-readable TUI renderer includes package, transition, and warning text.
	rendered := tui.RenderDryRunPlan(tui.DryRunPlanView{
		Image:    plan.Image,
		Platform: plan.Platform,
		Entries:  toTUIDryRunEntries(plan.Entries),
	})
	assert.Contains(t, rendered, "any-http-lib")
	assert.Contains(t, rendered, "Cookie header not stripped")
	assert.Contains(t, rendered, "python-multipart")
}

func TestEvaluateBehaviorWarnings_ArbitraryPackageAdvisoryAndCWEFallback(t *testing.T) {
	// Advisory title + URL + CWE rollout hint works for any arbitrary package.
	warnings := EvaluateBehaviorWarnings("1.0.0", "1.0.1", []AdvisoryContext{
		{
			ID:         "CVE-2026-9999",
			Title:      "Stricter HTTP chunked-encoding parser rejects malformed trailers",
			PrimaryURL: "https://example.org/advisories/CVE-2026-9999",
			CweIDs:     []string{"CWE-444"},
		},
	})
	require.Len(t, warnings, 1)
	assert.Equal(t, "advisory_summary", warnings[0].Evidence)
	assert.Equal(t, "CVE-2026-9999", warnings[0].AdvisoryID)
	assert.Contains(t, warnings[0].RolloutHint, "400 Bad Request")
	assert.Equal(t, "https://example.org/advisories/CVE-2026-9999", warnings[0].UpstreamReference)

	// When the scanner omits Title, falls back to CWE-class hints.
	cweWarnings := EvaluateBehaviorWarnings("1.0.0", "1.0.1", []AdvisoryContext{
		{ID: "CVE-2026-8888", CweIDs: []string{"CWE-444", "CWE-601"}},
	})
	require.Len(t, cweWarnings, 2)
	assert.Equal(t, "cwe_class_hint", cweWarnings[0].Evidence)
	assert.Equal(t, "CWE-444", cweWarnings[0].CWE)
	assert.Equal(t, "CWE-601", cweWarnings[1].CWE)

	// Per-advisory fallback: a titled advisory must not suppress an untitled advisory's CWE hint.
	mixedWarnings := EvaluateBehaviorWarnings("1.0.0", "1.0.1", []AdvisoryContext{
		{ID: "CVE-2026-1111", Title: "HTTP smuggling fix", CweIDs: []string{"CWE-444"}},
		{ID: "CVE-2026-2222", CweIDs: []string{"CWE-347"}},
	})
	require.Len(t, mixedWarnings, 2)
	assert.Equal(t, "advisory_summary", mixedWarnings[0].Evidence)
	assert.Equal(t, "cwe_class_hint", mixedWarnings[1].Evidence)
	assert.Equal(t, "CWE-347", mixedWarnings[1].CWE)

	// Distinct CVEs sharing the same title retain both warnings (distinct hints/references),
	// while duplicate rows for the same CVE+title still deduplicate.
	sharedTitle := EvaluateBehaviorWarnings("1.0.0", "1.0.1", []AdvisoryContext{
		{ID: "CVE-2026-3001", Title: "Improper verification", PrimaryURL: "https://example.org/3001", CweIDs: []string{"CWE-444"}},
		{ID: "CVE-2026-3001", Title: "Improper verification", PrimaryURL: "https://example.org/3001", CweIDs: []string{"CWE-444"}},
		{ID: "CVE-2026-3002", Title: "Improper verification", PrimaryURL: "https://example.org/3002", CweIDs: []string{"CWE-347"}},
	})
	require.Len(t, sharedTitle, 2)
	assert.Equal(t, "CVE-2026-3001", sharedTitle[0].AdvisoryID)
	assert.Contains(t, sharedTitle[0].RolloutHint, "400 Bad Request")
	assert.Equal(t, "CVE-2026-3002", sharedTitle[1].AdvisoryID)
	assert.Contains(t, sharedTitle[1].RolloutHint, "token verification")
}

func TestBuildPatchPlan_StdlibAndEmptyType(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{Name: "stdlib", Type: utils.GoBinary, PkgPath: "bin/app", Class: utils.LangPackages, InstalledVersion: "1.21.5", FixedVersion: "1.21.13", VulnerabilityID: "CVE-2024-0001"},
			{Name: "mystery", Type: "", Class: utils.LangPackages, InstalledVersion: "1.0.0", FixedVersion: "1.0.1", VulnerabilityID: "CVE-2024-0002"},
		},
	}

	planDefault := BuildPatchPlan("img:1", "linux/amd64", manifest, "")
	require.Len(t, planDefault.Entries, 2)
	for _, e := range planDefault.Entries {
		assert.Equal(t, "skipped", e.Status, "entry %s should be skipped by default", e.Name)
		assert.Empty(t, e.TargetVersion)
	}

	planWithToolchain := BuildPatchPlan("img:1", "linux/amd64", manifest, "patch")
	require.Len(t, planWithToolchain.Entries, 2)
	for _, e := range planWithToolchain.Entries {
		if e.Name == "stdlib" {
			assert.Equal(t, "planned", e.Status)
			assert.Equal(t, "1.21.13", e.TargetVersion)
		} else {
			assert.Equal(t, "skipped", e.Status)
		}
	}
}

func TestBuildPatchPlan_SkipsIneligibleDotnetPaths(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:             "Newtonsoft.Json",
				Type:             utils.DotNetPackages,
				Class:            utils.LangPackages,
				PkgPath:          "app/MySingleFileApp",
				InstalledVersion: "12.0.1",
				FixedVersion:     "13.0.1",
				VulnerabilityID:  "CVE-2024-21907",
				AdvisoryTitle:    "Improper Handling of Exceptional Conditions",
				CweIDs:           []string{"CWE-20"},
			},
			{
				Name:             "System.Text.Json",
				Type:             utils.DotNetPackages,
				Class:            utils.LangPackages,
				PkgPath:          "usr/share/dotnet/sdk/8.0.100/dotnet.deps.json",
				InstalledVersion: "8.0.0",
				FixedVersion:     "8.0.5",
				VulnerabilityID:  "CVE-2024-43485",
			},
			{
				Name:             "System.Text.Json",
				Type:             utils.DotNetPackages,
				Class:            utils.LangPackages,
				PkgPath:          "app/MyApp.deps.json",
				InstalledVersion: "8.0.0",
				FixedVersion:     "8.0.5",
				VulnerabilityID:  "CVE-2024-43485",
			},
			{
				Name:             "Microsoft.IdentityModel.Tokens",
				Type:             utils.DotNetPackages,
				Class:            utils.LangPackages,
				PkgPath:          "",
				InstalledVersion: "7.0.3",
				FixedVersion:     "7.1.2",
				VulnerabilityID:  "CVE-2024-21319",
			},
		},
	}

	plan := BuildPatchPlan("img:1", "linux/amd64", manifest, "")
	require.Len(t, plan.Entries, 4)
	statusByPath := make(map[string]PatchPlanEntry)
	for _, e := range plan.Entries {
		statusByPath[e.PkgPath] = e
	}
	assert.Equal(t, "skipped", statusByPath["app/MySingleFileApp"].Status)
	assert.Empty(t, statusByPath["app/MySingleFileApp"].TargetVersion)
	assert.Empty(t, statusByPath["app/MySingleFileApp"].BehaviorWarnings)

	assert.Equal(t, "skipped", statusByPath["usr/share/dotnet/sdk/8.0.100/dotnet.deps.json"].Status)
	assert.Empty(t, statusByPath["usr/share/dotnet/sdk/8.0.100/dotnet.deps.json"].TargetVersion)

	assert.Equal(t, "planned", statusByPath["app/MyApp.deps.json"].Status)
	assert.Equal(t, "8.0.5", statusByPath["app/MyApp.deps.json"].TargetVersion)

	assert.Equal(t, "planned", statusByPath[""].Status)
	assert.Equal(t, "7.1.2", statusByPath[""].TargetVersion)
}

func TestPreviewSkipsIneligiblePathsWithoutWarnings(t *testing.T) {
	for _, tc := range []struct{ kind, path, status string }{
		{utils.GoBinary, "", "skipped"},
		{utils.GoBinary, "bin/../app", "skipped"},
		{utils.GoBinary, "bin/app", "planned"},
		{utils.NodePackages, "app/package.json", "skipped"},
		{utils.NodePackages, "app/node_modules/other/dist/compiled/demo/package.json", "skipped"},
		{utils.NodePackages, "app/node_modules/demo/package.json", "planned"},
		{utils.NodePackages, "", "skipped"},
		{utils.PythonPackages, "site-packages/setuptools/_vendor/demo-1.0.0.dist-info/METADATA", "skipped"},
		{utils.PythonPackages, "site-packages/demo-1.0.0.dist-info/METADATA", "planned"},
	} {
		manifest := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{{
			Type: tc.kind, Name: "demo", PkgPath: tc.path,
			InstalledVersion: "1.0.0", FixedVersion: "1.0.1", AdvisoryTitle: "Test change",
		}}}
		entry := BuildPatchPlan("", "", manifest, "").Entries[0]
		require.Equal(t, tc.status, entry.Status, tc.path)
		if tc.status == "skipped" {
			assert.Empty(t, entry.TargetVersion)
			assert.Empty(t, entry.BehaviorWarnings)
		} else {
			assert.NotEmpty(t, entry.BehaviorWarnings)
		}
	}
}

func TestPreviewSkipsNonNewerGoTargets(t *testing.T) {
	for _, kind := range []string{utils.GoModules, utils.GoBinary} {
		for _, tc := range []struct{ fixed, status string }{
			{"v1.2.2", "skipped"},
			{"1.2.3", "skipped"},
			{"v1.2.4", "planned"},
		} {
			t.Run(kind+"/"+tc.fixed, func(t *testing.T) {
				// A scanner plugin can supply a single pin without a patch-level policy.
				manifest := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{{
					Name: "example.org/demo", Type: kind, PkgPath: "bin/app",
					InstalledVersion: "v1.2.3", FixedVersion: tc.fixed, AdvisoryTitle: "behavior change",
				}}}
				entry := BuildPatchPlan("", "", manifest, "").Entries[0]
				require.Equal(t, tc.status, entry.Status)
				if tc.status == "skipped" {
					assert.Empty(t, entry.TargetVersion)
					assert.Empty(t, entry.BehaviorWarnings)
				} else {
					assert.Equal(t, tc.fixed, entry.TargetVersion)
					assert.NotEmpty(t, entry.BehaviorWarnings)
				}
			})
		}
	}
}

func TestUntitledPluginWarningsKeepAdvisoryContext(t *testing.T) {
	const input = `{"apiVersion":"v1alpha2","langupdates":[
 {"type":"python-pkg","name":"demo","installedVersion":"1.0.0","fixedVersion":"1.0.1","vulnerabilityID":"TEST-B","primaryURL":"https://example.org/b","cweIDs":["CWE-347"]},
 {"type":"python-pkg","name":"demo","installedVersion":"1.0.0","fixedVersion":"1.0.1","vulnerabilityID":"TEST-A","cweIDs":["cwe-347"]},
 {"type":"python-pkg","name":"demo","installedVersion":"1.0.0","fixedVersion":"1.0.1","vulnerabilityID":"TEST-A","primaryURL":"https://example.org/a","cweIDs":["CWE-347","CWE-347"]}
 ]}`
	manifest, err := v1alpha2.ConvertV1alpha2UpdateManifestToUnversionedUpdateManifest([]byte(input))
	require.NoError(t, err)
	plan := BuildPatchPlan("", "", manifest, "")
	var buf bytes.Buffer
	require.NoError(t, WritePatchPlan(&buf, plan))
	var decoded PatchPlan
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	require.Len(t, decoded.Entries, 1)
	warnings := decoded.Entries[0].BehaviorWarnings
	require.Len(t, warnings, 2)
	rendered := tui.RenderBehaviorWarningsBlock(toTUIDryRunEntries(plan.Entries))
	for i, id := range []string{"TEST-A", "TEST-B"} {
		ref := []string{"https://example.org/a", "https://example.org/b"}[i]
		assert.Equal(t, id, warnings[i].AdvisoryID)
		assert.Equal(t, "CWE-347", warnings[i].CWE)
		assert.Equal(t, ref, warnings[i].UpstreamReference)
		assert.Contains(t, rendered, id)
		assert.Contains(t, rendered, ref)
	}
}

func TestTitledPluginWarningsMergeDuplicateMetadata(t *testing.T) {
	const base = `"type":"python-pkg","name":"demo","installedVersion":"1.0.0","fixedVersion":"1.0.1","vulnerabilityID":"TEST-1","title":"Check signature"`
	const sparse = `{` + base + `}`
	const enriched = `{` + base + `,"primaryURL":"https://example.org/test-1","cweIDs":["CWE-347"]}`
	const linkOnly = `{` + base + `,"primaryURL":"https://example.org/test-1"}`
	const hintOnly = `{` + base + `,"cweIDs":["cwe-347"]}`
	for _, tc := range []struct{ name, rows string }{
		{"sparse first", sparse + "," + enriched},
		{"enriched first", enriched + "," + sparse},
		{"link first", linkOnly + "," + hintOnly},
		{"hint first", hintOnly + "," + linkOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := `{"apiVersion":"v1alpha2","langupdates":[` + tc.rows + `]}`
			manifest, err := v1alpha2.ConvertV1alpha2UpdateManifestToUnversionedUpdateManifest([]byte(input))
			require.NoError(t, err)
			plan := BuildPatchPlan("", "", manifest, "")
			require.Len(t, plan.Entries, 1)
			warnings := plan.Entries[0].BehaviorWarnings
			require.Len(t, warnings, 1)
			assert.Equal(t, "TEST-1", warnings[0].AdvisoryID)
			assert.Equal(t, "Check signature", warnings[0].Summary)
			assert.Equal(t, "https://example.org/test-1", warnings[0].UpstreamReference)
			assert.Contains(t, warnings[0].RolloutHint, "token verification")
			assert.Empty(t, warnings[0].CWE)
		})
	}
}

package patch

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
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

	plan := BuildPatchPlan("example.io/app:1.0", "linux/amd64", manifest)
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
}

func TestBuildPatchPlanWithOptions_StdlibAndEmptyType(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{Name: "stdlib", Type: utils.GoBinary, Class: utils.LangPackages, InstalledVersion: "1.21.5", FixedVersion: "1.21.13", VulnerabilityID: "CVE-2024-0001"},
			{Name: "mystery", Type: "", Class: utils.LangPackages, InstalledVersion: "1.0.0", FixedVersion: "1.0.1", VulnerabilityID: "CVE-2024-0002"},
		},
	}

	planDefault := BuildPatchPlanWithOptions("img:1", "linux/amd64", manifest, "")
	require.Len(t, planDefault.Entries, 2)
	for _, e := range planDefault.Entries {
		assert.Equal(t, "skipped", e.Status, "entry %s should be skipped by default", e.Name)
		assert.Empty(t, e.TargetVersion)
	}

	planWithToolchain := BuildPatchPlanWithOptions("img:1", "linux/amd64", manifest, "patch")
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

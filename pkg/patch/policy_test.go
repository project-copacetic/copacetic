package patch

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildPatchPlan_EmitsPlannedSkippedAndBehaviorWarnings(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:             "urllib3",
				InstalledVersion: "1.26.16",
				FixedVersion:     "1.26.19",
				VulnerabilityID:  "CVE-2023-43804",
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

	assert.Equal(t, "python-multipart", decoded.Entries[1].Name)
	assert.Equal(t, "skipped", decoded.Entries[1].Status)

	assert.Equal(t, "urllib3", decoded.Entries[2].Name)
	assert.Equal(t, "planned", decoded.Entries[2].Status)
	assert.Equal(t, "1.26.19", decoded.Entries[2].TargetVersion)
	require.Len(t, decoded.Entries[2].BehaviorWarnings, 2)
	assert.Equal(t, "1.26.17", decoded.Entries[2].BehaviorWarnings[0].BoundaryVersion)
}

func TestEvaluateBehaviorWarnings_CuratedBoundaryAndCWEFallback(t *testing.T) {
	// Crossing urllib3 1.26.16 -> 1.26.19 must surface both 1.26.17 (Cookie) and 1.26.18 (303 body) notes.
	warnings := EvaluateBehaviorWarnings(utils.PythonPackages, "urllib3", "1.26.16", "1.26.19", []string{"CWE-200"})
	require.Len(t, warnings, 2)
	assert.Equal(t, "documented_library_change", warnings[0].Evidence)
	assert.Equal(t, "1.26.17", warnings[0].BoundaryVersion)
	assert.Contains(t, warnings[0].Summary, "Cookie")
	assert.Equal(t, "1.26.18", warnings[1].BoundaryVersion)
	assert.Contains(t, warnings[1].Summary, "303")

	// Already past boundary (1.26.18 -> 1.26.19) must not emit 1.26.17/1.26.18 notes,
	// falling back to CWE-class hint instead.
	cweWarnings := EvaluateBehaviorWarnings(utils.PythonPackages, "urllib3", "1.26.18", "1.26.19", []string{"CWE-444", "CWE-601"})
	require.Len(t, cweWarnings, 2)
	assert.Equal(t, "cwe_class_hint", cweWarnings[0].Evidence)
	assert.Equal(t, "CWE-444", cweWarnings[0].CWE)
	assert.Equal(t, "CWE-601", cweWarnings[1].CWE)
}

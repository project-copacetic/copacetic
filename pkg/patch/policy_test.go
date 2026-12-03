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

func TestParsePackagePolicy(t *testing.T) {
	p, err := ParsePackagePolicy(
		[]string{"foo@1.2.4", "@scope/pkg@2.0.1", "@babel/traverse", "bar"},
		[]string{"requests=2.32.3"},
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"foo@1.2.4", "@scope/pkg@2.0.1", "@babel/traverse", "bar"}, p.Exclude)
	assert.Equal(t, []string{"requests=2.32.3"}, p.Pin)

	_, err = ParsePackagePolicy([]string{"foo@"}, nil)
	require.Error(t, err)
	_, err = ParsePackagePolicy([]string{"@badscope"}, nil)
	require.Error(t, err)
	_, err = ParsePackagePolicy(nil, []string{"badpin"})
	require.Error(t, err)
	_, err = ParsePackagePolicy(nil, []string{"foo=1=2"})
	require.Error(t, err)
}

func TestApplyPackagePolicy_PinRescuesSkippedAndSkipsOS(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		OSSummary:      &unversioned.PatchSummary{Total: 1, Patched: 1, Skipped: 0},
		LibrarySummary: &unversioned.PatchSummary{Total: 2, Patched: 0, Skipped: 2},
		OSUpdates: unversioned.UpdatePackages{
			{
				Name:             "debug",
				InstalledVersion: "1.0.0-r0",
				FixedVersion:     "1.0.1-r0",
				VulnerabilityID:  "CVE-2026-OS",
				Class:            "os-pkgs",
			},
		},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "debug",
				InstalledVersion:      "1.2.0",
				FixedVersion:          "", // skipped by patch-level cap
				AdvisoryFixedVersions: "1.3.0",
				VulnerabilityID:       "CVE-2026-LIB",
				Type:                  utils.NodePackages,
				Class:                 utils.LangPackages,
			},
			{
				Name:                  "PyYAML",
				InstalledVersion:      "5.4.1",
				FixedVersion:          "",
				AdvisoryFixedVersions: "6.0.1",
				VulnerabilityID:       "CVE-2026-PY",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
			},
		},
	}

	policy, err := ParsePackagePolicy(nil, []string{"debug=1.3.0", "pyyaml=6.0.1"})
	require.NoError(t, err)

	notes := ApplyPackagePolicy(manifest, policy)
	require.Len(t, notes, 2)
	// OS package with same name must NOT be rewritten by a library pin.
	assert.Equal(t, "1.0.1-r0", manifest.OSUpdates[0].FixedVersion)
	// Library packages whose FixedVersion was cleared by patch-level cap ARE rescued.
	assert.Equal(t, "1.3.0", manifest.LangUpdates[0].FixedVersion)
	assert.Equal(t, "6.0.1", manifest.LangUpdates[1].FixedVersion)
	assert.Equal(t, 2, manifest.LibrarySummary.Patched)
	assert.Equal(t, 0, manifest.LibrarySummary.Skipped)
}

func TestApplyPackagePolicy_ExcludesBadReleaseAndPinsSafeVersion(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		LibrarySummary: &unversioned.PatchSummary{Total: 3, Patched: 3, Skipped: 0},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "1.2.4",
				AdvisoryFixedVersions: "1.2.4",
				VulnerabilityID:       "CVE-2026-0001",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
			},
			{
				Name:                  "requests",
				InstalledVersion:      "2.31.0",
				FixedVersion:          "2.32.0",
				AdvisoryFixedVersions: "2.32.0",
				VulnerabilityID:       "CVE-2024-35195",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
			},
			{
				Name:                  "urllib3",
				InstalledVersion:      "2.0.6",
				FixedVersion:          "2.0.7",
				AdvisoryFixedVersions: "2.0.7",
				VulnerabilityID:       "CVE-2023-45803",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
			},
		},
	}

	policy, err := ParsePackagePolicy([]string{"foo@1.2.4"}, []string{"requests=2.32.3"})
	require.NoError(t, err)

	notes := ApplyPackagePolicy(manifest, policy)
	require.Len(t, notes, 2)

	assert.Equal(t, "", manifest.LangUpdates[0].FixedVersion, "excluded known-bad foo@1.2.4 must be skipped")
	assert.Equal(t, "2.32.3", manifest.LangUpdates[1].FixedVersion, "requests must be pinned to 2.32.3")
	assert.Equal(t, "2.0.7", manifest.LangUpdates[2].FixedVersion, "unrelated urllib3 must remain planned")
	assert.Equal(t, 2, manifest.LibrarySummary.Patched)
	assert.Equal(t, 1, manifest.LibrarySummary.Skipped)

	plan := BuildPatchPlan("example.io/app:1.0", "linux/amd64", manifest, notes)
	var buf bytes.Buffer
	require.NoError(t, WritePatchPlan(&buf, plan))

	var decoded PatchPlan
	require.NoError(t, json.Unmarshal(buf.Bytes(), &decoded))
	require.Len(t, decoded.Entries, 3)
	assert.Equal(t, "foo", decoded.Entries[0].Name)
	assert.Equal(t, "skipped", decoded.Entries[0].Status)
	assert.Equal(t, "requests", decoded.Entries[1].Name)
	assert.Equal(t, "2.32.3", decoded.Entries[1].TargetVersion)
	assert.Equal(t, "planned", decoded.Entries[1].Status)
}

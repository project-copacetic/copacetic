package patch

import (
	"encoding/json"
	"testing"

	"github.com/openvex/go-vex/pkg/vex"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	copavex "github.com/project-copacetic/copacetic/pkg/vex"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStep1Acceptance_PartialPathFixAndDualAdvisory verifies the end-to-end Step 1
// safety contract across report selection, per-target observed outcomes, and VEX
// aggregation:
//   - Two paths contain foo@1.2.3
//   - Advisory A is fixed at 1.2.4, Advisory B at 1.3.0
//   - Under patch-only policy, only A is satisfiable (by 1.2.4); B stays unresolved
//   - One path verifies 1.2.4; the other path fails under --ignore-errors
//   - Result: only the succeeded path is verified for A, B stays unresolved, and
//     NO image-level OpenVEX "fixed" claim is emitted for either A or B.
func TestStep1Acceptance_PartialPathFixAndDualAdvisory(t *testing.T) {
	pathOK := "opt/app1/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA"
	pathFail := "opt/app2/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA"

	selected := report.SelectOptimalVersionForAdvisories("1.2.3", []string{"1.2.4", "1.3.0"}, utils.PatchTypePatch)
	require.Equal(t, "1.2.4", selected)
	require.True(t, report.AdvisorySatisfiedByVersion("1.2.4", selected))
	require.False(t, report.AdvisorySatisfiedByVersion("1.3.0", selected))

	manifest := &unversioned.UpdateManifest{
		Metadata: unversioned.Metadata{
			OS:     unversioned.OS{Type: utils.OSTypeDebian, Version: "12"},
			Config: unversioned.Config{Arch: "amd64"},
		},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "1.2.4",
				AdvisoryFixedVersions: "1.2.4",
				VulnerabilityID:       "CVE-2026-0001",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
				PkgPath:               pathOK,
			},
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "", // B (1.3.0) not satisfied by 1.2.4
				AdvisoryFixedVersions: "1.3.0",
				VulnerabilityID:       "CVE-2026-0002",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
				PkgPath:               pathOK,
			},
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "1.2.4",
				AdvisoryFixedVersions: "1.2.4",
				VulnerabilityID:       "CVE-2026-0001",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
				PkgPath:               pathFail,
			},
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "",
				AdvisoryFixedVersions: "1.3.0",
				VulnerabilityID:       "CVE-2026-0002",
				Type:                  utils.PythonPackages,
				Class:                 utils.LangPackages,
				PkgPath:               pathFail,
			},
		},
	}

	outcomes := []unversioned.TargetOutcome{
		{
			Type:             utils.PythonPackages,
			Name:             "foo",
			PkgPath:          pathOK,
			InstalledVersion: "1.2.3",
			SelectedVersion:  "1.2.4",
			ObservedVersion:  "1.2.4",
			Status:           unversioned.TargetStatusVerified,
		},
		{
			Type:             utils.PythonPackages,
			Name:             "foo",
			PkgPath:          pathFail,
			InstalledVersion: "1.2.3",
			SelectedVersion:  "1.2.4",
			ObservedVersion:  "",
			Status:           unversioned.TargetStatusFailed,
			Reason:           "simulated install failure",
		},
	}

	validated := &unversioned.UpdateManifest{Metadata: manifest.Metadata}
	populateValidatedManifest(validated, manifest, []string{"foo"}, outcomes, []string{utils.PythonPackages})

	// Because pathFail failed for CVE-2026-0001, the aggregate image-level VEX
	// claim for CVE-2026-0001 MUST be suppressed; CVE-2026-0002 was never fixed.
	assert.Empty(t, validated.LangUpdates)

	vexJSON, err := (&copavex.OpenVex{}).CreateVEXDocument(validated, "example.io/app:patched", "deb")
	require.NoError(t, err)
	var doc vex.VEX
	require.NoError(t, json.Unmarshal([]byte(vexJSON), &doc))
	assert.Empty(t, doc.Statements, "no image-level fixed VEX claim may be emitted when any path failed or remained unresolved")
}

// TestPopulateValidatedManifest_BothPathsVerifiedEmitsOnlySatisfiedAdvisory confirms
// that when BOTH paths verify 1.2.4, Advisory A (fixed in 1.2.4) IS emitted in VEX
// while Advisory B (fixed in 1.3.0) remains suppressed.
func TestPopulateValidatedManifest_BothPathsVerifiedEmitsOnlySatisfiedAdvisory(t *testing.T) {
	path1 := "opt/app1/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA"
	path2 := "opt/app2/lib/python3.12/site-packages/foo-1.2.3.dist-info/METADATA"

	manifest := &unversioned.UpdateManifest{
		Metadata: unversioned.Metadata{
			OS:     unversioned.OS{Type: utils.OSTypeDebian, Version: "12"},
			Config: unversioned.Config{Arch: "amd64"},
		},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "1.2.4",
				AdvisoryFixedVersions: "1.2.4",
				VulnerabilityID:       "CVE-2026-0001",
				Type:                  utils.PythonPackages,
				PkgPath:               path1,
			},
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "",
				AdvisoryFixedVersions: "1.3.0",
				VulnerabilityID:       "CVE-2026-0002",
				Type:                  utils.PythonPackages,
				PkgPath:               path1,
			},
			{
				Name:                  "foo",
				InstalledVersion:      "1.2.3",
				FixedVersion:          "1.2.4",
				AdvisoryFixedVersions: "1.2.4",
				VulnerabilityID:       "CVE-2026-0001",
				Type:                  utils.PythonPackages,
				PkgPath:               path2,
			},
		},
	}

	outcomes := []unversioned.TargetOutcome{
		{Type: utils.PythonPackages, Name: "foo", PkgPath: path1, InstalledVersion: "1.2.3", SelectedVersion: "1.2.4", ObservedVersion: "1.2.4", Status: unversioned.TargetStatusVerified},
		{Type: utils.PythonPackages, Name: "foo", PkgPath: path2, InstalledVersion: "1.2.3", SelectedVersion: "1.2.4", ObservedVersion: "1.2.4", Status: unversioned.TargetStatusVerified},
	}

	validated := &unversioned.UpdateManifest{Metadata: manifest.Metadata}
	populateValidatedManifest(validated, manifest, nil, outcomes, []string{utils.PythonPackages})

	require.Len(t, validated.LangUpdates, 2)
	for _, u := range validated.LangUpdates {
		assert.Equal(t, "CVE-2026-0001", u.VulnerabilityID)
		assert.Equal(t, "1.2.4", u.FixedVersion)
	}

	vexJSON, err := (&copavex.OpenVex{}).CreateVEXDocument(validated, "example.io/app:patched", "deb")
	require.NoError(t, err)
	var doc vex.VEX
	require.NoError(t, json.Unmarshal([]byte(vexJSON), &doc))
	require.Len(t, doc.Statements, 1)
	assert.Equal(t, "CVE-2026-0001", doc.Statements[0].Vulnerability.ID)
	assert.Equal(t, vex.StatusFixed, doc.Statements[0].Status)
}

// TestPopulateValidatedManifest_OutcomeReportingManagerWithZeroOutcomesNeverEmitsFixed
// verifies that if an outcome-reporting manager (e.g. Node.js) runs and emits zero
// outcomes (no-op/warning-only path), VEX does NOT fall back to "absent from errored
// names == fixed".
func TestPopulateValidatedManifest_OutcomeReportingManagerWithZeroOutcomesNeverEmitsFixed(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		Metadata: unversioned.Metadata{
			OS:     unversioned.OS{Type: utils.OSTypeDebian, Version: "12"},
			Config: unversioned.Config{Arch: "amd64"},
		},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "lodash",
				InstalledVersion:      "4.17.20",
				FixedVersion:          "4.17.21",
				AdvisoryFixedVersions: "4.17.21",
				VulnerabilityID:       "CVE-2021-23337",
				Type:                  utils.NodePackages,
				PkgPath:               "/usr/local/lib/node_modules/cli/node_modules/lodash/package.json",
			},
		},
	}

	validated := &unversioned.UpdateManifest{Metadata: manifest.Metadata}
	populateValidatedManifest(validated, manifest, nil, nil, []string{utils.NodePackages})
	assert.Empty(t, validated.LangUpdates)
}

func TestPopulateValidatedManifest_PathlessFailureNotOverwrittenAndUnsupportedTypeNotCredited(t *testing.T) {
	manifest := &unversioned.UpdateManifest{
		Metadata: unversioned.Metadata{
			OS:     unversioned.OS{Type: utils.OSTypeDebian, Version: "12"},
			Config: unversioned.Config{Arch: "amd64"},
		},
		LangUpdates: unversioned.LangUpdatePackages{
			{
				Name:                  "lodash",
				InstalledVersion:      "4.17.20",
				FixedVersion:          "4.17.21",
				AdvisoryFixedVersions: "4.17.21",
				VulnerabilityID:       "CVE-2021-23337",
				Type:                  utils.NodePackages,
				PkgPath:               "",
			},
			{
				Name:                  "nokogiri",
				InstalledVersion:      "1.15.0",
				FixedVersion:          "1.15.4",
				AdvisoryFixedVersions: "1.15.4",
				VulnerabilityID:       "CVE-2024-99999",
				Type:                  "gemspec", // unsupported plugin type
			},
		},
	}

	// First app failed, second app verified, both with empty PkgPath.
	outcomes := []unversioned.TargetOutcome{
		{Type: utils.NodePackages, Name: "lodash", PkgPath: "", Status: unversioned.TargetStatusFailed, Reason: "app1 failed"},
		{Type: utils.NodePackages, Name: "lodash", PkgPath: "", ObservedVersion: "4.17.21", Status: unversioned.TargetStatusVerified},
	}

	validated := &unversioned.UpdateManifest{Metadata: manifest.Metadata}
	populateValidatedManifest(validated, manifest, nil, outcomes, []string{utils.NodePackages})
	assert.Empty(t, validated.LangUpdates, "neither failed-then-verified pathless node update nor unsupported gemspec may receive fixed VEX")
}

func TestDotnetRequiresObservedVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		want    int
	}{
		{"observed-patched", "1.2.4", 1},
		{"observed-original", "1.2.3", 0},
		{"missing-readback", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{{
				Type: utils.DotNetPackages, Name: "Example", PkgPath: "app/example.deps.json",
				InstalledVersion: "1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4", VulnerabilityID: "TEST-1",
			}}}
			out := &unversioned.UpdateManifest{}
			populateValidatedManifest(out, in, nil, []unversioned.TargetOutcome{{
				Type: utils.DotNetPackages, Name: "Example", PkgPath: "app/example.deps.json",
				InstalledVersion: "1.2.3", SelectedVersion: "1.2.4", ObservedVersion: tc.version, Status: unversioned.TargetStatusVerified,
			}}, []string{utils.DotNetPackages})
			assert.Len(t, out.LangUpdates, tc.want)
		})
	}
}

func TestGoBinaryVEXRequiresReadback(t *testing.T) {
	row := unversioned.UpdatePackage{
		Type: utils.GoBinary, Name: "example.org/foo", PkgPath: "bin/a",
		InstalledVersion: "v1.2.0", FixedVersion: "v1.2.1", AdvisoryFixedVersions: "v1.2.1", VulnerabilityID: "TEST-1",
	}
	in := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{row}}
	out := new(unversioned.UpdateManifest)
	populateValidatedManifest(out, in, nil, nil, nil)
	require.Empty(t, out.LangUpdates)
	proof := unversioned.TargetOutcome{Type: row.Type, Name: row.Name, PkgPath: row.PkgPath, InstalledVersion: row.InstalledVersion, ObservedVersion: "v1.2.2", Status: unversioned.TargetStatusVerified}
	populateValidatedManifest(out, in, nil, []unversioned.TargetOutcome{proof}, []string{utils.GoBinary})
	require.Len(t, out.LangUpdates, 1)
	assert.Equal(t, "v1.2.2", out.LangUpdates[0].FixedVersion)
	row.PkgPath = "bin/b"
	in.LangUpdates = append(in.LangUpdates, row)
	out = new(unversioned.UpdateManifest)
	populateValidatedManifest(out, in, nil, []unversioned.TargetOutcome{proof}, []string{utils.GoBinary})
	assert.Empty(t, out.LangUpdates)
}

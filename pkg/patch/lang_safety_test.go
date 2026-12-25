package patch

import (
	"encoding/json"
	"slices"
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
	populateValidatedManifest(validated, manifest, nil, []string{"foo"}, outcomes, []string{utils.PythonPackages})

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
	populateValidatedManifest(validated, manifest, nil, nil, outcomes, []string{utils.PythonPackages})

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
	populateValidatedManifest(validated, manifest, nil, nil, nil, []string{utils.NodePackages})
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
	populateValidatedManifest(validated, manifest, nil, nil, outcomes, []string{utils.NodePackages})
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
			populateValidatedManifest(out, in, nil, nil, []unversioned.TargetOutcome{{
				Type: utils.DotNetPackages, Name: "Example", PkgPath: "app/example.deps.json",
				InstalledVersion: "1.2.3", SelectedVersion: "1.2.4", ObservedVersion: tc.version, Status: unversioned.TargetStatusVerified,
			}}, []string{utils.DotNetPackages})
			assert.Len(t, out.LangUpdates, tc.want)
		})
	}
}

// The VEX document and the summary come from the same validated updates, and a
// failure counts only against its own package instance.
func TestValidatedUpdatesAndSummaryAgree(t *testing.T) {
	const envA, envB = "a/site-packages/urllib3/METADATA", "b/site-packages/urllib3/METADATA"
	update := func(pkgType, name, path, installed, vulnID string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Type: pkgType, Name: name, PkgPath: path, InstalledVersion: installed, FixedVersion: "2.0.0", VulnerabilityID: vulnID}
	}
	outcome := func(u *unversioned.UpdatePackage, status unversioned.TargetOutcomeStatus) unversioned.TargetOutcome {
		return unversioned.TargetOutcome{Type: u.Type, Name: u.Name, PkgPath: u.PkgPath, InstalledVersion: u.InstalledVersion, ObservedVersion: "2.0.0", Status: status}
	}
	osNPM := update("debian", "npm", "", "1.0.0", "CVE-1")
	libNPM := update(utils.NodePackages, "npm", "usr/lib/node_modules/npm/package.json", "1.0.0", "CVE-2")
	inA := update(utils.PythonPackages, "urllib3", envA, "1.26.4", "CVE-3")
	inB := update(utils.PythonPackages, "urllib3", envB, "1.26.3", "CVE-3")
	skipped := update(utils.GoBinary, "k8s.io/kubernetes", "usr/bin/kubectl", "1.0.0", "CVE-4")
	rebuilt := update(utils.GoBinary, "golang.org/x/net", "usr/bin/kubectl", "1.0.0", "CVE-5")

	tests := []struct {
		name                   string
		os, lang               []unversioned.UpdatePackage
		osErrored, langErrored []string
		outcomes               []unversioned.TargetOutcome
		want                   []string // validated vulnerability and path
	}{
		{
			name: "failed npm library keeps the npm OS package",
			os:   []unversioned.UpdatePackage{osNPM}, lang: []unversioned.UpdatePackage{libNPM},
			langErrored: []string{"npm"},
			outcomes:    []unversioned.TargetOutcome{outcome(&libNPM, unversioned.TargetStatusFailed)},
			want:        []string{"CVE-1 "},
		},
		{
			name: "failed npm OS package keeps the npm library",
			os:   []unversioned.UpdatePackage{osNPM}, lang: []unversioned.UpdatePackage{libNPM},
			osErrored: []string{"npm"},
			outcomes:  []unversioned.TargetOutcome{outcome(&libNPM, unversioned.TargetStatusVerified)},
			want:      []string{"CVE-2 " + libNPM.PkgPath},
		},
		{
			name:        "one of two environments failed",
			lang:        []unversioned.UpdatePackage{inA, inB},
			langErrored: []string{"urllib3"},
			outcomes:    []unversioned.TargetOutcome{outcome(&inA, unversioned.TargetStatusVerified), outcome(&inB, unversioned.TargetStatusFailed)},
			want:        []string{"CVE-3 " + envA},
		},
		{
			name:     "module skipped on purpose",
			lang:     []unversioned.UpdatePackage{skipped, rebuilt},
			outcomes: []unversioned.TargetOutcome{outcome(&skipped, unversioned.TargetStatusSkipped), outcome(&rebuilt, unversioned.TargetStatusVerified)},
			want:     []string{"CVE-5 usr/bin/kubectl"},
		},
		{
			name: "failure without an installed version outweighs a verified one",
			lang: []unversioned.UpdatePackage{inA},
			outcomes: []unversioned.TargetOutcome{
				outcome(&inA, unversioned.TargetStatusVerified),
				{Type: inA.Type, Name: inA.Name, PkgPath: inA.PkgPath, Status: unversioned.TargetStatusFailed},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest := &unversioned.UpdateManifest{
				OSUpdates: tt.os, LangUpdates: tt.lang,
				OSSummary:      &unversioned.PatchSummary{Total: len(tt.os), Patched: len(tt.os)},
				LibrarySummary: &unversioned.PatchSummary{Total: len(tt.lang), Patched: len(tt.lang)},
			}
			validated := validatedUpdateManifest(manifest, tt.osErrored, tt.langErrored, tt.outcomes, nil)
			var got []string
			for _, u := range append(slices.Clone([]unversioned.UpdatePackage(validated.OSUpdates)), validated.LangUpdates...) {
				got = append(got, u.VulnerabilityID+" "+u.PkgPath)
			}
			assert.Equal(t, tt.want, got)
			total := len(tt.os) + len(tt.lang)
			assert.Equal(t, &unversioned.PatchSummary{Total: total, Patched: len(tt.want), Skipped: total - len(tt.want)},
				manifest.CombinedSummaryAfterPatch(validated))
		})
	}
}

// Two spellings of a Python name are one package in a VEX document, so one failed
// environment withholds the claim for both.
func TestPopulateValidatedManifest_PythonNameSpellings(t *testing.T) {
	row := func(name, path string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: name, PkgPath: path, InstalledVersion: "4.0.0", FixedVersion: "4.0.1", AdvisoryFixedVersions: "4.0.1", VulnerabilityID: "CVE-1", Type: utils.PythonPackages}
	}
	manifest := &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{row("Flask_Cors", "a"), row("flask-cors", "b")}}
	outcomes := []unversioned.TargetOutcome{
		{Type: utils.PythonPackages, Name: "Flask_Cors", PkgPath: "a", ObservedVersion: "4.0.1", Status: unversioned.TargetStatusVerified},
		{Type: utils.PythonPackages, Name: "flask-cors", PkgPath: "b", Status: unversioned.TargetStatusFailed},
	}
	validated := &unversioned.UpdateManifest{}
	populateValidatedManifest(validated, manifest, nil, nil, outcomes, []string{utils.PythonPackages})
	assert.Empty(t, validated.LangUpdates)
}

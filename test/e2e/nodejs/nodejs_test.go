package nodejs

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//go:embed fixtures/test-images.json
var testImages []byte

type testImage struct {
	Image       string `json:"image"`
	Tag         string `json:"tag"`
	Digest      string `json:"digest"`
	Description string `json:"description"`
}

// Vulnerability defines the fields we need to uniquely identify a vulnerability.
type Vulnerability struct {
	InstalledVersion string `json:"InstalledVersion"`
	ID               string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
}

// Key creates a unique identifier for a vulnerability instance.
func (v Vulnerability) Key() string {
	return fmt.Sprintf("%s|%s", v.PkgName, v.ID)
}

// knownIntroducedCVEs lists CVEs that appear after copa's nodejs patching
// pipeline runs, for one of two known reasons:
//
//   - the fix lives in a transitive dependency that copa does not
//     currently re-resolve when bumping the direct dep; or
//   - the fixed version copa installs (taken from the scanner report) is
//     itself affected by a later advisory that the scanner does not report
//     against the original version, and copa does not look past the
//     report's fixed versions for a newer release.
//
// These are real CVEs with real upstream fixes — they are allowlisted
// here only to keep this e2e suite from gating every unrelated PR on a
// known langmgr gap, NOT because the CVEs are unpatchable.
//
// Each entry must document (a) the upstream fixed version that copa
// failed to land and (b) the tracking issue for fixing copa. Drop the
// entry as soon as the corresponding copa fix ships.
var knownIntroducedCVEs = map[string]string{
	// brace-expansion 5.0.0–5.0.5 (DoS, CWE-400). Fixed upstream in
	// brace-expansion 5.0.6. Pulled in transitively (via glob /
	// minimatch) when copa upgrades the direct nodejs dep, but copa's
	// nodejs langmgr does not re-resolve transitives to their fixed
	// versions yet.
	// TODO: file tracking issue and reference it here; remove this
	// entry once the nodejs langmgr patches transitive deps.
	"CVE-2026-45149": "brace-expansion DoS; fix exists in 5.0.6; copa nodejs langmgr does not patch transitives yet",
	// tmp package pulled in transitively when Ghost's dependencies get
	// updated during patching. Copa nodejs langmgr doesn't re-resolve
	// transitive deps to their fixed versions yet.
	"CVE-2026-49982": "tmp package introduced transitively; copa nodejs langmgr does not patch transitives yet",
	// lodash 4.18.0 is the highest fixed version Trivy reports for
	// lodash 4.17.21 (CVE-2026-4800), but 4.18.0 is itself affected by
	// CVE-2026-2950, fixed upstream in 4.18.1. Trivy does not report
	// CVE-2026-2950 against 4.17.21.
	// TODO: file tracking issue and reference it here; remove this entry
	// once copa avoids installing fixed versions with known advisories.
	"CVE-2026-2950": "lodash 4.18.0 (report's fixed version) is affected; fix exists in 4.18.1",
	// moment 2.29.4 is the highest fixed version Trivy reports for
	// moment 2.27.0 (CVE-2022-31129), but 2.29.4 is itself affected by
	// CVE-2026-17495, fixed upstream in 2.31.0. Trivy does not report
	// CVE-2026-17495 against 2.27.0.
	// TODO: file tracking issue and reference it here; remove this entry
	// once copa avoids installing fixed versions with known advisories.
	"CVE-2026-17495": "moment 2.29.4 (report's fixed version) is affected; fix exists in 2.31.0",
	// minimatch 11.0.8 is the highest fixed version Trivy reports for
	// minimatch 9.0.5 (CVE-2026-140006), but 11.0.8 is itself affected by
	// CVE-2026-141514, fixed upstream in 11.0.10. Trivy does not report
	// CVE-2026-141514 against 9.0.5.
	// TODO(#1753): remove this entry once copa avoids installing fixed
	// versions with known advisories.
	"CVE-2026-141514": "minimatch 11.0.8 (report's fixed version) is affected; fix exists in 11.0.10",
}

const nodeREDDigest = "sha256:da6ac47cce14ed8df7ceddc8a15c8f4c0a41e0836c4d6e68e7a6a82329305a6b"

func knownIntroduction(img testImage, v Vulnerability) (string, bool) {
	if img.Image == "nodered/node-red" && img.Digest == nodeREDDigest && v.PkgName == "follow-redirects" && v.InstalledVersion == "1.16.0" {
		switch v.ID {
		case "CVE-2026-111755", "CVE-2026-111756", "CVE-2026-116689":
			return "Node-RED report selects follow-redirects 1.16.0 for CVE-2026-40895 (#1753)", true
		}
	}
	reason, ok := knownIntroducedCVEs[v.ID]
	return reason, ok
}

func TestNodeREDExceptionScope(t *testing.T) {
	img := testImage{Image: "nodered/node-red", Digest: nodeREDDigest}
	v := Vulnerability{PkgName: "follow-redirects", InstalledVersion: "1.16.0", ID: "CVE-2026-111755"}
	verify := func(image testImage, vuln Vulnerability, want bool) {
		t.Helper()
		_, ok := knownIntroduction(image, vuln)
		require.Equal(t, want, ok)
	}
	verify(img, v, true)
	verify(testImage{Image: img.Image}, v, false)
	verify(testImage{Digest: img.Digest}, v, false)
	other := v
	other.PkgName = "other"
	verify(img, other, false)
	other = v
	other.InstalledVersion = "1.16.1"
	verify(img, other, false)
	v.ID = "CVE-NEW"
	verify(img, v, false)
}

// assertNoNewVulnerabilities verifies that every CVE present after
// patching was also present before patching. CVEs listed in
// knownIntroducedCVEs are logged loudly as known copa bugs and skipped
// so the suite does not gate unrelated PRs, but they remain visible in
// CI output for triage.
func assertNoNewVulnerabilities(t *testing.T, img testImage, vulnsBefore, vulnsAfter map[string]Vulnerability) {
	t.Helper()
	for key, vuln := range vulnsAfter {
		if reason, ok := knownIntroduction(img, vuln); ok {
			t.Logf("KNOWN COPA BUG: failed to eliminate %s in %s — %s", vuln.ID, vuln.PkgName, reason)
			continue
		}
		assert.Contains(t, vulnsBefore, key, "no new vulnerabilities should be introduced. Found new vuln: %+v", vuln)
	}
}

func TestNodeJSPatching(t *testing.T) {
	// Download Trivy DB once to a shared cache directory.
	sharedCacheDir := filepath.Join(t.TempDir(), "trivy-shared-cache")
	downloadTrivyDB(t, sharedCacheDir)

	var images []testImage
	err := json.Unmarshal(testImages, &images)
	require.NoError(t, err)

	for _, img := range images {
		t.Run(img.Description, func(t *testing.T) {
			t.Parallel()

			// Each parallel subtest gets its own cache dir to avoid Trivy lock contention
			testCacheDir := copyCacheDir(t, sharedCacheDir)
			dir := t.TempDir()

			// Build the full image reference
			ref := img.Image + ":" + img.Tag
			if img.Digest != "" {
				ref += "@" + img.Digest
			}

			// 1. Scan the original image.
			t.Log("scanning original image for baseline")
			scanResultsFile := filepath.Join(dir, "scan.json")
			vulnsBefore := scanAndParse(t, ref, scanResultsFile, testCacheDir)

			if len(vulnsBefore) == 0 {
				t.Log("No fixable vulnerabilities found in original image, skipping patch test.")
				return
			}

			// 2. Patch the image and capture its output. Keep this Node.js e2e
			// scoped to node-pkg findings: Trivy can also report vulnerabilities
			// for Go helper binaries in the same images, which exercises Copa's Go
			// binary rebuilder instead of the Node.js language manager under test.
			t.Log("patching image")
			nodeReportFile := filterTrivyReportByType(t, scanResultsFile, "node-pkg")
			tagPatched := img.Tag + "-patched"
			copaOutput := patchImage(t, ref, tagPatched, nodeReportFile)

			// 3. Scan the newly patched image.
			t.Log("scanning patched image for verification")
			patchedRef := img.Image + ":" + tagPatched
			vulnsAfter := scanAndParse(t, patchedRef, "", testCacheDir)

			// 4. Verify the patch was successful.
			t.Logf("Comparing vulnerabilities: Before (%d) vs After (%d)", len(vulnsBefore), len(vulnsAfter))

			// Assertion 1: The number of vulnerabilities should decrease.
			// The Copa command's output is now included in the failure message.
			assert.Less(t, len(vulnsAfter), len(vulnsBefore), "the number of vulnerabilities should be lower after patching. Copa output:\n%s", copaOutput)

			// Assertion 2: No new vulnerabilities should have been introduced,
			// except for known transitive CVEs listed in knownIntroducedCVEs.
			assertNoNewVulnerabilities(t, img, vulnsBefore, vulnsAfter)
		})
	}
}

func downloadTrivyDB(t *testing.T, cacheDir string) {
	t.Helper()
	cmd := exec.Command("trivy", "image", "--download-db-only", "--cache-dir="+cacheDir) //#nosec G204
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "Failed to download Trivy DB:\n%s", string(out))
}

func scanAndParse(t *testing.T, image string, outputFile string, cacheDir string) map[string]Vulnerability {
	t.Helper()

	if outputFile == "" {
		f, err := os.CreateTemp(t.TempDir(), "scan-*.json")
		require.NoError(t, err)
		outputFile = f.Name()
		f.Close()
	}

	args := []string{
		"trivy", "image",
		"--quiet",
		"--format=json",
		"-o=" + outputFile,
		"--pkg-types=library",
		"--ignore-unfixed",
		"--skip-db-update",
		"--cache-dir=" + cacheDir,
		image,
	}

	const maxRetries = 3
	var output []byte
	var err error
	for attempt := range maxRetries {
		cmd := exec.Command(args[0], args[1:]...) //#nosec G204
		cmd.Env = append(os.Environ(), "COPA_EXPERIMENTAL=1")
		output, err = cmd.CombinedOutput()
		if err == nil {
			break
		}
		if !strings.Contains(string(output), "cache may be in use") || attempt == maxRetries-1 {
			break
		}
		t.Logf("trivy scan attempt %d/%d failed with cache contention, retrying", attempt+1, maxRetries)
	}
	if err != nil {
		t.Logf("trivy scan failed: %v\nOutput: %s", err, string(output))
		require.NoError(t, err, "trivy scan failed")
	}

	reportBytes, err := os.ReadFile(outputFile)
	require.NoError(t, err, "failed to read trivy report file")

	var report struct {
		Results []struct {
			Vulnerabilities []Vulnerability `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	require.NoError(t, json.Unmarshal(reportBytes, &report), "failed to unmarshal trivy report")

	vulns := make(map[string]Vulnerability)
	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			if v.ID != "" {
				vulns[v.Key()] = v
			}
		}
	}
	return vulns
}

func filterTrivyReportByType(t *testing.T, reportFile string, allowedTypes ...string) string {
	t.Helper()

	allowed := make(map[string]struct{}, len(allowedTypes))
	for _, typ := range allowedTypes {
		allowed[typ] = struct{}{}
	}

	reportBytes, err := os.ReadFile(reportFile)
	require.NoError(t, err, "failed to read trivy report file")

	var report map[string]interface{}
	require.NoError(t, json.Unmarshal(reportBytes, &report), "failed to unmarshal trivy report")

	results, ok := report["Results"].([]interface{})
	require.True(t, ok, "trivy report Results should be an array")

	filteredResults := make([]interface{}, 0, len(results))
	for _, result := range results {
		resultMap, ok := result.(map[string]interface{})
		if !ok {
			continue
		}
		resultType, _ := resultMap["Type"].(string)
		if _, keep := allowed[resultType]; keep {
			filteredResults = append(filteredResults, result)
		}
	}
	report["Results"] = filteredResults

	filteredBytes, err := json.Marshal(report)
	require.NoError(t, err, "failed to marshal filtered trivy report")

	filteredFile := filepath.Join(t.TempDir(), "scan-filtered.json")
	require.NoError(t, os.WriteFile(filteredFile, filteredBytes, 0o600), "failed to write filtered trivy report")
	return filteredFile
}

// patchImage now returns the command output as a string.
func patchImage(t *testing.T, image, tag, reportFile string) string {
	t.Helper()

	args := []string{
		"patch",
		"-i=" + image,
		"-r=" + reportFile,
		"-t=" + tag,
		"--pkg-types=library",
		"--library-patch-level=major",
		"--timeout=10m",
		"--debug", // Keeping debug for now so the output is rich
	}

	if buildkitAddr != "" {
		args = append(args, "-a="+buildkitAddr)
	}

	cmd := exec.Command(copaPath, args...) //#nosec G204
	cmd.Env = append(os.Environ(), "COPA_EXPERIMENTAL=1")
	out, err := cmd.CombinedOutput()

	require.NoError(t, err, fmt.Sprintf("Copa patch failed:\n%s", string(out)))

	return string(out)
}

func TestCustomBuildPatching(t *testing.T) {
	// The reserved .invalid registry guarantees this fixture is available only
	// from the local daemon. Copa must not replace the local-first tag with a
	// repository digest reference that makes BuildKit attempt a registry pull.
	imageTag := "registry.invalid/project/copa-e2e-custom-vulnerable-app:latest"
	patchedTag := "registry.invalid/project/copa-e2e-custom-vulnerable-app:patched"

	// Download Trivy DB to its own cache directory
	cacheDir := filepath.Join(t.TempDir(), "trivy-cache")
	downloadTrivyDB(t, cacheDir)

	t.Cleanup(func() {
		t.Logf("Cleaning up images: %s, %s", imageTag, patchedTag)
		cmd := exec.Command("docker", "rmi", "-f", imageTag, patchedTag)
		_ = cmd.Run()
	})

	t.Logf("Building vulnerable image: %s", imageTag)
	buildCmd := exec.Command("docker", "build", "-t", imageTag, "./testdata")
	buildOutput, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "Failed to build docker image from testdata:\n%s", string(buildOutput))

	dir := t.TempDir()

	t.Log("Scanning original image for baseline")
	scanResultsFile := filepath.Join(dir, "scan.json")
	vulnsBefore := scanAndParse(t, imageTag, scanResultsFile, cacheDir)
	require.NotEmpty(t, vulnsBefore, "expected to find vulnerabilities in the custom-built image")

	t.Log("Patching image")
	copaOutput := patchImage(t, imageTag, patchedTag, scanResultsFile)

	t.Logf("Scanning patched image for verification: %s", patchedTag)
	vulnsAfter := scanAndParse(t, patchedTag, "", cacheDir)

	t.Logf("Comparing vulnerabilities: Before (%d) vs After (%d)", len(vulnsBefore), len(vulnsAfter))

	// Assert that the number of vulnerabilities has decreased.
	// This is the correct check to validate the patch was effective.
	assert.Less(t, len(vulnsAfter), len(vulnsBefore), "the number of vulnerabilities should be lower after patching. Copa output:\n%s", copaOutput)

	assertNoNewVulnerabilities(t, testImage{}, vulnsBefore, vulnsAfter)
}

func copyCacheDir(t *testing.T, srcCacheDir string) string {
	t.Helper()
	dstCacheDir := filepath.Join(t.TempDir(), "trivy-cache")
	require.NoError(t, os.MkdirAll(filepath.Join(dstCacheDir, "db"), 0o755))

	entries, err := os.ReadDir(filepath.Join(srcCacheDir, "db"))
	require.NoError(t, err)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		src := filepath.Join(srcCacheDir, "db", entry.Name())
		dst := filepath.Join(dstCacheDir, "db", entry.Name())

		in, openErr := os.Open(src)
		require.NoError(t, openErr)
		out, createErr := os.Create(dst)
		require.NoError(t, createErr)
		_, copyErr := io.Copy(out, in)
		in.Close()
		out.Close()
		require.NoError(t, copyErr)
	}
	return dstCacheDir
}

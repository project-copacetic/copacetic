package report

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/types/v1alpha1"
	"github.com/project-copacetic/copacetic/pkg/types/v1alpha2"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const (
	v1alpha1APIVersion = "v1alpha1"
	v1alpha2APIVersion = "v1alpha2"
)

type ErrorUnsupported struct {
	err error
}

func (e *ErrorUnsupported) Error() string { return e.err.Error() }

type ScanReportParser interface {
	Parse(string) (*unversioned.UpdateManifest, error)
	ParseWithLibraryPatchLevel(string, string) (*unversioned.UpdateManifest, error)
}

// packageTypeScanReportParser lets parsers skip work for update classes that
// defaultParseScanReport will filter out by pkg-types. Parsers that do not
// implement it keep the ScanReportParser behavior above.
type packageTypeScanReportParser interface {
	ParseWithPackageTypes(string, string, string) (*unversioned.UpdateManifest, error)
}

// ValidatePlatformOS checks the image config OS, not the distribution family.
// Older scanners may omit it; an explicit OS must match even without an arch.
func ValidatePlatformOS(manifest *unversioned.UpdateManifest, targetOS string) error {
	if manifest == nil {
		return nil
	}
	if declared := strings.TrimSpace(manifest.Metadata.Config.OS); declared != "" && !strings.EqualFold(declared, targetOS) {
		return fmt.Errorf("scan report OS %q does not match target OS %q; generate the report for the selected platform", declared, targetOS)
	}
	return nil
}

// TryParseScanReport parses a scan report. An empty libraryPatchLevel means the user did not set
// --library-patch-level: Trivy reports use the default "patch", and plugin reports keep the plugin's
// own fixed versions.
func TryParseScanReport(file, scanner, pkgTypes, libraryPatchLevel string) (*unversioned.UpdateManifest, error) {
	return ParseScanReport(file, scanner, pkgTypes, libraryPatchLevel, false)
}

// ParseScanReport optionally retains Trivy package inventory without changing update selection.
func ParseScanReport(file, scanner, pkgTypes, libraryPatchLevel string, inventory bool) (*unversioned.UpdateManifest, error) {
	if scanner == "trivy" {
		if libraryPatchLevel == "" {
			libraryPatchLevel = utils.PatchTypePatch
		}
		return defaultParseScanReport(file, pkgTypes, libraryPatchLevel, inventory)
	}
	manifest, err := customParseScanReport(file, scanner)
	if err != nil {
		return nil, err
	}
	filterByPkgTypes(manifest, pkgTypes)
	if manifest != nil {
		applyLibraryPatchLevel(manifest.LangUpdates, libraryPatchLevel)
	}
	return manifest, nil
}

// applyLibraryPatchLevel picks one fixed version per plugin library package instance
// (keyed by name, type, installed version, and pkgPath), the way the Trivy parser
// does, from all the candidates its rows list (plugins write one row per vulnerability).
// Each advisory's combined fixed-version list is preserved in AdvisoryFixedVersions,
// and a row only receives the selected target version if that version satisfies the
// row's own advisory. With no explicit level, only packages whose rows list several
// comma-separated candidates are changed, using the default "patch", since such a
// value can't be installed as is.
func applyLibraryPatchLevel(updates []unversioned.UpdatePackage, libraryPatchLevel string) {
	// Deduplicate advisories by vulnerability ID per package instance so
	// duplicate scanner rows for the same CVE cannot skew coverage selection.
	type pkgKey struct{ name, pkgType, installed, pkgPath string }
	type pkgAdvisories struct {
		hasAlternatives bool
		byID            map[string]string
		ids             []string
		unIDed          []string
	}
	byPkg := make(map[pkgKey]*pkgAdvisories)
	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}
		k := pkgKey{u.Name, u.Type, u.InstalledVersion, u.PkgPath}
		pa := byPkg[k]
		if pa == nil {
			pa = &pkgAdvisories{byID: make(map[string]string)}
			byPkg[k] = pa
		}
		// Only scanner-provided lists require a default policy. Joining
		// separate pins for attribution must not change an unset level.
		if strings.Contains(u.FixedVersion, ",") {
			pa.hasAlternatives = true
		}
		if u.VulnerabilityID == "" {
			pa.unIDed = append(pa.unIDed, u.FixedVersion)
			continue
		}
		if existing, seen := pa.byID[u.VulnerabilityID]; !seen {
			pa.byID[u.VulnerabilityID] = u.FixedVersion
			pa.ids = append(pa.ids, u.VulnerabilityID)
		} else if existing != u.FixedVersion {
			pa.byID[u.VulnerabilityID] = existing + ", " + u.FixedVersion
		}
	}
	candidates := make(map[pkgKey][]string, len(byPkg))
	for k, pa := range byPkg {
		list := make([]string, 0, len(pa.ids)+len(pa.unIDed))
		for _, id := range pa.ids {
			list = append(list, pa.byID[id])
		}
		list = append(list, pa.unIDed...)
		candidates[k] = list
	}

	for i := range updates {
		u := &updates[i]
		// A row without a fix stays unfixed, so it never borrows another vulnerability's version.
		if u.FixedVersion == "" {
			continue
		}
		k := pkgKey{u.Name, u.Type, u.InstalledVersion, u.PkgPath}
		u.AdvisoryFixedVersions = u.FixedVersion
		if u.VulnerabilityID != "" {
			u.AdvisoryFixedVersions = byPkg[k].byID[u.VulnerabilityID]
		}
		fixedVersions := candidates[k]
		level := libraryPatchLevel
		if level == "" {
			if !byPkg[k].hasAlternatives {
				continue
			}
			level = utils.PatchTypePatch
		}
		if specialLevel, ok := specialPackagePatchLevels[u.Name]; ok {
			level = specialLevel
		}
		selected := SelectOptimalVersionForAdvisories(u.InstalledVersion, fixedVersions, level)
		if selected != "" && AdvisorySatisfiedByVersion(u.AdvisoryFixedVersions, selected) {
			u.FixedVersion = selected
		} else {
			u.FixedVersion = ""
		}
	}
}

// filterByPkgTypes drops the update classes that pkg-types leaves out.
func filterByPkgTypes(manifest *unversioned.UpdateManifest, pkgTypes string) {
	if manifest == nil {
		return
	}
	// Only process library updates if "library" is in pkg-types
	if !strings.Contains(pkgTypes, utils.PkgTypeLibrary) {
		manifest.LangUpdates = []unversioned.UpdatePackage{}
		manifest.LibrarySummary = nil
	}
	// Only process OS updates if "os" is in pkg-types
	if !strings.Contains(pkgTypes, utils.PkgTypeOS) {
		manifest.OSUpdates = []unversioned.UpdatePackage{}
		manifest.OSSummary = nil
	}
}

// validScannerNamePattern ensures the scanner name is safe for use in binary lookups.
var validScannerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

func customParseScanReport(file, scanner string) (*unversioned.UpdateManifest, error) {
	var scannerOutput []byte
	var err error

	if scanner != "native" {
		if !validScannerNamePattern.MatchString(scanner) {
			return nil, fmt.Errorf("invalid scanner name %q: must match %s", scanner, validScannerNamePattern.String())
		}
		// Execute the plugin binary
		cmd := "copa-" + scanner
		scannerCommand := exec.Command(cmd, file)
		// Capture the output
		scannerOutput, err = scannerCommand.CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("error running scanner %s: %w", scanner, err)
		}
	} else {
		// Read the file directly if they are in v1alpha1 format
		scannerOutput, err = os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("error reading file %s: %w", file, err)
		}
	}

	var m map[string]interface{}
	if err := json.Unmarshal(scannerOutput, &m); err != nil {
		return nil, fmt.Errorf("error parsing scanner output: %w", err)
	}

	// Convert the output to an unversioned UpdateManifest struct
	updateManifest, err := convertToUnversionedAPI(scannerOutput, m)
	if err != nil {
		return nil, err
	}

	return updateManifest, nil
}

func defaultParseScanReport(file, pkgTypes, libraryPatchLevel string, inventory bool) (*unversioned.UpdateManifest, error) {
	allParsers := []ScanReportParser{
		&TrivyParser{inventory: inventory},
	}
	for _, parser := range allParsers {
		var manifest *unversioned.UpdateManifest
		var err error
		if pkgTypeParser, ok := parser.(packageTypeScanReportParser); ok {
			manifest, err = pkgTypeParser.ParseWithPackageTypes(file, pkgTypes, libraryPatchLevel)
		} else {
			manifest, err = parser.ParseWithLibraryPatchLevel(file, libraryPatchLevel)
		}
		if err == nil {
			// Filter updates based on pkg-types early
			filterByPkgTypes(manifest, pkgTypes)
			return manifest, nil
		} else if _, ok := err.(*ErrorUnsupported); ok {
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("%s is not a supported scan report format", file)
}

func convertToUnversionedAPI(scannerOutput []byte, m map[string]interface{}) (*unversioned.UpdateManifest, error) {
	switch v := m["apiVersion"].(type) {
	case string:
		if v == v1alpha1APIVersion {
			um, err := v1alpha1.ConvertV1alpha1UpdateManifestToUnversionedUpdateManifest(scannerOutput)
			return um, err
		}
		if v == v1alpha2APIVersion {
			um, err := v1alpha2.ConvertV1alpha2UpdateManifestToUnversionedUpdateManifest(scannerOutput)
			return um, err
		}
		return nil, &ErrorUnsupported{fmt.Errorf("unsupported apiVersion: %s", v)}
	default:
		return nil, &ErrorUnsupported{fmt.Errorf("unsupported apiVersion type: %v", v)}
	}
}

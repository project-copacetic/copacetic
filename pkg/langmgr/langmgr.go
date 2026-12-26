package langmgr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/hashicorp/go-multierror"
	"github.com/moby/buildkit/client/llb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

const (
	copaPrefix     = "copa-"
	resultsPath    = "/" + copaPrefix + "out"
	downloadPath   = "/" + copaPrefix + "downloads"
	unpackPath     = "/" + copaPrefix + "unpacked"
	resultManifest = "langresults.manifest"
)

type LangManager interface {
	InstallUpdates(context.Context, *llb.State, *unversioned.UpdateManifest, bool) (*llb.State, []string, error)
}

// TargetOutcomeReporter is optionally implemented by LangManager implementations
// that record positively observed per-target outcomes (type, name, path, versions,
// status, and reason). Callers use these outcomes for path-scoped VEX attribution
// and accurate reporting instead of inferring success from failed package names.
type TargetOutcomeReporter interface {
	LastTargetOutcomes() []unversioned.TargetOutcome
	HandledPackageTypes() []string
}

// TargetOutcomesFromManager returns the positively observed per-target outcomes
// and handled package types reported by manager, or nil if the manager does not
// implement TargetOutcomeReporter.
func TargetOutcomesFromManager(manager LangManager) ([]unversioned.TargetOutcome, []string) {
	reporter, ok := manager.(TargetOutcomeReporter)
	if !ok {
		return nil, nil
	}
	return reporter.LastTargetOutcomes(), reporter.HandledPackageTypes()
}

// GetLanguageManagers returns a list of language managers that have relevant packages to process.
// Uses a switch-based approach to determine which managers to include based on package types.
func GetLanguageManagers(config *buildkit.Config, workingFolder string, manifest *unversioned.UpdateManifest, toolchainPatchLevel, goVCSURL, imageRef string) []LangManager {
	var managers []LangManager

	if manifest == nil || len(manifest.LangUpdates) == 0 {
		return managers
	}

	// Determine which package types are present
	packageTypes := getPackageTypes(manifest.LangUpdates)

	// Switch on each package type to add appropriate managers.
	// Track Go manager separately since GoModules and GoBinary share one manager.
	goAdded := false
	for packageType := range packageTypes {
		switch packageType {
		case utils.PythonPackages:
			managers = append(managers, &pythonManager{config: config, workingFolder: workingFolder})
		case utils.NodePackages:
			managers = append(managers, &nodejsManager{config: config, workingFolder: workingFolder})
		case utils.GoModules, utils.GoBinary:
			if !goAdded {
				managers = append(managers, &golangManager{config: config, workingFolder: workingFolder, toolchainPatchLevel: toolchainPatchLevel, goVCSURL: goVCSURL, imageRef: imageRef})
				goAdded = true
			}
		case utils.DotNetPackages:
			managers = append(managers, &dotnetManager{config: config, workingFolder: workingFolder})
		default:
			log.Warnf("Unknown package type '%s' found in language updates", packageType)
		}
	}

	return managers
}

// getPackageTypes returns a set of unique package types found in the language updates.
func getPackageTypes(langUpdates unversioned.LangUpdatePackages) map[string]bool {
	packageTypes := make(map[string]bool)
	for _, pkg := range langUpdates {
		if pkg.Type != "" {
			packageTypes[pkg.Type] = true
		}
	}
	return packageTypes
}

// Utility functions for package manager implementations to share

type VersionComparer struct {
	IsValid  func(string) bool
	LessThan func(string, string) bool
}

const ambiguousUpdateReason = "the report has several installed versions with different fixes at the same location"

// splitAmbiguousUpdates separates the packages that a report lists in several installed
// versions where only one gets installed, if they do not all need the same fix. That one
// can be a downgrade, or outside the patch level, for the others. An installed version
// without a fix counts as well, since it would be replaced. target identifies what is
// installed together.
func splitAmbiguousUpdates(
	updates unversioned.LangUpdatePackages, lessThan func(v1, v2 string) bool, target func(*unversioned.UpdatePackage) string,
) (distinct, ambiguous unversioned.LangUpdatePackages) {
	fixes := make(map[string]map[string]string) // by target and installed version
	for i := range updates {
		u := &updates[i]
		if u.InstalledVersion == "" {
			continue
		}
		key := target(u)
		if fixes[key] == nil {
			fixes[key] = make(map[string]string)
		}
		if fix, seen := fixes[key][u.InstalledVersion]; !seen || fix == "" || (u.FixedVersion != "" && lessThan(fix, u.FixedVersion)) {
			fixes[key][u.InstalledVersion] = u.FixedVersion
		}
	}
	mixed := make(map[string]bool, len(fixes))
	for key, byInstalled := range fixes {
		first := ""
		for _, first = range byInstalled {
			break
		}
		for _, fix := range byInstalled {
			// One version can have several spellings, such as 1.2.4 and 1.2.4.0.
			if fix != first && (fix == "" || first == "" || lessThan(fix, first) || lessThan(first, fix)) {
				mixed[key] = true
			}
		}
	}
	for i := range updates {
		if mixed[target(&updates[i])] {
			ambiguous = append(ambiguous, updates[i])
		} else {
			distinct = append(distinct, updates[i])
		}
	}
	return distinct, ambiguous
}

func GetUniqueLatestUpdates(
	updates unversioned.LangUpdatePackages,
	cmp VersionComparer,
	ignoreErrors bool,
) (unversioned.LangUpdatePackages, error) {
	if len(updates) == 0 {
		return unversioned.LangUpdatePackages{}, nil
	}

	// Track the highest version per (Name, PkgPath) pair so the same package
	// at different locations (e.g. system Python vs venv) is treated as a
	// separate upgrade target.
	type packageInfo struct {
		name             string
		installedVersion string
		version          string
		pkgPath          string
		pkgType          string
		pkgClass         string
		vulnerabilityID  string
	}
	// Key: Name + NUL + PkgPath — unique per package location.
	dict := make(map[string]*packageInfo)
	var allErrors *multierror.Error

	for _, u := range updates {
		switch {
		case u.FixedVersion == "":
			// No suitable version found due to patch level restrictions, skip this update
			log.Debugf("Skipping package %s: no suitable version found according to patch level restrictions", u.Name)
			continue
		case cmp.IsValid(u.FixedVersion):
			key := u.Name + "\x00" + u.PkgPath
			info, ok := dict[key]
			if !ok {
				dict[key] = &packageInfo{
					name:             u.Name,
					installedVersion: u.InstalledVersion,
					version:          u.FixedVersion,
					pkgPath:          u.PkgPath,
					pkgType:          u.Type,
					pkgClass:         u.Class,
					vulnerabilityID:  u.VulnerabilityID,
				}
			} else {
				// Same package at same location — keep the highest fixed version.
				if cmp.LessThan(info.version, u.FixedVersion) {
					info.version = u.FixedVersion
				}
				// Keep the installed version and vulnerability ID from first occurrence.
				if info.installedVersion == "" && u.InstalledVersion != "" {
					info.installedVersion = u.InstalledVersion
				}
				if info.vulnerabilityID == "" && u.VulnerabilityID != "" {
					info.vulnerabilityID = u.VulnerabilityID
				}
			}
		default:
			err := fmt.Errorf("invalid version %s found for package %s", u.FixedVersion, u.Name)
			log.Error(err)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
	}
	if allErrors != nil && !ignoreErrors {
		return nil, allErrors.ErrorOrNil()
	}

	out := unversioned.LangUpdatePackages{}
	for _, info := range dict {
		out = append(out, unversioned.UpdatePackage{
			Name:             info.name,
			InstalledVersion: info.installedVersion,
			FixedVersion:     info.version,
			VulnerabilityID:  info.vulnerabilityID,
			Type:             info.pkgType,
			Class:            info.pkgClass,
			PkgPath:          info.pkgPath,
		})
	}

	// Sort so the emitted order is stable across runs; downstream consumers build
	// command sequences and LLB graphs from this slice.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].PkgPath < out[j].PkgPath
	})
	return out, nil
}

type UpdatePackageInfo struct {
	Filename string
	Version  string
}

type PackageInfoReader interface {
	GetVersion(string) (string, error)
	GetName(string) (string, error)
}

type UpdateMap map[string]*UpdatePackageInfo

func GetValidatedUpdatesMap(
	updates unversioned.LangUpdatePackages,
	cmp VersionComparer,
	reader PackageInfoReader,
	stagingPath string,
) (UpdateMap, error) {
	m := make(UpdateMap)
	for _, update := range updates {
		m[update.Name] = &UpdatePackageInfo{Version: update.FixedVersion}
	}

	files, err := os.ReadDir(stagingPath)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		log.Warn("No downloaded packages to install")
		return nil, nil
	}

	var allErrors *multierror.Error
	for _, file := range files {
		name, err := reader.GetName(file.Name())
		if err != nil {
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		version, err := reader.GetVersion(file.Name())
		if err != nil {
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		if !cmp.IsValid(version) {
			err := fmt.Errorf("invalid version %s found for package %s", version, name)
			log.Error(err)
			allErrors = multierror.Append(allErrors, err)
			continue
		}

		p, ok := m[name]
		if !ok {
			log.Warnf("Unexpected: ignoring downloaded update package %s not specified in report", name)
			os.Remove(filepath.Join(stagingPath, file.Name()))
			continue
		}

		if cmp.LessThan(version, p.Version) {
			err = fmt.Errorf("downloaded package %s version %s lower than required %s for update", name, version, p.Version)
			log.Error(err)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
		p.Filename = file.Name()
	}

	if allErrors != nil {
		return nil, allErrors.ErrorOrNil()
	}
	return m, nil
}

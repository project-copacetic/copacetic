// Package report contains parsers and helpers for vulnerability scan reports (e.g., Trivy).
package report

import (
	"cmp"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	trivyTypes "github.com/aquasecurity/trivy/pkg/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

type TrivyParser struct{}

var (
	nodeVersionRe = regexp.MustCompile(`ENV NODE_VERSION=(\S*)`)
	yarnVersionRe = regexp.MustCompile(`ENV YARN_VERSION=(\S*)`)
	fullVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

	specialPackagePatchLevels = map[string]string{
		"certifi": "major", // Always use latest version for certificate handling
	}
)

// isUnpatchableDotnetRuntimePackage returns true for .NET runtime/platform packages
// that have the DotnetPlatform NuGet package type and cannot be installed via
// PackageReference in a .csproj file (dotnet restore fails with NU1213).
// These packages are part of the .NET shared framework and are updated by
// upgrading the runtime itself, not through NuGet.
func isUnpatchableDotnetRuntimePackage(pkgName string) bool {
	unpatchablePrefixes := []string{
		"Microsoft.AspNetCore.App.Runtime.",
		"Microsoft.NETCore.App.Runtime.",
		"Microsoft.WindowsDesktop.App.Runtime.",
		"Microsoft.AspNetCore.App.Ref",
		"Microsoft.NETCore.App.Ref",
		"Microsoft.NETCore.App.Host.",
	}
	for _, prefix := range unpatchablePrefixes {
		if strings.HasPrefix(pkgName, prefix) {
			return true
		}
	}
	return false
}

func parseTrivyReport(file string) (*trivyTypes.Report, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var msr trivyTypes.Report
	if err = json.Unmarshal(data, &msr); err != nil {
		return nil, &ErrorUnsupported{err}
	}
	return &msr, nil
}

// imageToolVersion returns the version an image sets in the environment
// variable name, or "" if it sets none or not a full x.y.z version. The image
// config holds the effective value. Without one, historyRe finds the newest
// ENV entry in the build history.
func imageToolVersion(config *v1.ConfigFile, name string, historyRe *regexp.Regexp) string {
	full := func(value string) string {
		if fullVersionRe.MatchString(value) {
			return value
		}
		return ""
	}
	for _, env := range slices.Backward(config.Config.Env) {
		if value, ok := strings.CutPrefix(env, name+"="); ok {
			return full(value)
		}
	}
	for i := range slices.Backward(config.History) {
		if matches := historyRe.FindStringSubmatch(config.History[i].CreatedBy); matches != nil {
			return full(matches[1])
		}
	}
	return ""
}

func NewTrivyParser() *TrivyParser {
	return &TrivyParser{}
}

func (t *TrivyParser) Parse(file string) (*unversioned.UpdateManifest, error) {
	// Default to "patch" level for backward compatibility
	return t.ParseWithLibraryPatchLevel(file, "patch")
}

func (t *TrivyParser) ParseWithLibraryPatchLevel(file, libraryPatchLevel string) (*unversioned.UpdateManifest, error) {
	return t.ParseWithPackageTypes(file, utils.PkgTypeOS+","+utils.PkgTypeLibrary, libraryPatchLevel)
}

func (t *TrivyParser) ParseWithPackageTypes(file, pkgTypes, libraryPatchLevel string) (*unversioned.UpdateManifest, error) {
	report, err := parseTrivyReport(file)
	if err != nil {
		return nil, err
	}

	// Initialize OS metadata with safe defaults
	osType := ""
	osVersion := ""
	if report.Metadata.OS != nil {
		osType = string(report.Metadata.OS.Family)
		osVersion = report.Metadata.OS.Name
	}

	updates := unversioned.UpdateManifest{
		Metadata: unversioned.Metadata{
			OS: unversioned.OS{
				Type:    osType,
				Version: osVersion,
			},
			Config: unversioned.Config{
				OS:      report.Metadata.ImageConfig.OS,
				Arch:    report.Metadata.ImageConfig.Architecture,
				Variant: report.Metadata.ImageConfig.Variant,
			},
			NodeVersion: imageToolVersion(&report.Metadata.ImageConfig, "NODE_VERSION", nodeVersionRe),
			YarnVersion: imageToolVersion(&report.Metadata.ImageConfig, "YARN_VERSION", yarnVersionRe),
		},
	}

	includeOS := strings.Contains(pkgTypes, utils.PkgTypeOS)
	includeLibrary := strings.Contains(pkgTypes, utils.PkgTypeLibrary)

	// Summary counts, tracked separately for OS and library so that
	// pkgTypes filtering in defaultParseScanReport can drop the irrelevant half.
	osSummary := &unversioned.PatchSummary{}
	libSummary := &unversioned.PatchSummary{}

	// Process Language packages - group by package instance to find optimal fixed version.
	// Using a composite key ensures the same package at different locations (e.g. system
	// Python vs a venv) or in another ecosystem is treated as a separate upgrade target.
	packageKey := func(update *unversioned.UpdatePackage) string {
		return strings.Join([]string{update.Type, update.Name, update.InstalledVersion, update.PkgPath}, "\x00")
	}
	type langAdvisory struct {
		vulnID       string
		fixedVersion string
	}
	var langPackageFixedVersions map[string][]string
	var langPackageInfo map[string]unversioned.UpdatePackage
	// track per-advisory fixed versions per lang package so VEX and summary
	// attribution only credit advisories actually satisfied by the chosen version.
	var langPackageAdvisories map[string][]langAdvisory
	var langPackagesWithoutFix []unversioned.UpdatePackage
	if includeLibrary {
		langPackageFixedVersions = make(map[string][]string)
		langPackageInfo = make(map[string]unversioned.UpdatePackage)
		langPackageAdvisories = make(map[string][]langAdvisory)
	}

	for i := range report.Results {
		r := &report.Results[i]

		// Process OS packages
		if includeOS && r.Class == "os-pkgs" {
			for v := range r.Vulnerabilities {
				vuln := &r.Vulnerabilities[v]
				osSummary.Total++
				if vuln.FixedVersion != "" {
					osSummary.Patched++
					updates.OSUpdates = append(updates.OSUpdates, unversioned.UpdatePackage{
						Name:             vuln.PkgName,
						Type:             string(r.Type),
						Class:            string(r.Class),
						FixedVersion:     vuln.FixedVersion,
						InstalledVersion: vuln.InstalledVersion,
						VulnerabilityID:  vuln.VulnerabilityID,
					})
				} else {
					osSummary.Skipped++
				}
			}
		}

		// Process Language packages
		if includeLibrary && r.Class == utils.LangPackages {
			// Check if this is a Python, Node.js, or Go related target
			if r.Type == utils.PythonPackages || r.Type == utils.NodePackages || r.Type == utils.GoModules || r.Type == utils.GoBinary {
				for v := range r.Vulnerabilities {
					vuln := &r.Vulnerabilities[v]
					libSummary.Total++
					// For gobinary results, Trivy puts the binary path in the Result's Target
					// field but may leave PkgPath empty (especially for stdlib vulns).
					// Fall back to Target so Copa can locate the binary for rebuilding.
					pkgPath := vuln.PkgPath
					if pkgPath == "" && r.Type == utils.GoBinary {
						pkgPath = string(r.Target)
					}
					if vuln.FixedVersion != "" {
						update := unversioned.UpdatePackage{
							Name:             vuln.PkgName,
							Type:             string(r.Type),
							Class:            string(r.Class),
							InstalledVersion: vuln.InstalledVersion,
							PkgPath:          pkgPath,
						}
						key := packageKey(&update)
						if _, exists := langPackageFixedVersions[key]; !exists {
							langPackageFixedVersions[key] = nil
							langPackageInfo[key] = update
						}
						langPackageFixedVersions[key] = append(langPackageFixedVersions[key], vuln.FixedVersion)
						langPackageAdvisories[key] = append(langPackageAdvisories[key], langAdvisory{
							vulnID:       vuln.VulnerabilityID,
							fixedVersion: vuln.FixedVersion,
						})
					} else {
						libSummary.Skipped++
						langPackagesWithoutFix = append(langPackagesWithoutFix, unversioned.UpdatePackage{
							Name: vuln.PkgName, Type: string(r.Type), Class: string(r.Class), InstalledVersion: vuln.InstalledVersion, PkgPath: pkgPath,
						})
					}
				}
			}

			// Check if this is a .NET-related target
			if r.Type == utils.DotNetPackages {
				for v := range r.Vulnerabilities {
					vuln := &r.Vulnerabilities[v]
					// Skip packages that cannot be patched via NuGet PackageReference:
					// - Microsoft.Build.* are SDK/build-time dependencies
					// - *.App.Runtime.* are DotnetPlatform packages (e.g. Microsoft.AspNetCore.App.Runtime.linux-x64,
					//   Microsoft.NETCore.App.Runtime.linux-x64) that fail dotnet restore with NU1213
					if strings.HasPrefix(vuln.PkgName, "Microsoft.Build.") || isUnpatchableDotnetRuntimePackage(vuln.PkgName) {
						libSummary.Total++
						libSummary.Skipped++
						continue
					}
					libSummary.Total++
					if vuln.FixedVersion != "" {
						// Trivy's .NET analyzer puts the *.deps.json path in Result.Target
						// and leaves vuln.PkgPath empty; fall back to Result.Target so
						// multi-app images keep distinct per-app targets.
						pkgPath := vuln.PkgPath
						if pkgPath == "" {
							pkgPath = string(r.Target)
						}
						update := unversioned.UpdatePackage{
							Name:             vuln.PkgName,
							Type:             string(r.Type),
							Class:            string(r.Class),
							InstalledVersion: vuln.InstalledVersion,
							PkgPath:          pkgPath,
						}
						key := packageKey(&update)
						if _, exists := langPackageFixedVersions[key]; !exists {
							langPackageFixedVersions[key] = nil
							langPackageInfo[key] = update
						}
						langPackageFixedVersions[key] = append(langPackageFixedVersions[key], vuln.FixedVersion)
						langPackageAdvisories[key] = append(langPackageAdvisories[key], langAdvisory{
							vulnID:       vuln.VulnerabilityID,
							fixedVersion: vuln.FixedVersion,
						})
					} else {
						libSummary.Skipped++
						// See above for the path.
						langPackagesWithoutFix = append(langPackagesWithoutFix, unversioned.UpdatePackage{
							Name: vuln.PkgName, Type: string(r.Type), Class: string(r.Class), InstalledVersion: vuln.InstalledVersion,
							PkgPath: cmp.Or(vuln.PkgPath, string(r.Target)),
						})
					}
				}
			}
		}
	}

	// Process Language packages to find optimal fixed versions.
	for key, fixedVersionValues := range langPackageFixedVersions {
		fixedVersions := make([]string, 0, len(fixedVersionValues))

		for _, fixedVersion := range fixedVersionValues {
			if fixedVersion == "" {
				continue
			}
			// Handle comma-separated fixed versions. Keep this split here to preserve
			// existing ParseWithLibraryPatchLevel behavior.
			if strings.Contains(fixedVersion, ",") {
				for {
					version, rest, found := strings.Cut(fixedVersion, ",")
					version = strings.TrimSpace(version)
					if version != "" {
						fixedVersions = append(fixedVersions, version)
					}
					if !found {
						break
					}
					fixedVersion = rest
				}
			} else {
				fixedVersions = append(fixedVersions, fixedVersion)
			}
		}

		if len(fixedVersions) > 0 {
			info, ok := langPackageInfo[key]
			if !ok {
				// Defensive: skip if info not recorded (shouldn't happen)
				continue
			}

			// Determine patch level to use, with special handling for certain packages.
			// Use info.Name (the actual package name) not the composite key.
			patchLevelToUse := libraryPatchLevel
			if specialPatchLevel, exists := specialPackagePatchLevels[info.Name]; exists {
				patchLevelToUse = specialPatchLevel
			}

			// Deduplicate advisories by vulnerability ID BEFORE version selection so
			// duplicate scanner rows for the same CVE cannot skew coverage counts,
			// while preserving each advisory's fixed-version evidence for attribution.
			advisoriesByID := make(map[string]string)
			var ids []string
			var unidAdvisories []string
			for _, adv := range langPackageAdvisories[key] {
				if adv.vulnID == "" {
					if adv.fixedVersion != "" {
						unidAdvisories = append(unidAdvisories, adv.fixedVersion)
					}
					continue
				}
				if existing, seen := advisoriesByID[adv.vulnID]; !seen {
					advisoriesByID[adv.vulnID] = adv.fixedVersion
					ids = append(ids, adv.vulnID)
				} else if existing != adv.fixedVersion && adv.fixedVersion != "" {
					advisoriesByID[adv.vulnID] = existing + ", " + adv.fixedVersion
				}
			}

			dedupFixedValues := make([]string, 0, len(ids)+len(unidAdvisories))
			for _, vid := range ids {
				if fv := advisoriesByID[vid]; fv != "" {
					dedupFixedValues = append(dedupFixedValues, fv)
				}
			}
			dedupFixedValues = append(dedupFixedValues, unidAdvisories...)
			if len(dedupFixedValues) == 0 {
				dedupFixedValues = fixedVersionValues
			}

			optimalVersion := SelectVersionForAdvisories(info.Type, info.InstalledVersion, dedupFixedValues, patchLevelToUse)

			if len(ids) > 0 {
				sort.Strings(ids)
				for _, vid := range ids {
					advFixed := advisoriesByID[vid]
					clone := info
					clone.VulnerabilityID = vid
					clone.AdvisoryFixedVersions = advFixed
					if optimalVersion != "" && AdvisorySatisfied(info.Type, advFixed, optimalVersion) {
						clone.FixedVersion = optimalVersion
						libSummary.Patched++
					} else {
						clone.FixedVersion = ""
						libSummary.Skipped++
					}
					updates.LangUpdates = append(updates.LangUpdates, clone)
				}
			} else {
				info.FixedVersion = optimalVersion
				if optimalVersion != "" {
					libSummary.Patched++
				} else {
					libSummary.Skipped++
				}
				updates.LangUpdates = append(updates.LangUpdates, info)
			}
		}
	}

	updates.LangUpdates = append(updates.LangUpdates, otherInstalledVersions(updates.LangUpdates, langPackagesWithoutFix)...)

	sort.SliceStable(updates.LangUpdates, func(i, j int) bool {
		if updates.LangUpdates[i].Name != updates.LangUpdates[j].Name {
			return updates.LangUpdates[i].Name < updates.LangUpdates[j].Name
		}
		if updates.LangUpdates[i].VulnerabilityID != updates.LangUpdates[j].VulnerabilityID {
			return updates.LangUpdates[i].VulnerabilityID < updates.LangUpdates[j].VulnerabilityID
		}
		return updates.LangUpdates[i].PkgPath < updates.LangUpdates[j].PkgPath
	})

	if includeOS {
		updates.OSSummary = osSummary
	}
	if includeLibrary {
		updates.LibrarySummary = libSummary
	}

	return &updates, nil
}

// nameSeparators are alike in the names of Python packages, however many there are.
var nameSeparators = regexp.MustCompile(`[-_.]+`)

// otherInstalledVersions returns the packages without a fix that have the name of an
// update, in another installed version, once each. The update could replace them if they
// are in the same place, which only the package manager for the language can tell.
func otherInstalledVersions(updates, withoutFix []unversioned.UpdatePackage) []unversioned.UpdatePackage {
	name := func(u *unversioned.UpdatePackage) string {
		return u.Type + "\x00" + nameSeparators.ReplaceAllString(strings.ToLower(u.Name), "-")
	}
	installed := make(map[string][]string)
	for i := range updates {
		if u := &updates[i]; u.FixedVersion != "" {
			installed[name(u)] = append(installed[name(u)], u.InstalledVersion)
		}
	}
	var others []unversioned.UpdatePackage
	for i := range withoutFix {
		u := &withoutFix[i]
		differs := slices.ContainsFunc(installed[name(u)], func(version string) bool { return version != u.InstalledVersion })
		if differs && !slices.Contains(others, *u) {
			others = append(others, *u)
		}
	}
	return others
}

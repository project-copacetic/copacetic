// Package report contains parsers and helpers for vulnerability scan reports (e.g., Trivy).
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	trivyTypes "github.com/aquasecurity/trivy/pkg/types"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

type TrivyParser struct{}

var (
	nodeVersionRe = regexp.MustCompile(`ENV NODE_VERSION=([0-9]+\.[0-9]+\.[0-9]+)`)
	yarnVersionRe = regexp.MustCompile(`ENV YARN_VERSION=([0-9]+\.[0-9]+\.[0-9]+)`)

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

// parseVersion parses a semantic/NuGet/PEP440 version string and returns major,
// minor, patch, optional 4th numeric revision, and optional PEP440 post-release
// ordinal as integers.
func parseVersion(version string) (major, minor, patch, revision, postRelease int, err error) {
	// Remove any prefix like 'v'
	version = strings.TrimPrefix(version, "v")
	// Strip build metadata (+...) before splitting numeric parts.
	if idx := strings.IndexByte(version, '+'); idx != -1 {
		version = version[:idx]
	}

	majorPart, rest, hasRest := strings.Cut(version, ".")
	major, err = strconv.Atoi(majorPart)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if !hasRest {
		return major, 0, 0, 0, 0, nil
	}

	minorPart, rest, hasRest := strings.Cut(rest, ".")
	minor, err = strconv.Atoi(minorPart)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if !hasRest {
		return major, minor, 0, 0, 0, nil
	}

	// Match the previous strings.Split behavior: the patch is the third dot-separated
	// segment, with any dash suffix ignored (e.g., "16-1ubuntu2.1" -> "16").
	// If there is a 4th dot-separated segment before any '-' (e.g., NuGet 1.2.3.4
	// or PEP 440 post-release 1.2.3.post1), capture numeric revisions as revision
	// and postN releases as postRelease so 1.2.3 < 1.2.3.post1 and 1.2.3.1 < 1.2.3.2.
	patchPart, revRest, hasRev := strings.Cut(rest, ".")
	hadDashInPatch := strings.Contains(patchPart, "-")
	patchPart, _, _ = strings.Cut(patchPart, "-")
	patch, err = strconv.Atoi(patchPart)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if hasRev && !hadDashInPatch {
		revPart, tailRest, hasTail := strings.Cut(revRest, ".")
		if hasTail && tailRest != "" {
			// Trailing segments after a 4th component (e.g., PEP 440 "1.2.3.post1.dev1")
			// cannot be safely ordered by the 4-component comparator; mark unparseable
			// so advisory satisfaction requires an exact match instead of over-crediting.
			return 0, 0, 0, 0, 0, fmt.Errorf("unsupported trailing version segment %q", tailRest)
		}
		revPart, _, _ = strings.Cut(revPart, "-")
		if rev, revErr := strconv.Atoi(revPart); revErr == nil {
			revision = rev
		} else if after, ok := strings.CutPrefix(strings.ToLower(revPart), "post"); ok {
			if post, postErr := strconv.Atoi(after); postErr == nil {
				postRelease = post + 1 // distinguish .post0 (> 0) from no post-release (0)
			} else {
				return 0, 0, 0, 0, 0, fmt.Errorf("unsupported non-numeric 4th version segment %q", revPart)
			}
		} else {
			return 0, 0, 0, 0, 0, fmt.Errorf("unsupported non-numeric 4th version segment %q", revPart)
		}
	}

	return major, minor, patch, revision, postRelease, nil
}

type versionCandidate struct {
	value       string
	major       int
	minor       int
	patch       int
	revision    int
	postRelease int
	prerelease  string
	comparable  bool
	prefix      versionPartPrefix
}

type versionPartPrefix struct {
	first  int
	second int
	length int
}

func extractPrerelease(version string) string {
	v := strings.TrimPrefix(version, "v")
	if idx := strings.IndexByte(v, '+'); idx != -1 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '-'); idx != -1 {
		return v[idx+1:]
	}
	return ""
}

func newVersionCandidate(value string) versionCandidate {
	major, minor, patch, revision, postRelease, err := parseVersion(value)
	return versionCandidate{
		value:       value,
		major:       major,
		minor:       minor,
		patch:       patch,
		revision:    revision,
		postRelease: postRelease,
		prerelease:  extractPrerelease(value),
		comparable:  err == nil,
	}
}

func compareVersionCandidates(v1, v2 *versionCandidate) int {
	// If parsing fails, fall back to string comparison.
	if !v1.comparable || !v2.comparable {
		return strings.Compare(v1.value, v2.value)
	}

	if v1.major != v2.major {
		if v1.major < v2.major {
			return -1
		}
		return 1
	}

	if v1.minor != v2.minor {
		if v1.minor < v2.minor {
			return -1
		}
		return 1
	}

	if v1.patch != v2.patch {
		if v1.patch < v2.patch {
			return -1
		}
		return 1
	}

	if v1.revision != v2.revision {
		if v1.revision < v2.revision {
			return -1
		}
		return 1
	}

	if v1.postRelease != v2.postRelease {
		if v1.postRelease < v2.postRelease {
			return -1
		}
		return 1
	}

	// Under SemVer 2.0.0 §11.4, a prerelease (e.g. 1.2.4-beta.1) has lower
	// precedence than the corresponding stable release (1.2.4), and numeric
	// dot-separated identifiers compare numerically (beta.2 < beta.10).
	if v1.prerelease != v2.prerelease {
		if v1.prerelease == "" {
			return 1
		}
		if v2.prerelease == "" {
			return -1
		}
		return comparePrerelease(v1.prerelease, v2.prerelease)
	}

	return 0
}

func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	limit := min(len(aParts), len(bParts))
	for i := 0; i < limit; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aErr := strconv.Atoi(aParts[i])
		bNum, bErr := strconv.Atoi(bParts[i])
		switch {
		case aErr == nil && bErr == nil:
			if aNum < bNum {
				return -1
			}
			return 1
		case aErr == nil:
			// SemVer: numeric identifiers always have lower precedence than non-numeric.
			return -1
		case bErr == nil:
			return 1
		default:
			return strings.Compare(aParts[i], bParts[i])
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}

func setHighestVersionCandidate(highest, candidate *versionCandidate) {
	if highest.value == "" || compareVersionCandidates(candidate, highest) > 0 {
		*highest = *candidate
	}
}

// classifyVersionUpgrade classifies the upgrade from installed to candidate as
// "patch", "minor", or "major" based on major/minor version components.
func classifyVersionUpgrade(installed, candidate *versionCandidate) string {
	switch {
	case candidate.prefix.length >= 2 && installed.prefix.length >= 2 &&
		candidate.prefix.first == installed.prefix.first && candidate.prefix.second == installed.prefix.second:
		return utils.PatchTypePatch
	case candidate.prefix.length >= 1 && installed.prefix.length >= 1 && candidate.prefix.first == installed.prefix.first:
		return utils.PatchTypeMinor
	default:
		return utils.PatchTypeMajor
	}
}

// SelectOptimalVersionForAdvisories picks the lowest allowed fixed version that
// satisfies the maximum number of advisories for a single package instance.
// Within the same maximum coverage, it prefers the least disruptive upgrade
// (patch < minor < major) and then the lowest version.
//
// Each element of advisoryFixedVersions is one advisory's FixedVersion string
// (which may contain comma-separated branch fixes like "1.2.4, 2.0.1").
func SelectOptimalVersionForAdvisories(installedVersion string, advisoryFixedVersions []string, libraryPatchLevel string) string {
	if len(advisoryFixedVersions) == 0 {
		return ""
	}
	if len(advisoryFixedVersions) == 1 {
		return FindOptimalFixedVersionWithPatchLevel(installedVersion, advisoryFixedVersions, libraryPatchLevel)
	}

	installed := newVersionCandidate(installedVersion)
	installed.prefix = parseVersionPartPrefix(installedVersion)

	allowedRank := func(level string) int {
		switch level {
		case utils.PatchTypePatch:
			return 1
		case utils.PatchTypeMinor:
			return 2
		case utils.PatchTypeMajor:
			return 3
		default:
			return 1
		}
	}
	maxRank := allowedRank(libraryPatchLevel)

	// Collect all unique valid candidate versions that are strictly newer than
	// installedVersion and within libraryPatchLevel.
	seen := make(map[string]struct{})
	type rankedCandidate struct {
		cand versionCandidate
		rank int
	}
	var candidates []rankedCandidate
	addCand := func(raw string) {
		v := strings.TrimSpace(raw)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		c := newVersionCandidate(v)
		if compareVersionCandidates(&c, &installed) <= 0 {
			return
		}
		c.prefix = parseVersionPartPrefix(v)
		r := allowedRank(classifyVersionUpgrade(&installed, &c))
		if r > maxRank {
			return
		}
		seen[v] = struct{}{}
		candidates = append(candidates, rankedCandidate{cand: c, rank: r})
	}

	var nonEmptyAdvisories []string
	hasCommaSeparated := false
	for _, adv := range advisoryFixedVersions {
		if strings.TrimSpace(adv) == "" {
			continue
		}
		nonEmptyAdvisories = append(nonEmptyAdvisories, adv)
		if strings.Contains(adv, ",") {
			hasCommaSeparated = true
		}
		rest := adv
		for {
			part, next, found := strings.Cut(rest, ",")
			addCand(part)
			if !found {
				break
			}
			rest = next
		}
	}
	if len(candidates) == 0 {
		return ""
	}

	// Select the best candidate within libraryPatchLevel:
	// - Under "patch": only patch-level candidates exist.
	// - Under "minor": prefer the least-disruptive upgrade rank (patch < minor)
	//   first so comma-separated same-minor backports (e.g. CoreDNS quic-go 0.37.7)
	//   win over jumping many minor versions (0.59.1), then maximize coverage, then
	//   lowest version.
	// - Under "major": maximize advisory coverage first, breaking ties by least-
	//   disruptive rank (patch < minor < major) then lowest version. When all
	//   advisories are single linear fixes (no comma-separated branches), credit
	//   higher major versions as superseding earlier single-line fixes so explicit
	//   --library-patch-level=major covers cumulative cross-major fixes (e.g. npm
	//   tar 6.2.1 -> 8.0.2).
	preferLowerRankFirst := libraryPatchLevel != utils.PatchTypeMajor

	bestIdx := -1
	bestCoverage := -1
	for i := range candidates {
		rc := &candidates[i]
		coverage := 0
		for _, adv := range nonEmptyAdvisories {
			if AdvisorySatisfiedByVersion(adv, rc.cand.value) {
				coverage++
			} else if !preferLowerRankFirst && !hasCommaSeparated && isLinearSupersedingVersion(adv, &rc.cand) {
				coverage++
			}
		}
		if coverage == 0 {
			continue
		}
		better := bestIdx == -1
		if !better {
			best := &candidates[bestIdx]
			if preferLowerRankFirst {
				better = rc.rank < best.rank ||
					(rc.rank == best.rank && coverage > bestCoverage) ||
					(rc.rank == best.rank && coverage == bestCoverage && compareVersionCandidates(&rc.cand, &best.cand) < 0)
			} else {
				better = coverage > bestCoverage ||
					(coverage == bestCoverage && rc.rank < best.rank) ||
					(coverage == bestCoverage && rc.rank == best.rank && compareVersionCandidates(&rc.cand, &best.cand) < 0)
			}
		}
		if better {
			bestIdx = i
			bestCoverage = coverage
		}
	}
	if bestIdx == -1 {
		return ""
	}
	return candidates[bestIdx].cand.value
}

// isLinearSupersedingVersion returns true when advisoryFixed is a single linear
// fix version (no comma-separated release branches) and candidate is strictly
// newer on a higher major line. This is used only for selecting the target
// version under explicit --library-patch-level=major with linear advisories
// (not for VEX attribution, which stays strictly same-major via
// AdvisorySatisfiedByVersion).
func isLinearSupersedingVersion(advisoryFixed string, candidate *versionCandidate) bool {
	if candidate == nil || !candidate.comparable || strings.Contains(advisoryFixed, ",") {
		return false
	}
	adv := newVersionCandidate(strings.TrimSpace(advisoryFixed))
	return adv.comparable && candidate.major > adv.major
}

// AdvisorySatisfiedByVersion reports whether selectedVersion satisfies the
// advisory's reported fixed-version expression (which may be a comma-separated
// list of branch fixes like "1.2.4, 2.0.1" or "1.22.8, 1.23.2") without
// over-crediting across release branches.
//
// When an advisory lists multiple fixes in the same major line (e.g., "1.22.8, 1.23.2"),
// each entry applies to its own minor branch: 1.23.1 must NOT be credited just because
// 1.23.1 >= 1.22.8 when the 1.23 branch fix is 1.23.2. Specifically:
//   - If any listed candidate matches selectedVersion's (major, minor), selectedVersion
//     must be >= the highest listed fix on that (major, minor) branch.
//   - Otherwise, selectedVersion satisfies the advisory only if it is on the same
//     major line and >= the highest listed fix on that major line (so a newer minor
//     branch after the last affected minor is satisfied, while an intermediate branch
//     with its own higher fix is never over-credited).
func AdvisorySatisfiedByVersion(advisoryFixedVersions, selectedVersion string) bool {
	selectedVersion = strings.TrimSpace(selectedVersion)
	if selectedVersion == "" || strings.TrimSpace(advisoryFixedVersions) == "" {
		return false
	}
	selected := newVersionCandidate(selectedVersion)
	selected.prefix = parseVersionPartPrefix(selectedVersion)

	var (
		hasSameMinor     bool
		highestSameMinor versionCandidate
		hasSameMajor     bool
		highestSameMajor versionCandidate
		exactMatch       bool
		anyComparable    bool
	)

	rest := advisoryFixedVersions
	for {
		part, next, found := strings.Cut(rest, ",")
		part = strings.TrimSpace(part)
		if part != "" {
			if part == selectedVersion {
				exactMatch = true
			}
			cand := newVersionCandidate(part)
			if cand.comparable && selected.comparable {
				anyComparable = true
				if selected.major == cand.major {
					if cand.minor == selected.minor {
						if !hasSameMinor || compareVersionCandidates(&cand, &highestSameMinor) > 0 {
							highestSameMinor = cand
							hasSameMinor = true
						}
					}
					if !hasSameMajor || compareVersionCandidates(&cand, &highestSameMajor) > 0 {
						highestSameMajor = cand
						hasSameMajor = true
					}
				}
			}
		}
		if !found {
			break
		}
		rest = next
	}

	if hasSameMinor {
		return compareVersionCandidates(&selected, &highestSameMinor) >= 0
	}
	if hasSameMajor {
		return compareVersionCandidates(&selected, &highestSameMajor) >= 0
	}
	// Reserve exact-match fallback for unparseable versions so comparable branch
	// entries (e.g. "1.2.4-beta.1, 1.2.4") always enforce the highest branch fix.
	if !anyComparable && exactMatch {
		return true
	}
	return false
}

func parseVersionPartPrefix(version string) versionPartPrefix {
	version = strings.TrimPrefix(version, "v")
	part, rest, found := strings.Cut(version, ".")
	prefix := versionPartPrefix{
		first:  parseLeadingInt(part),
		length: 1,
	}
	if !found {
		return prefix
	}

	part, _, _ = strings.Cut(rest, ".")
	prefix.second = parseLeadingInt(part)
	prefix.length = 2
	return prefix
}

func parseLeadingInt(part string) int {
	digitEnd := 0
	for digitEnd < len(part) && part[digitEnd] >= '0' && part[digitEnd] <= '9' {
		digitEnd++
	}
	if digitEnd == 0 {
		return 0
	}
	num, err := strconv.Atoi(part[:digitEnd])
	if err != nil {
		return 0
	}
	return num
}

// findOptimalFixedVersion finds the best version that fixes all CVEs while being most compatible.
// The algorithm prefers patch versions over minor versions over major versions.
// When multiple CVEs require different versions, it picks the highest version to ensure all are fixed.
func findOptimalFixedVersion(installedVersion string, fixedVersions []string) string {
	return FindOptimalFixedVersionWithPatchLevel(installedVersion, fixedVersions, "patch")
}

// FindOptimalFixedVersionWithPatchLevel finds the best version that fixes all CVEs based on library patch level preference.
// libraryPatchLevel can be "patch", "minor", or "major":
// - "patch": only updates to patch versions (same major.minor), no fallback to minor/major
// - "minor": only updates to patch or minor versions, never major versions
// - "major": behavior depends on version format:
//   - If comma-separated versions exist: prefers patch > minor > major for compatibility
//   - If no comma-separated versions: chooses highest available version to fix all CVEs
func FindOptimalFixedVersionWithPatchLevel(installedVersion string, fixedVersions []string, libraryPatchLevel string) string {
	if len(fixedVersions) == 0 {
		return ""
	}

	installed := newVersionCandidate(installedVersion)
	installed.prefix = parseVersionPartPrefix(installedVersion)
	hasCommaSeparatedVersions := false
	var highestPatch, highestMinor, highestMajor, highestAny versionCandidate

	processCandidate := func(candidate string) {
		version := strings.TrimSpace(candidate)
		if version == "" {
			return
		}

		candidateVersion := newVersionCandidate(version)

		// Filter out versions that are not higher than installed version.
		if compareVersionCandidates(&candidateVersion, &installed) <= 0 {
			return
		}

		setHighestVersionCandidate(&highestAny, &candidateVersion)

		// Group versions by upgrade type (even for single candidates to respect patch level).
		candidateVersion.prefix = parseVersionPartPrefix(version)
		switch classifyVersionUpgrade(&installed, &candidateVersion) {
		case utils.PatchTypePatch:
			setHighestVersionCandidate(&highestPatch, &candidateVersion)
		case utils.PatchTypeMinor:
			setHighestVersionCandidate(&highestMinor, &candidateVersion)
		default:
			setHighestVersionCandidate(&highestMajor, &candidateVersion)
		}
	}

	for _, versionStr := range fixedVersions {
		if strings.Contains(versionStr, ",") {
			hasCommaSeparatedVersions = true
			for {
				part, rest, found := strings.Cut(versionStr, ",")
				processCandidate(part)
				if !found {
					break
				}
				versionStr = rest
			}
		} else {
			processCandidate(versionStr)
		}
	}

	if highestAny.value == "" {
		// If no valid candidates (no versions higher than installed), do not update.
		return ""
	}

	// Apply library patch level preference.
	switch libraryPatchLevel {
	case "patch":
		// Only update to patch versions, no fallback to minor/major.
		return highestPatch.value

	case "minor":
		// Only update to patch or minor versions, never major.
		if highestPatch.value != "" {
			return highestPatch.value
		}
		return highestMinor.value

	case "major":
		// For major patch level, the behavior depends on whether we have comma-separated versions.
		if hasCommaSeparatedVersions {
			// When comma-separated versions exist, prefer patch > minor > major for compatibility.
			if highestPatch.value != "" {
				return highestPatch.value
			}
			if highestMinor.value != "" {
				return highestMinor.value
			}
			return highestMajor.value
		}

		// When no comma-separated versions, pick the highest version to fix all CVEs.
		// While this approach fixes the most vulnerabilities, it may introduce breaking changes
		// or compatibility issues. Users should weigh the security benefits against the
		// potential risks of upgrading to a higher version.
		return highestAny.value

	default:
		// Default to patch behavior for invalid values.
		return highestPatch.value
	}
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

// extractVersionsFromImageHistory extracts Node.js and Yarn versions from Docker image history.
// It looks for ENV commands like "ENV NODE_VERSION=18.20.3" and "ENV YARN_VERSION=1.22.19".
func extractVersionsFromImageHistory(history []v1.History) (nodeVersion, yarnVersion string) {
	for _, h := range history {
		if h.CreatedBy == "" {
			continue
		}

		// Extract Node.js version
		if nodeVersion == "" {
			if matches := nodeVersionRe.FindStringSubmatch(h.CreatedBy); len(matches) > 1 {
				nodeVersion = matches[1]
			}
		}

		// Extract Yarn version
		if yarnVersion == "" {
			if matches := yarnVersionRe.FindStringSubmatch(h.CreatedBy); len(matches) > 1 {
				yarnVersion = matches[1]
			}
		}

		// Stop early if both found
		if nodeVersion != "" && yarnVersion != "" {
			break
		}
	}

	return nodeVersion, yarnVersion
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

	// Extract Node.js and Yarn versions from image history
	var nodeVersion, yarnVersion string
	if report.Metadata.ImageConfig.History != nil {
		nodeVersion, yarnVersion = extractVersionsFromImageHistory(report.Metadata.ImageConfig.History)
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
				Arch:    report.Metadata.ImageConfig.Architecture,
				Variant: report.Metadata.ImageConfig.Variant,
			},
			NodeVersion: nodeVersion,
			YarnVersion: yarnVersion,
		},
	}

	includeOS := strings.Contains(pkgTypes, utils.PkgTypeOS)
	includeLibrary := strings.Contains(pkgTypes, utils.PkgTypeLibrary)

	// Summary counts, tracked separately for OS and library so that
	// pkgTypes filtering in defaultParseScanReport can drop the irrelevant half.
	osSummary := &unversioned.PatchSummary{}
	libSummary := &unversioned.PatchSummary{}

	// Process Language packages - group by (name, pkgPath) to find optimal fixed version.
	// Using a composite key ensures the same package at different locations (e.g. system
	// Python vs a venv) is treated as a separate upgrade target.
	type langAdvisory struct {
		vulnID       string
		fixedVersion string
		cweIDs       []string
		title        string
		primaryURL   string
	}
	var langPackageFixedVersions map[string][]string
	var langPackageInfo map[string]unversioned.UpdatePackage
	// track per-advisory fixed versions per lang package so VEX and summary
	// attribution only credit advisories actually satisfied by the chosen version.
	var langPackageAdvisories map[string][]langAdvisory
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
						// Composite key: same package at different paths is a separate upgrade target.
						key := vuln.PkgName + "\x00" + pkgPath
						if _, exists := langPackageFixedVersions[key]; !exists {
							langPackageFixedVersions[key] = nil
							langPackageInfo[key] = unversioned.UpdatePackage{
								Name:             vuln.PkgName,
								Type:             string(r.Type),
								Class:            string(r.Class),
								InstalledVersion: vuln.InstalledVersion,
								PkgPath:          pkgPath,
							}
						}
						langPackageFixedVersions[key] = append(langPackageFixedVersions[key], vuln.FixedVersion)
						langPackageAdvisories[key] = append(langPackageAdvisories[key], langAdvisory{
							vulnID:       vuln.VulnerabilityID,
							fixedVersion: vuln.FixedVersion,
							cweIDs:       vuln.CweIDs,
							title:        vuln.Title,
							primaryURL:   vuln.PrimaryURL,
						})
					} else {
						libSummary.Skipped++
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
						key := vuln.PkgName + "\x00" + pkgPath
						if _, exists := langPackageFixedVersions[key]; !exists {
							langPackageFixedVersions[key] = nil
							langPackageInfo[key] = unversioned.UpdatePackage{
								Name:             vuln.PkgName,
								Type:             string(r.Type),
								Class:            string(r.Class),
								InstalledVersion: vuln.InstalledVersion,
								PkgPath:          pkgPath,
							}
						}
						langPackageFixedVersions[key] = append(langPackageFixedVersions[key], vuln.FixedVersion)
						langPackageAdvisories[key] = append(langPackageAdvisories[key], langAdvisory{
							vulnID:       vuln.VulnerabilityID,
							fixedVersion: vuln.FixedVersion,
							cweIDs:       vuln.CweIDs,
							title:        vuln.Title,
							primaryURL:   vuln.PrimaryURL,
						})
					} else {
						libSummary.Skipped++
					}
				}
			}
		}
	}

	// Process Language packages to find optimal fixed versions.
	// The key is a composite of PkgName + NUL + PkgPath.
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
			cwesByID := make(map[string][]string)
			titleByID := make(map[string]string)
			urlByID := make(map[string]string)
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
				if len(adv.cweIDs) > 0 {
					cwesByID[adv.vulnID] = append(cwesByID[adv.vulnID], adv.cweIDs...)
				}
				if adv.title != "" && titleByID[adv.vulnID] == "" {
					titleByID[adv.vulnID] = adv.title
				}
				if adv.primaryURL != "" && urlByID[adv.vulnID] == "" {
					urlByID[adv.vulnID] = adv.primaryURL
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

			optimalVersion := SelectOptimalVersionForAdvisories(info.InstalledVersion, dedupFixedValues, patchLevelToUse)

			if len(ids) > 0 {
				sort.Strings(ids)
				for _, vid := range ids {
					advFixed := advisoriesByID[vid]
					clone := info
					clone.VulnerabilityID = vid
					clone.AdvisoryFixedVersions = advFixed
					clone.CweIDs = cwesByID[vid]
					clone.AdvisoryTitle = titleByID[vid]
					clone.AdvisoryURL = urlByID[vid]
					if optimalVersion != "" && AdvisorySatisfiedByVersion(advFixed, optimalVersion) {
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

	sort.SliceStable(updates.LangUpdates, func(i, j int) bool {
		if updates.LangUpdates[i].Name != updates.LangUpdates[j].Name {
			return updates.LangUpdates[i].Name < updates.LangUpdates[j].Name
		}
		return updates.LangUpdates[i].VulnerabilityID < updates.LangUpdates[j].VulnerabilityID
	})

	if includeOS {
		updates.OSSummary = osSummary
	}
	if includeLibrary {
		updates.LibrarySummary = libSummary
	}

	return &updates, nil
}

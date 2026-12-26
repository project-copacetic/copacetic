package report

import (
	goversion "go/version"
	"regexp"
	"strconv"
	"strings"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
	log "github.com/sirupsen/logrus"
	gosemver "golang.org/x/mod/semver"

	"github.com/project-copacetic/copacetic/pkg/utils"
)

// versionCompare orders two versions by the rules of one package ecosystem.
// ok is false if either version is not valid there.
type versionCompare func(a, b string) (result int, ok bool)

// versionCompareFor returns the version order of a scanner package type.
func versionCompareFor(pkgType string) versionCompare {
	switch pkgType {
	case utils.PythonPackages:
		return comparePEP440
	case utils.NodePackages:
		return compareSemver
	case utils.GoModules, utils.GoBinary:
		return compareGo
	case utils.DotNetPackages:
		return compareNuGet
	default:
		return compareUntyped
	}
}

// CompareVersions orders two versions by the rules of a scanner package type. ok is false
// if either version is not valid there.
func CompareVersions(pkgType, a, b string) (result int, ok bool) {
	return versionCompareFor(pkgType)(a, b)
}

// remembered returns compare with its results kept, because selection compares
// the same few versions for every advisory of a package.
func (compare versionCompare) remembered() versionCompare {
	type outcome struct {
		result int
		ok     bool
	}
	known := make(map[[2]string]outcome)
	return func(a, b string) (int, bool) {
		pair := [2]string{a, b}
		o, seen := known[pair]
		if !seen {
			o.result, o.ok = compare(a, b)
			known[pair] = o
		}
		return o.result, o.ok
	}
}

func comparePEP440(a, b string) (int, bool) {
	va, errA := pep440.Parse(a)
	vb, errB := pep440.Parse(b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return va.Compare(vb), true
}

func compareSemver(a, b string) (int, bool) {
	va, errA := semver.NewVersion(a)
	vb, errB := semver.NewVersion(b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return va.Compare(vb), true
}

// goPrerelease matches the prerelease of a Go release, such as 1.26rc1.
var goPrerelease = regexp.MustCompile(`^(\d+\.\d+)(\.\d+)?(rc|beta)(\d+)$`)

// goModuleVersion returns a version of a module or of the standard library without the
// prefix that scanners can give it. A Go release such as go1.26rc1 is named like a module
// version, 1.26.0-rc.1, as advisories do.
func goModuleVersion(version string) string {
	version = strings.TrimPrefix(strings.TrimPrefix(version, "go"), "v")
	if m := goPrerelease.FindStringSubmatch(version); m != nil {
		patch := m[2]
		if patch == "" {
			patch = ".0"
		}
		return m[1] + patch + "-" + m[3] + "." + m[4]
	}
	return version
}

func compareGo(a, b string) (int, bool) {
	a, b = goModuleVersion(a), goModuleVersion(b)
	va, vb := "v"+a, "v"+b
	if !gosemver.IsValid(va) || !gosemver.IsValid(vb) {
		// A custom Go release can have another suffix.
		if goversion.IsValid("go"+a) && goversion.IsValid("go"+b) {
			return goversion.Compare("go"+a, "go"+b), true
		}
		return 0, false
	}
	return gosemver.Compare(va, vb), true
}

// compareNuGet orders NuGet versions: up to four numeric parts, then a
// case-insensitive SemVer prerelease.
func compareNuGet(a, b string) (int, bool) {
	numbersA, preA, okA := parseNuGet(a)
	numbersB, preB, okB := parseNuGet(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range numbersA {
		if numbersA[i] != numbersB[i] {
			if numbersA[i] < numbersB[i] {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case preA == preB:
		return 0, true
	case preA == "":
		return 1, true
	case preB == "":
		return -1, true
	}
	return comparePrerelease(preA, preB), true
}

// nuGetVersion matches the numbers and the prerelease of a NuGet version.
var nuGetVersion = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){0,3})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func parseNuGet(version string) (numbers [4]uint64, prerelease string, ok bool) {
	match := nuGetVersion.FindStringSubmatch(version)
	if match == nil {
		return numbers, "", false
	}
	for i, part := range strings.Split(match[1], ".") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return numbers, "", false
		}
		numbers[i] = n
	}
	return numbers, strings.ToLower(match[2]), true
}

// comparePrerelease compares two different SemVer prerelease strings.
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
			if aNum == bNum {
				continue // written with leading zeros
			}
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

// compareUntyped is for package types Copa has no manager for.
func compareUntyped(a, b string) (int, bool) {
	if result, ok := compareSemver(a, b); ok {
		return result, true
	}
	return comparePEP440(a, b)
}

// classifyVersionUpgrade classifies the upgrade from installed to candidate as
// "patch", "minor", or "major" based on major/minor version components.
func classifyVersionUpgrade(installed, candidate versionPartPrefix) string {
	switch {
	case installed.epoch != candidate.epoch:
		return utils.PatchTypeMajor
	case installed.first == 0 && candidate.first == 0 &&
		(installed.second != candidate.second || installed.second == 0):
		// A 0.y change, or any change to 0.0.z, needs explicit major opt-in.
		return utils.PatchTypeMajor
	case candidate.length >= 2 && installed.length >= 2 &&
		candidate.first == installed.first && candidate.second == installed.second:
		return utils.PatchTypePatch
	case candidate.first == installed.first:
		return utils.PatchTypeMinor
	default:
		return utils.PatchTypeMajor
	}
}

// SelectOptimalVersionForAdvisories is SelectVersionForAdvisories for a package
// whose type is not known.
func SelectOptimalVersionForAdvisories(installedVersion string, advisoryFixedVersions []string, libraryPatchLevel string) string {
	return SelectVersionForAdvisories("", installedVersion, advisoryFixedVersions, libraryPatchLevel)
}

// SelectVersionForAdvisories picks the lowest allowed fixed version that
// satisfies the maximum number of advisories for a single package instance,
// in the version order of pkgType (such as "python-pkg").
// Within the same maximum coverage, it prefers the least disruptive upgrade
// (patch < minor < major) and then the lowest version.
//
// Each element of advisoryFixedVersions is one advisory's FixedVersion string
// (which may contain comma-separated branch fixes like "1.2.4, 2.0.1").
func SelectVersionForAdvisories(pkgType, installedVersion string, advisoryFixedVersions []string, libraryPatchLevel string) string {
	compare := versionCompareFor(pkgType).remembered()
	installed := parseVersionPartPrefix(installedVersion)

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
		value string
		rank  int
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
		seen[v] = struct{}{}
		// Without an installed version, any valid version may be the upgrade.
		reference := installedVersion
		if reference == "" {
			reference = v
		}
		newer, ok := compare(v, reference)
		if !ok {
			log.Warnf("Ignoring fixed version %q: cannot compare it with installed version %q as %q versions", v, installedVersion, pkgType)
			return
		}
		if installedVersion != "" && newer <= 0 {
			return
		}
		r := allowedRank(classifyVersionUpgrade(installed, parseVersionPartPrefix(v)))
		if r > maxRank {
			return
		}
		candidates = append(candidates, rankedCandidate{value: v, rank: r})
	}

	var nonEmptyAdvisories []string

	for _, adv := range advisoryFixedVersions {
		if strings.TrimSpace(adv) == "" {
			continue
		}
		nonEmptyAdvisories = append(nonEmptyAdvisories, adv)
		for part := range strings.SplitSeq(adv, ",") {
			addCand(part)
		}
	}

	// Prefer the candidate covering the most advisories. Break ties by
	// compatibility and then by the lowest sufficient version (see #1778).
	var best rankedCandidate
	bestCoverage := 0
	for _, candidate := range candidates {
		coverage := 0
		for _, adv := range nonEmptyAdvisories {
			if advisorySatisfied(compare, adv, candidate.value) {
				coverage++
			}
		}
		if coverage == 0 || coverage < bestCoverage {
			continue
		}
		better := coverage > bestCoverage || candidate.rank < best.rank
		if !better && candidate.rank == best.rank {
			order, ok := compare(candidate.value, best.value)
			better = ok && order < 0
		}
		if better {
			best = candidate
			bestCoverage = coverage
		}
	}
	if pkgType == utils.GoModules || pkgType == utils.GoBinary {
		// The Go manager takes module versions, also for the standard library.
		return goModuleVersion(best.value)
	}
	return best.value
}

// AdvisorySatisfiedByVersion is AdvisorySatisfied for a package whose type is
// not known.
func AdvisorySatisfiedByVersion(advisoryFixedVersions, selectedVersion string) bool {
	return AdvisorySatisfied("", advisoryFixedVersions, selectedVersion)
}

// AdvisorySatisfied reports whether selectedVersion of a pkgType package
// satisfies the advisory's reported fixed-version expression (which may be a
// comma-separated list of branch fixes like "1.2.4, 2.0.1" or "1.22.8, 1.23.2")
// without over-crediting across release branches.
//
// When an advisory lists multiple fixes in the same major line (e.g., "1.22.8, 1.23.2"),
// each entry applies to its own minor branch: 1.23.1 must NOT be credited just because
// 1.23.1 >= 1.22.8 when the 1.23 branch fix is 1.23.2. Specifically:
//   - If any listed candidate matches selectedVersion's (major, minor), selectedVersion
//     must be >= the highest listed fix on that (major, minor) branch.
//   - Otherwise use the highest fix on the same major line. Without a matching
//     major, the candidate must be above every listed fix.
func AdvisorySatisfied(pkgType, advisoryFixedVersions, selectedVersion string) bool {
	return advisorySatisfied(versionCompareFor(pkgType), advisoryFixedVersions, selectedVersion)
}

func advisorySatisfied(compare versionCompare, advisoryFixedVersions, selectedVersion string) bool {
	selectedVersion = strings.TrimSpace(selectedVersion)
	if selectedVersion == "" || strings.TrimSpace(advisoryFixedVersions) == "" {
		return false
	}
	selected := parseVersionPartPrefix(selectedVersion)

	var (
		highestSameMinor string
		highestSameMajor string
		exactMatch       bool
		anyComparable    bool
		aboveAll         = true
	)
	raise := func(highest *string, version string) {
		if *highest != "" {
			if order, ok := compare(version, *highest); !ok || order <= 0 {
				return
			}
		}
		*highest = version
	}

	for part := range strings.SplitSeq(advisoryFixedVersions, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == selectedVersion {
			exactMatch = true
		}
		order, ok := compare(selectedVersion, part)
		if !ok || order <= 0 {
			aboveAll = false
		}
		if !ok {
			continue
		}
		anyComparable = true
		fixed := parseVersionPartPrefix(part)
		if fixed.epoch != selected.epoch || fixed.first != selected.first {
			continue
		}
		raise(&highestSameMajor, part)
		if fixed.second == selected.second {
			raise(&highestSameMinor, part)
		}
	}

	branchFix := highestSameMinor
	if branchFix == "" {
		branchFix = highestSameMajor
	}
	if branchFix != "" {
		order, ok := compare(selectedVersion, branchFix)
		return ok && order >= 0
	}
	// Reserve exact-match fallback for unparseable versions so comparable branch
	// entries (e.g. "1.2.4-beta.1, 1.2.4") always enforce the highest branch fix.
	if anyComparable {
		return aboveAll
	}
	return exactMatch
}

type versionPartPrefix struct {
	epoch  int // PEP 440: a higher one starts a new order of versions
	first  int
	second int
	length int
}

func parseVersionPartPrefix(version string) versionPartPrefix {
	version = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "go"), "v")
	epoch := 0
	if number, release, hasEpoch := strings.Cut(version, "!"); hasEpoch {
		epoch, version = parseLeadingInt(number), release
	}
	part, rest, found := strings.Cut(version, ".")
	prefix := versionPartPrefix{
		epoch:  epoch,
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

// FindOptimalFixedVersionWithPatchLevel takes one entry per advisory.
// Comma-separated fixes in an entry are alternatives on separate release lines.
func FindOptimalFixedVersionWithPatchLevel(installedVersion string, fixedVersions []string, libraryPatchLevel string) string {
	return SelectOptimalVersionForAdvisories(installedVersion, fixedVersions, libraryPatchLevel)
}

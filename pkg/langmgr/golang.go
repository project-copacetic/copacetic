package langmgr

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/provenance"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

const goStdlibPackage = "stdlib"

// shellUnsafeChars are characters that must not appear in values interpolated into shell commands.
const shellUnsafeChars = ";&|`$(){}[]<>\"'\\*?!~#\t\n\r"

// OCI annotation keys for source provenance (https://github.com/opencontainers/image-spec/blob/main/annotations.md).
const (
	ociAnnotationSource   = "org.opencontainers.image.source"
	ociAnnotationRevision = "org.opencontainers.image.revision"
)

const (
	goCheckFile     = "/copa-go-check"
	goModDetectFile = "/copa-go-mod-paths"
	goVersionFile   = "/copa-go-version"
	// defaultToolingGoTag is the fallback Docker tag when Go version can't be
	// detected from the image. Uses "1" to always get the latest stable Go 1.x.
	defaultToolingGoTag = "1"
	toolingGoTemplate   = "docker.io/library/golang:%s"
	// toolingGoPath is the PATH of that image, which a BuildKit state does not carry.
	toolingGoPath = "/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

type golangManager struct {
	config              *buildkit.Config
	workingFolder       string
	toolchainPatchLevel string
	goVCSURL            string
	imageRef            string
	reported            unversioned.LangUpdatePackages // all findings of the report, also those without a usable fix
	targetOutcomes      []unversioned.TargetOutcome
	observedModules     map[string][]string // module versions in use after the update, by goUpdateKey
}

func (gm *golangManager) LastTargetOutcomes() []unversioned.TargetOutcome {
	return slices.Clone(gm.targetOutcomes)
}

func (gm *golangManager) HandledPackageTypes() []string {
	return []string{utils.GoModules, utils.GoBinary}
}

func (gm *golangManager) recordOutcome(u *unversioned.UpdatePackage, observed string, status unversioned.TargetOutcomeStatus, reason string) {
	gm.targetOutcomes = append(gm.targetOutcomes, unversioned.TargetOutcome{
		Type:             u.Type,
		Name:             u.Name,
		PkgPath:          u.PkgPath,
		InstalledVersion: u.InstalledVersion,
		VulnerabilityID:  u.VulnerabilityID,
		SelectedVersion:  u.FixedVersion,
		ObservedVersion:  observed,
		Status:           status,
		Reason:           reason,
	})
}

// validateGoPackageName validates a Go module name for safety and correctness.
// Go module names are import paths that should contain at least one slash.
func validateGoPackageName(name string) error {
	if name == "" {
		return fmt.Errorf("package name cannot be empty")
	}

	// Skip "stdlib" - this represents Go standard library vulnerabilities
	// which can only be fixed by upgrading Go itself, not by updating dependencies
	if name == goStdlibPackage {
		return fmt.Errorf("stdlib vulnerabilities require Go version upgrade, not supported: %s", name)
	}

	// Go module names should contain at least one slash (e.g., github.com/user/repo)
	if !strings.Contains(name, "/") {
		return fmt.Errorf("invalid Go module name (must be an import path): %s", name)
	}

	// Check for shell injection characters
	if strings.ContainsAny(name, ";&|`$(){}[]<>\"'\\*?!~#") {
		return fmt.Errorf("package name contains unsafe characters: %s", name)
	}

	// Basic validation: module paths should not have spaces
	if strings.ContainsAny(name, " \t\n\r") {
		return fmt.Errorf("package name contains whitespace: %s", name)
	}

	// Module names must not start with '-' to prevent go tool flag injection.
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("package name cannot start with '-': %s", name)
	}

	return nil
}

// validateGoVersion validates a Go version string using semver rules.
// Go versions should follow semantic versioning (e.g., v1.2.3, v0.0.0-20230101120000-abcdef123456).
func validateGoVersion(version string) error {
	if version == "" {
		return fmt.Errorf("version cannot be empty")
	}

	// Ensure version has 'v' prefix for semver validation
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}

	if !semver.IsValid(version) {
		return fmt.Errorf("invalid Go version format: %s", version)
	}

	// Check for shell injection characters
	if strings.ContainsAny(version, ";&|`$(){}[]<>\"'\\*?!~#") {
		return fmt.Errorf("version contains unsafe characters: %s", version)
	}

	return nil
}

// isValidGoVersion checks if a version string is valid according to semver.
func isValidGoVersion(v string) bool {
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return semver.IsValid(v)
}

// isLessThanGoVersion compares two Go version strings using semver.
func isLessThanGoVersion(v1, v2 string) bool {
	if !strings.HasPrefix(v1, "v") {
		v1 = "v" + v1
	}
	if !strings.HasPrefix(v2, "v") {
		v2 = "v" + v2
	}
	return semver.Compare(v1, v2) < 0
}

// filterGoDowngrades drops updates whose reported fixed version is not newer than
// the installed version. A stale advisory would otherwise downgrade a module that
// has already been patched. Updates with missing or unparsable versions are kept
// so that existing behavior is unchanged. The skipped updates are returned so
// callers can report them as unpatched: the image is left unchanged for those
// modules, so they must not end up in the validated updates that feed the VEX
// document.
func filterGoDowngrades(updates unversioned.LangUpdatePackages) (filtered, skipped unversioned.LangUpdatePackages) {
	filtered = make(unversioned.LangUpdatePackages, 0, len(updates))
	for _, u := range updates {
		if u.InstalledVersion != "" && u.FixedVersion != "" &&
			isValidGoVersion(u.InstalledVersion) && isValidGoVersion(u.FixedVersion) &&
			!isLessThanGoVersion(u.InstalledVersion, u.FixedVersion) {
			log.Warnf("Skipping Go module %s: installed version %s is not older than fixed version %s", u.Name, u.InstalledVersion, u.FixedVersion)
			skipped = append(skipped, u)
			continue
		}
		filtered = append(filtered, u)
	}
	return filtered, skipped
}

// cleanGoVersion extracts the first valid version from a comma-separated list.
// This handles cases where Trivy returns multiple versions.
func cleanGoVersion(version string) string {
	if version == "" {
		return ""
	}

	// Handle comma-separated versions
	versions := strings.Split(version, ",")
	for _, v := range versions {
		v = strings.TrimSpace(v)
		if v != "" {
			// Ensure 'v' prefix
			if !strings.HasPrefix(v, "v") {
				v = "v" + v
			}
			if isValidGoVersion(v) {
				return v
			}
		}
	}

	return ""
}

// appendIncompatibleIfNeeded adds the "+incompatible" build tag that `go get`
// requires for pre-modules dependencies released at major version 2 or higher
// whose module path carries no /vN suffix (github.com/docker/docker@v28.0.0,
// for example). Scanner reports commonly omit the tag and `go get` rejects the
// bare version outright. Versions that already carry build metadata are left
// alone: semver allows a single '+' component, so appending here would produce
// an invalid version such as v2.0.0+build1+incompatible.
func appendIncompatibleIfNeeded(modulePath, version string) string {
	if !semver.IsValid(version) || strings.Contains(version, "+") {
		return version
	}

	switch semver.Major(version) {
	case "v0", "v1":
		return version
	}

	// A path major suffix (/v2, /v3, ...) means the dependency is modules-aware,
	// so the version is used as-is.
	if _, pathMajor, ok := module.SplitPathVersion(modulePath); !ok || pathMajor != "" {
		return version
	}

	return version + "+incompatible"
}

// buildGoUpdateCmd assembles the shell command run inside the build container
// to apply `go get` version bumps and then run `go mod tidy -e`. The -e flag
// causes tidy to proceed past errors loading packages so a CVE patch is not
// blocked by unrelated upstream go.mod hygiene issues; the subsequent build
// step still fails loudly if the patched module graph cannot produce a
// working binary.
//
// Without any Go source of its own, tidy would take every requirement for unused.
// Directories below vendor or with their own go.mod file belong to other modules.
func buildGoUpdateCmd(modPath, allGetCmd string) string {
	const ownSource = `find . -type d \( -name vendor -o ! -path . -exec test -f {}/go.mod \; \) -prune -o -name "*.go" -print`
	return fmt.Sprintf(`sh -c 'cd %s && %s && if %s | grep -q .; then go mod tidy -e; fi'`, modPath, allGetCmd, ownSource)
}

// goVendorScript returns the shell command that updates the vendor directory with
// vendor, which is "go mod vendor" or "go work vendor". Go vendors only what the source
// next to it imports, so without that source it would empty the directory.
func goVendorScript(vendor string) string {
	return vendor + ` && { find vendor -name "*.go" | grep -q . || { echo "the image lacks the source that uses the vendor directory" >&2; exit 1; }; }`
}

// verifyGoModUpdates confirms that the requested version bumps are reflected in
// the module metadata produced by the update step. `go mod tidy -e` removes
// requirements for modules that are no longer imported by reachable code, so a
// successful `go get` can be silently reverted and the package still reported as
// patched. Modules before go 1.17 record only direct requirements in go.mod, so
// an indirect dependency falls back to the version go.sum says the build
// downloads. workReplaces carries the replace directives of the go.work file
// governing this module, if any: a workspace replacement overrides the member
// module's own metadata, so it decides what the build compiles. A replacement
// that hides the module behind unversioned local contents or a different module
// path leaves the requested version unprovable and is reported as a failure
// rather than assumed patched.
func verifyGoModUpdates(goModContent, goSumContent []byte, workReplaces []*modfile.Replace, updates unversioned.LangUpdatePackages) error {
	_, err := observeGoModUpdates(goModContent, goSumContent, workReplaces, updates)
	return err
}

// observeGoModUpdates is verifyGoModUpdates and also returns, by goUpdateKey, the
// versions of each updated module that the build can select. They can be higher
// than the requested one, because another dependency may need a newer version.
func observeGoModUpdates(goModContent, goSumContent []byte, workReplaces []*modfile.Replace, updates unversioned.LangUpdatePackages) (map[string][]string, error) {
	if !slices.ContainsFunc(updates, func(u unversioned.UpdatePackage) bool { return u.FixedVersion != "" }) {
		return nil, nil
	}

	f, err := modfile.Parse("go.mod", goModContent, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to parse go.mod after update: %w", err)
	}
	observed := make(map[string][]string, len(updates))
	observe := func(u *unversioned.UpdatePackage, versions ...string) {
		key := goUpdateKey(u)
		observed[key] = append(observed[key], versions...)
	}

	required := make(map[string]string, len(f.Require))
	for _, r := range f.Require {
		if r != nil && r.Mod.Path != "" {
			required[r.Mod.Path] = r.Mod.Version
		}
	}
	builtVersions := goSumBuiltVersions(goSumContent)

	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}

		requiredVersion, inGoMod := required[u.Name]

		// A go.work replace overrides every member module, so it governs what
		// the workspace build compiles no matter what the member's go.mod says.
		if rep := governingReplacement(workReplaces, u.Name, requiredVersion); rep != nil {
			if err := verifyReplacementVersion(rep, "go.work", u.Name, u.FixedVersion); err != nil {
				return nil, err
			}
			observe(u, rep.New.Version)
			continue
		}

		if !inGoMod {
			// go.mod does not record which version the build selects for this
			// module, so a version-qualified replacement may be the one in effect
			// even though go.sum, which has no entry for local contents, lists
			// only patched versions. Every replacement that could govern the
			// module has to be provable before go.sum is consulted.
			replacements, governsAll, err := verifyUnselectedReplacements(workReplaces, f.Replace, u.Name, u.FixedVersion)
			if err != nil {
				return nil, err
			}
			observe(u, replacements...)
			if governsAll {
				continue
			}
			if err := verifyGoSumVersions(builtVersions[u.Name], u.Name, u.FixedVersion); err != nil {
				return nil, err
			}
			observe(u, builtVersions[u.Name]...)
			continue
		}

		if rep := governingReplacement(f.Replace, u.Name, requiredVersion); rep != nil {
			if err := verifyReplacementVersion(rep, "go.mod", u.Name, u.FixedVersion); err != nil {
				return nil, err
			}
			observe(u, rep.New.Version)
			continue
		}
		if isLessThanGoVersion(requiredVersion, u.FixedVersion) {
			return nil, fmt.Errorf("module %s is at %s in go.mod after update, expected %s or newer", u.Name, requiredVersion, u.FixedVersion)
		}
		observe(u, requiredVersion)
		if !goModListsAllDependencies(f) {
			// A dependency that go.mod does not list can raise the version further.
			for _, version := range builtVersions[u.Name] {
				if isLessThanGoVersion(requiredVersion, version) {
					observe(u, version)
				}
			}
		}
	}

	return observed, nil
}

// satisfiesAdvisory reports whether version has the fix for u, whose advisory can list
// one for each release branch. Without a list, the caller has only the fixed version.
func satisfiesAdvisory(u *unversioned.UpdatePackage, version string) bool {
	return u.AdvisoryFixedVersions == "" || report.AdvisorySatisfied(u.Type, u.AdvisoryFixedVersions, version)
}

// weakestGoVersion returns the version that says least about whether u is fixed
// where versions are all in use: one that does not satisfy the advisory, if there
// is any, or else the lowest. A higher version need not have the fix, since an
// advisory can list one for each release branch.
func weakestGoVersion(u *unversioned.UpdatePackage, versions []string) string {
	weakest := ""
	for _, version := range versions {
		if !satisfiesAdvisory(u, version) {
			return version
		}
		if weakest == "" || isLessThanGoVersion(version, weakest) {
			weakest = version
		}
	}
	return weakest
}

// verifyGoDirectivePreserved fails if `go get` / `go mod tidy` raised the `go`
// directive in go.mod (which in Go 1.21+ silently changes GODEBUG defaults).
// Rather than editing the `go` line back, Copa refuses the update so callers
// explicitly decide whether to accept a newer Go language version.
func verifyGoDirectivePreserved(beforeGoMod, afterGoMod []byte) error {
	before, err := modfile.ParseLax("go.mod", beforeGoMod, nil)
	if err != nil || before.Go == nil || before.Go.Version == "" {
		return nil
	}
	after, err := modfile.ParseLax("go.mod", afterGoMod, nil)
	if err != nil || after.Go == nil || after.Go.Version == "" {
		return nil
	}
	if isLessThanGoVersion(before.Go.Version, after.Go.Version) {
		return fmt.Errorf("go.mod go directive was bumped from %s to %s during dependency update; refusing update to avoid silent GODEBUG behavior changes", before.Go.Version, after.Go.Version)
	}
	return nil
}

// verifyReplacementVersion confirms that the code a replacement substitutes can
// be shown to carry the fix. Unversioned local contents and a different module
// path both leave the requested version unprovable, so they are reported as
// failures instead of assumed patched. file names the file the directive came
// from so the failure points at the metadata that has to change.
func verifyReplacementVersion(rep *modfile.Replace, file, modPath, fixedVersion string) error {
	switch {
	case rep.New.Version == "":
		return fmt.Errorf("module %s is replaced in %s by %s, whose contents are unversioned; cannot verify that requested version %s was applied", modPath, file, rep.New.Path, fixedVersion)
	case rep.New.Path != modPath:
		return fmt.Errorf("module %s is replaced in %s by %s@%s; a different module path cannot prove that requested version %s was applied", modPath, file, rep.New.Path, rep.New.Version, fixedVersion)
	case isLessThanGoVersion(rep.New.Version, fixedVersion):
		return fmt.Errorf("module %s is replaced in %s by %s@%s after update, expected %s or newer", modPath, file, rep.New.Path, rep.New.Version, fixedVersion)
	}
	return nil
}

// verifyGoSumVersions checks a module that go.mod does not require against the
// versions go.sum records full contents for. Those are the versions the build
// downloads, so every one of them must carry the fix.
func verifyGoSumVersions(builtVersions []string, modPath, fixedVersion string) error {
	if len(builtVersions) == 0 {
		return fmt.Errorf("module %s not found in go.mod or go.sum after update; the requested version %s was not applied or was removed by 'go mod tidy'", modPath, fixedVersion)
	}
	for _, version := range builtVersions {
		if isLessThanGoVersion(version, fixedVersion) {
			return fmt.Errorf("module %s is at %s in go.sum after update, expected %s or newer", modPath, version, fixedVersion)
		}
	}
	return nil
}

// governingReplacement returns the replace directive that controls modPath at
// selectedVersion, or nil when none applies. Mirroring go.mod resolution, a
// directive pinned to the selected version wins over a path-wide directive.
func governingReplacement(replacements []*modfile.Replace, modPath, selectedVersion string) *modfile.Replace {
	var pinned, pathWide *modfile.Replace
	for _, rep := range replacements {
		if rep == nil || rep.Old.Path != modPath {
			continue
		}
		switch rep.Old.Version {
		case "":
			if pathWide == nil {
				pathWide = rep
			}
		case selectedVersion:
			if pinned == nil {
				pinned = rep
			}
		}
	}
	if pinned != nil {
		return pinned
	}
	return pathWide
}

// verifyUnselectedReplacements checks every replace directive that could govern
// modPath when go.mod does not require it, so the version the build selects is
// unknown. Any such directive, path-wide or pinned to a version, has to be
// provable, because the build may resolve to exactly the version it replaces.
// A go.work directive overrides go.mod directives for the same module version,
// and a path-wide go.work directive overrides all of them. The results are the
// versions put in place and whether a path-wide directive governs every version,
// in which case go.sum says nothing about the code the build compiles.
func verifyUnselectedReplacements(workReplaces, modReplaces []*modfile.Replace, modPath, fixedVersion string) (versions []string, governsAll bool, err error) {
	overridden := make(map[string]bool)
	for _, rep := range workReplaces {
		if rep == nil || rep.Old.Path != modPath {
			continue
		}
		if err := verifyReplacementVersion(rep, "go.work", modPath, fixedVersion); err != nil {
			return nil, false, err
		}
		versions = append(versions, rep.New.Version)
		overridden[rep.Old.Version] = true
		if rep.Old.Version == "" {
			governsAll = true
		}
	}
	if governsAll {
		return versions, true, nil
	}
	for _, rep := range modReplaces {
		if rep == nil || rep.Old.Path != modPath || overridden[rep.Old.Version] {
			continue
		}
		if err := verifyReplacementVersion(rep, "go.mod", modPath, fixedVersion); err != nil {
			return nil, false, err
		}
		versions = append(versions, rep.New.Version)
		if rep.Old.Version == "" {
			governsAll = true
		}
	}
	return versions, governsAll, nil
}

// goSumBuiltVersions maps module paths to the versions go.sum records full
// module contents for. A "/go.mod" line names a version that exists in the
// module graph without contributing code to the build, so it proves nothing
// about the code in the image.
func goSumBuiltVersions(goSumContent []byte) map[string][]string {
	if len(goSumContent) == 0 {
		return nil
	}
	versions := make(map[string][]string)
	for line := range strings.SplitSeq(string(goSumContent), "\n") {
		modPath, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		version, hash, ok := strings.Cut(rest, " ")
		if !ok || hash == "" || strings.HasSuffix(version, "/go.mod") {
			continue
		}
		versions[modPath] = append(versions[modPath], version)
	}
	return versions
}

// filterUpdatesInGoMod narrows updates to the modules the given module already
// referenced. The update step runs the same `go get` list against every module
// in the image, so verifying all of them against one module would fail modules
// that never depended on the vulnerable package. Modules before go 1.17 keep
// indirect dependencies out of go.mod, so those fall back to go.sum: dropping
// them would leave them unverified while still reported as patched. Callers pass
// the pre-update files so that requirements removed by the update are still
// verified rather than silently excused.
func filterUpdatesInGoMod(goModContent, goSumContent []byte, updates unversioned.LangUpdatePackages) (unversioned.LangUpdatePackages, error) {
	f, err := modfile.Parse("go.mod", goModContent, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to parse go.mod: %w", err)
	}

	present := make(map[string]struct{}, len(f.Require)+len(f.Replace))
	for _, r := range f.Require {
		if r != nil && r.Mod.Path != "" {
			present[r.Mod.Path] = struct{}{}
		}
	}
	for _, rep := range f.Replace {
		if rep != nil && rep.Old.Path != "" {
			present[rep.Old.Path] = struct{}{}
		}
	}
	// From go 1.17 on go.mod records every dependency of the build, so a go.sum
	// entry that go.mod never mentions is a stale checksum rather than a
	// dependency. Counting it would demand a version bump from a module that
	// does not use the package.
	if !goModListsAllDependencies(f) {
		for modPath := range goSumBuiltVersions(goSumContent) {
			present[modPath] = struct{}{}
		}
	}

	var applicable unversioned.LangUpdatePackages
	for _, u := range updates {
		if _, ok := present[u.Name]; ok {
			applicable = append(applicable, u)
		}
	}
	return applicable, nil
}

// goModListsAllDependencies reports whether the module's go directive selects
// the module graph pruning added in go 1.17, from which go.mod records every
// dependency of the build, direct and indirect. Before that only direct
// requirements appear, leaving go.sum as the sole record of the rest.
func goModListsAllDependencies(f *modfile.File) bool {
	if f == nil || f.Go == nil || f.Go.Version == "" {
		return false
	}
	return !isLessThanGoVersion(f.Go.Version, "1.17")
}

// unverifiedUpdateNames returns the key (see goUpdateKey) of every requested update
// that is not proven yet. pendingProofs holds, per package, the number of modules
// accountable for it that still have to be checked; a package missing from the
// map was never observed in any module and is unproven as well. A verification
// step that cannot finish must report all of them, since an unproven package
// left out of the failure list is reported as remediated.
func unverifiedUpdateNames(updates unversioned.LangUpdatePackages, pendingProofs map[string]int) []string {
	names := make([]string, 0, len(updates))
	for i := range updates {
		if remaining, tracked := pendingProofs[goUpdateKey(&updates[i])]; tracked && remaining <= 0 {
			continue
		}
		names = append(names, goUpdateKey(&updates[i]))
	}
	return names
}

// provenUpdateNames returns the keys of the requested updates that every
// module accountable for them has verified, the complement of
// unverifiedUpdateNames once verification has finished.
func provenUpdateNames(updates unversioned.LangUpdatePackages, pendingProofs map[string]int) []string {
	var names []string
	for i := range updates {
		if remaining, tracked := pendingProofs[goUpdateKey(&updates[i])]; tracked && remaining <= 0 {
			names = append(names, goUpdateKey(&updates[i]))
		}
	}
	return names
}

// unprovenGoUpdates returns the keys of the requested updates with a fixed version that no
// discovered module proved and that are not already reported as failed. Such an
// update was never checked against any go.mod or go.sum, for example because no
// module in the image depends on it, so reporting it as patched would put an
// unverified fix into the result and the VEX document.
func unprovenGoUpdates(updates unversioned.LangUpdatePackages, proven map[string]bool, failed []string) []string {
	reported := make(map[string]bool, len(failed))
	for _, name := range failed {
		reported[name] = true
	}
	var names []string
	for i := range updates {
		key := goUpdateKey(&updates[i])
		if updates[i].FixedVersion == "" || proven[key] || reported[key] {
			continue
		}
		reported[key] = true
		names = append(names, key)
	}
	return names
}

// errUnprovenGoUpdates describes updates that no module in the image proved.
func errUnprovenGoUpdates(names []string) error {
	return fmt.Errorf("no Go module in the image could verify the update for %s; the requested version cannot be shown to be applied", strings.Join(names, ", "))
}

// goWorkspace holds the parts of a go.work file that decide what a workspace
// build compiles: the member modules and the replacements the workspace forces
// on all of them.
type goWorkspace struct {
	memberDirs   []string
	replacements []*modfile.Replace
}

// errEmptyGoWorkspace means that a go.work file uses no modules.
var errEmptyGoWorkspace = errors.New("lists no module directories; cannot verify Go module updates")

// parseGoWorkspace resolves the directory of every module listed by a go.work
// file, relative to the workspace root, along with the workspace-wide replace
// directives. A workspace root has no authoritative go.mod of its own:
// requirements land in the member modules, so those are the modules to verify.
// The replacements travel with them because a go.work replace overrides the
// member modules and decides which code the build uses, so a module redirected
// there cannot be proven patched from a member's go.mod alone.
func parseGoWorkspace(goWorkContent []byte, workRoot string) (*goWorkspace, error) {
	f, err := modfile.ParseWork("go.work", goWorkContent, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to parse go.work: %w", err)
	}

	ws := &goWorkspace{replacements: f.Replace}
	for _, use := range f.Use {
		if use == nil || use.Path == "" {
			continue
		}
		dir := use.Path
		if !path.IsAbs(dir) {
			dir = path.Join(workRoot, dir)
		}
		ws.memberDirs = append(ws.memberDirs, path.Clean(dir))
	}
	if len(ws.memberDirs) == 0 {
		return nil, fmt.Errorf("go.work at %s %w", workRoot, errEmptyGoWorkspace)
	}
	return ws, nil
}

// filterGoPackages returns the Go module and binary findings that have a fix to apply.
func filterGoPackages(langUpdates unversioned.LangUpdatePackages) unversioned.LangUpdatePackages {
	var goPackages unversioned.LangUpdatePackages
	for _, pkg := range langUpdates {
		if (pkg.Type == utils.GoModules || pkg.Type == utils.GoBinary) && pkg.FixedVersion != "" {
			goPackages = append(goPackages, pkg)
		}
	}
	return goPackages
}

// validateGoUpdate rejects an update that is malformed or unsafe to put in a command.
func validateGoUpdate(u *unversioned.UpdatePackage) error {
	if u.Name == goStdlibPackage {
		if provenance.ParseGoRelease(u.FixedVersion) == "" {
			return fmt.Errorf("invalid Go release %q for %s", u.FixedVersion, u.Name)
		}
		return nil
	}
	if err := validateGoPackageName(u.Name); err != nil {
		return fmt.Errorf("package name validation failed: %w", err)
	}
	if err := validateGoVersion(u.FixedVersion); err != nil {
		return fmt.Errorf("version validation failed for %s: %w", u.Name, err)
	}
	return nil
}

// selectGoUpdates returns the updates to attempt, split by what they are about.
// Every other update gets an outcome that says why nothing is done for it.
func (gm *golangManager) selectGoUpdates(updates unversioned.LangUpdatePackages, ignoreErrors bool) (binaries, modules unversioned.LangUpdatePackages, err error) {
	var valid unversioned.LangUpdatePackages
	for i := range updates {
		u := &updates[i]
		if err := validateGoUpdate(u); err != nil {
			log.Errorf("Invalid Go update: %v", err)
			gm.recordOutcome(u, "", unversioned.TargetStatusFailed, err.Error())
			if !ignoreErrors {
				return nil, nil, err
			}
			continue
		}
		valid = append(valid, *u)
	}

	valid, downgrades := filterGoDowngrades(valid)
	for i := range downgrades {
		gm.recordOutcome(&downgrades[i], "", unversioned.TargetStatusSkipped, "the fixed version is not newer than the installed version")
	}

	optedOut := 0
	for i := range valid {
		u := &valid[i]
		switch {
		case u.Name != goStdlibPackage && u.Type == utils.GoBinary:
			binaries = append(binaries, *u)
		case u.Name != goStdlibPackage:
			modules = append(modules, *u)
		case u.Type == utils.GoModules:
			gm.recordOutcome(u, "", unversioned.TargetStatusSkipped, "Copa does not change the Go version of a go.mod file")
		case gm.toolchainPatchLevel == "":
			// Only act on stdlib vulns if the user explicitly opted in.
			optedOut++
			gm.recordOutcome(u, "", unversioned.TargetStatusSkipped, "needs a newer Go compiler, but --toolchain-patch-level is not set")
		default:
			binaries = append(binaries, *u)
		}
	}
	if optedOut > 0 {
		log.Warnf("Found %d Go stdlib vulnerabilities but --toolchain-patch-level is not set. "+
			"Use --toolchain-patch-level=patch|minor|major to rebuild the binaries with an updated Go compiler.", optedOut)
	}
	return binaries, modules, nil
}

// InstallUpdates is the main entry point for patching Go vulnerabilities. Findings
// in binaries are fixed by rebuilding the binary, findings in go.mod files by
// updating the module.
func (gm *golangManager) InstallUpdates(
	ctx context.Context,
	currentState *llb.State,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	gm.targetOutcomes, gm.reported = nil, manifest.LangUpdates

	goUpdates := filterGoPackages(manifest.LangUpdates)
	if len(goUpdates) == 0 {
		log.Debug("No Go packages found to update.")
		return currentState, nil, nil
	}

	state, err := gm.installGoUpdates(ctx, currentState, goUpdates, ignoreErrors)

	// An update without an outcome was never shown to be applied.
	type target struct{ pkgType, name, pkgPath, installed, vulnerability string }
	recorded := make(map[target]bool)
	for i := range gm.targetOutcomes {
		o := &gm.targetOutcomes[i]
		recorded[target{o.Type, o.Name, o.PkgPath, o.InstalledVersion, o.VulnerabilityID}] = true
	}
	for i := range goUpdates {
		u := &goUpdates[i]
		if !recorded[target{u.Type, u.Name, u.PkgPath, u.InstalledVersion, u.VulnerabilityID}] {
			reason := "the update was not attempted"
			if err != nil {
				reason = err.Error()
			}
			gm.recordOutcome(u, "", unversioned.TargetStatusFailed, reason)
		}
	}
	var unpatched []string
	for i := range gm.targetOutcomes {
		if gm.targetOutcomes[i].Status != unversioned.TargetStatusVerified {
			unpatched = append(unpatched, gm.targetOutcomes[i].Name)
		}
	}
	unpatched = utils.DeduplicateStringSlice(unpatched)

	if err != nil {
		log.Errorf("Failed to upgrade Go packages: %v", err)
		if !ignoreErrors {
			return currentState, unpatched, fmt.Errorf("go package upgrade operation failed: %w", err)
		}
		log.Warn("Go package upgrade operation failed but errors are ignored.")
	}
	if len(unpatched) > 0 {
		log.Infof("Go packages left unpatched in at least one place: %v", unpatched)
	}
	return state, unpatched, nil
}

// installGoUpdates applies the updates and records their outcomes. The returned
// state is usable even if the error is not nil.
func (gm *golangManager) installGoUpdates(
	ctx context.Context,
	currentState *llb.State,
	goUpdates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, error) {
	binaryUpdates, moduleUpdates, err := gm.selectGoUpdates(goUpdates, ignoreErrors)
	if err != nil {
		return currentState, err
	}

	state := currentState
	if len(binaryUpdates) > 0 {
		state, err = gm.patchGoBinaries(ctx, currentState, binaryUpdates)
		if err != nil {
			if len(moduleUpdates) == 0 {
				return currentState, err
			}
			log.Warnf("No Go binary was rebuilt, continuing with go.mod/go.sum updates: %v", err)
		}
	}
	if len(moduleUpdates) == 0 {
		return state, nil
	}

	return gm.upgradeGoModules(ctx, state, moduleUpdates, ignoreErrors)
}

// detectGo checks if the Go toolchain is available in the target image.
func (gm *golangManager) detectGo(ctx context.Context, currentState *llb.State) (bool, error) {
	checkCmd := `sh -c 'if command -v go >/dev/null 2>&1; then echo ok > ` + goCheckFile + `; fi'`
	checked := currentState.Run(
		llb.Shlex(checkCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	_, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &checked, goCheckFile)
	if err != nil {
		log.Debugf("Go toolchain not found in image: %v", err)
		return false, nil
	}

	log.Debug("Go toolchain detected in target image")
	return true, nil
}

// detectGoModules searches for go.mod files in common Go project locations.
func (gm *golangManager) detectGoModules(ctx context.Context, currentState *llb.State) ([]string, error) {
	// Strategy: Check common locations first, then do a broader search if needed
	findCmd := `sh -c 'paths=""; ` +
		// First, check common locations for go.mod
		`for dir in /app /go/src /usr/src/app /workspace /src /opt/app; do ` +
		`if [ -f "$dir/go.mod" ]; then paths="$paths $dir"; fi; ` +
		`done; ` +
		// If no go.mod found in common locations, do a broader search
		`if [ -z "$paths" ]; then ` +
		`paths=$(find /app /go /usr /opt /workspace /src -maxdepth 5 -name "go.mod" 2>/dev/null | ` +
		`xargs -r dirname | sort -u | tr "\n" " "); ` +
		`fi; ` +
		`if [ -n "$paths" ]; then echo "$paths" > ` + goModDetectFile + `; fi'`

	detected := currentState.Run(
		llb.Shlex(findCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	pathBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &detected, goModDetectFile)
	if err != nil {
		log.Debug("No go.mod files detected in image")
		return nil, nil
	}

	pathsStr := strings.TrimSpace(string(pathBytes))
	if pathsStr == "" {
		return nil, nil
	}

	paths := strings.Fields(pathsStr)
	log.Debugf("Detected go.mod files in: %v", paths)
	return paths, nil
}

// goWorkspaceLocations are common directories of a go.work file.
var goWorkspaceLocations = []string{"/app", "/go/src", "/usr/src/app", "/workspace", "/src", "/opt/app"}

// detectGoWorkspaces returns the common locations that have a go.work file. It needs no
// shell in the image.
func (gm *golangManager) detectGoWorkspaces(ctx context.Context, currentState *llb.State) ([]string, error) {
	var dirs []string
	for _, dir := range goWorkspaceLocations {
		file := path.Join(dir, "go.work")
		exists, err := common.StateFileExists(ctx, gm.config.Client, currentState, gm.config.Platform, file)
		if err != nil {
			return nil, fmt.Errorf("failed to look for %s: %w", file, err)
		}
		if exists {
			dirs = append(dirs, dir)
		}
	}
	log.Debugf("Detected go.work workspaces at: %v", dirs)
	return dirs, nil
}

// goWorkspaces are the go.work files that matter for the modules of an image.
type goWorkspaces struct {
	byDir map[string]*goWorkspace
	order []string          // keys of byDir, in the order to update them
	of    map[string]string // the workspace in which to update each module directory that has one
	// unreadable are the module directories that have to stay as they are, because the
	// metadata of the module or of its workspace cannot be read. It is empty unless
	// errors are ignored.
	unreadable map[string]bool
}

// dropUnreadable removes the workspaces with an unreadable member. The go command
// refuses them, so their other members have to stay as they are, too.
func (w *goWorkspaces) dropUnreadable() {
	for {
		i := slices.IndexFunc(w.order, func(root string) bool {
			return slices.ContainsFunc(w.byDir[root].memberDirs, func(dir string) bool { return w.unreadable[dir] })
		})
		if i < 0 {
			return
		}
		root := w.order[i]
		for _, dir := range w.byDir[root].memberDirs {
			w.unreadable[dir] = true
		}
		w.order = slices.Delete(w.order, i, i+1)
		delete(w.byDir, root)
	}
}

// findGoWorkspaces returns the workspaces of the module directories. As for the go
// command, a module belongs to the nearest go.work file in a directory above it, if
// that uses the module. A workspace in one of the searched locations counts also
// for modules it uses from elsewhere, because a build can start there.
func (gm *golangManager) findGoWorkspaces(ctx context.Context, state *llb.State, modDirs []string, ignoreErrors bool) (*goWorkspaces, error) {
	found := &goWorkspaces{byDir: make(map[string]*goWorkspace), of: make(map[string]string, len(modDirs)), unreadable: make(map[string]bool)}
	add := func(dir string, ws *goWorkspace) {
		if found.byDir[dir] == nil {
			found.byDir[dir] = ws
			found.order = append(found.order, dir)
		}
	}
	locations, err := gm.detectGoWorkspaces(ctx, state)
	if err != nil {
		return nil, err
	}
	for _, dir := range locations {
		ws, err := gm.readGoWorkspace(ctx, state, dir)
		if err == nil {
			add(path.Clean(dir), ws)
		} else if !ignoreErrors {
			return nil, err
		}
	}
	detected := slices.Clone(found.order)
	above := make(map[string]*goWorkspace) // by directory; nil without a go.work file
	broken := make(map[string]bool)        // directories whose go.work file cannot be read
	for _, modDir := range modDirs {
		for dir := path.Clean(modDir); ; dir = path.Dir(dir) {
			ws, known := above[dir]
			if !known {
				file := path.Join(dir, "go.work")
				exists, err := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, file)
				if err != nil {
					return nil, fmt.Errorf("failed to look for %s: %w", file, err)
				}
				if exists {
					ws, err = gm.readGoWorkspace(ctx, state, dir)
					if errors.Is(err, errEmptyGoWorkspace) {
						ws = &goWorkspace{}
					} else if err != nil {
						if !ignoreErrors {
							return nil, err
						}
						log.Errorf("Leaving the modules below %s as they are: %v", dir, err)
						ws, broken[dir] = &goWorkspace{}, true
					}
				}
				above[dir] = ws
			}
			if broken[dir] {
				found.unreadable[path.Clean(modDir)] = true
			}
			if ws != nil {
				if slices.Contains(ws.memberDirs, path.Clean(modDir)) {
					add(dir, ws)
					found.of[modDir] = dir
				}
				break
			}
			if dir == "/" || dir == "." {
				break
			}
		}
		if _, ok := found.of[modDir]; !ok {
			for _, dir := range detected {
				if slices.Contains(found.byDir[dir].memberDirs, path.Clean(modDir)) {
					found.of[modDir] = dir
					break
				}
			}
		}
	}
	return found, nil
}

// readGoWorkspace reads the go.work file in dir.
func (gm *golangManager) readGoWorkspace(ctx context.Context, state *llb.State, dir string) (*goWorkspace, error) {
	file := path.Join(dir, "go.work")
	content, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, state, file)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", file, err)
	}
	return parseGoWorkspace(content, dir)
}

// goModuleFiles are the metadata files of one module.
type goModuleFiles struct{ goMod, goSum []byte }

func (gm *golangManager) readGoModule(ctx context.Context, state *llb.State, dir string) (*goModuleFiles, error) {
	goMod, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, state, path.Join(dir, "go.mod"))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s/go.mod after update: %w", dir, err)
	}
	goSum, err := gm.readOptionalGoSum(ctx, state, path.Join(dir, "go.sum"))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s/go.sum after update: %w", dir, err)
	}
	return &goModuleFiles{goMod: goMod, goSum: goSum}, nil
}

// workspaceMembers parses the go.mod files of a workspace's members. updated has
// those that are not in state yet, by directory.
func (gm *golangManager) workspaceMembers(ctx context.Context, state *llb.State, ws *goWorkspace, updated map[string]*goModuleFiles) ([]*modfile.File, error) {
	var members []*modfile.File
	for _, dir := range ws.memberDirs {
		file := path.Join(dir, "go.mod")
		var content []byte
		if files := updated[dir]; files != nil {
			content = files.goMod
		} else {
			exists, err := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, file)
			if err != nil {
				return nil, fmt.Errorf("failed to look for %s: %w", file, err)
			}
			if !exists {
				continue
			}
			if content, err = buildkit.ExtractFileFromState(ctx, gm.config.Client, state, file); err != nil {
				return nil, fmt.Errorf("failed to read %s after update: %w", file, err)
			}
		}
		member, err := modfile.Parse(file, content, nil)
		if err != nil {
			return nil, fmt.Errorf("failed to parse %s after update: %w", file, err)
		}
		members = append(members, member)
	}
	return members, nil
}

// unlistedGoVersions returns the versions of modules that the go.sum files of a workspace
// name as built, if a member is older than go 1.17. The go.mod file of such a member does
// not list what its dependencies require. A checksum can be outdated, but a higher version
// that is still there cannot be ruled out without the module graph.
func (gm *golangManager) unlistedGoVersions(
	ctx context.Context, state *llb.State, root string, members []*modfile.File, updated map[string]*goModuleFiles,
) (map[string][]string, error) {
	var files []string
	for _, member := range members {
		if !goModListsAllDependencies(member) {
			files = append(files, path.Join(path.Dir(member.Syntax.Name), "go.sum"))
		}
	}
	if len(files) == 0 {
		return nil, nil
	}
	unlisted := make(map[string][]string)
	workSum := path.Join(root, "go.work.sum")
	for _, file := range append(files, workSum) {
		var content []byte
		if module := updated[path.Dir(file)]; module != nil && file != workSum {
			content = module.goSum
		} else {
			var err error
			if content, err = gm.readOptionalGoSum(ctx, state, file); err != nil {
				return nil, fmt.Errorf("failed to read %s after update: %w", file, err)
			}
		}
		for name, versions := range goSumBuiltVersions(content) {
			unlisted[name] = append(unlisted[name], versions...)
		}
	}
	return unlisted, nil
}

// workspaceGoVersions returns the versions of an updated module that a build of the
// workspace can select, or none if no member requires it. The go command builds all
// members with one version of each module, the highest that any member requires,
// and with the replacements of all. A member itself takes the place of its module.
// unlisted are the versions that a dependency can require without a member listing them.
func workspaceGoVersions(ws *goWorkspace, members []*modfile.File, unlisted map[string][]string, u *unversioned.UpdatePackage) (versions []string, err error) {
	selected := ""
	for _, member := range members {
		if member.Module != nil && member.Module.Mod.Path == u.Name {
			return nil, fmt.Errorf("module %s is the workspace member in %s, whose contents are unversioned; cannot verify that requested version %s was applied",
				u.Name, path.Dir(member.Syntax.Name), u.FixedVersion)
		}
		for _, r := range member.Require {
			if r != nil && r.Mod.Path == u.Name && (selected == "" || isLessThanGoVersion(selected, r.Mod.Version)) {
				selected = r.Mod.Version
			}
		}
	}
	highest := ""
	for _, version := range unlisted[u.Name] {
		if highest == "" || isLessThanGoVersion(highest, version) {
			highest = version
		}
	}
	if selected == "" {
		selected = highest
	}
	if selected == "" {
		return nil, nil
	}
	// A dependency that no member lists can raise the version further, to one that is
	// replaced. Without the module graph, every such replacement has to be proven.
	raised := func(replacements []*modfile.Replace, file string) error {
		for _, rep := range replacements {
			if rep != nil && rep.Old.Path == u.Name && rep.Old.Version != "" && isLessThanGoVersion(selected, rep.Old.Version) {
				if err := verifyReplacementVersion(rep, file, u.Name, u.FixedVersion); err != nil {
					return err
				}
				versions = append(versions, rep.New.Version)
			}
		}
		return nil
	}
	if err := raised(ws.replacements, "go.work"); err != nil {
		return nil, err
	}
	for _, member := range members {
		// One in go.work for the same or for all versions takes precedence.
		inUse := slices.DeleteFunc(slices.Clone(member.Replace), func(rep *modfile.Replace) bool {
			return rep == nil || governingReplacement(ws.replacements, rep.Old.Path, rep.Old.Version) != nil
		})
		if err := raised(inUse, member.Syntax.Name); err != nil {
			return nil, err
		}
	}
	rep, file := governingReplacement(ws.replacements, u.Name, selected), "go.work"
	for _, member := range members {
		if rep == nil {
			rep, file = governingReplacement(member.Replace, u.Name, selected), member.Syntax.Name
		}
	}
	if isLessThanGoVersion(selected, highest) && (rep == nil || rep.Old.Version != "") {
		versions = append(versions, highest)
	}
	if rep == nil {
		return append(versions, selected), nil
	}
	return append(versions, rep.New.Version), verifyReplacementVersion(rep, file, u.Name, u.FixedVersion)
}

// goModuleTarget is a module that has to end up with some of the updates.
type goModuleTarget struct {
	goVerifyTarget
	dir string
}

// planGoModules finds the modules that the updates concern, and their workspaces.
// With ignoreErrors, a module that cannot be read does not affect the others.
func (gm *golangManager) planGoModules(ctx context.Context, state *llb.State, updates unversioned.LangUpdatePackages, ignoreErrors bool) ([]goModuleTarget, *goWorkspaces, error) {
	detected, err := gm.detectGoModules(ctx, state)
	dirs := withReportedGoModules(detected, updates)
	if err != nil || len(dirs) == 0 {
		log.Warn("No go.mod files detected in image")
		return nil, nil, fmt.Errorf("no go.mod files detected in image; cannot update Go modules")
	}
	for i := range dirs {
		dirs[i] = path.Clean(dirs[i])
	}
	// A member of a workspace can itself be below another one.
	var workspaces *goWorkspaces
	for searched := 0; searched < len(dirs); {
		searched = len(dirs)
		if workspaces, err = gm.findGoWorkspaces(ctx, state, dirs, ignoreErrors); err != nil {
			return nil, nil, err
		}
		for _, root := range workspaces.order {
			for _, dir := range workspaces.byDir[root].memberDirs {
				if slices.Contains(dirs, dir) {
					continue
				}
				exists, err := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, path.Join(dir, "go.mod"))
				if err != nil {
					return nil, nil, fmt.Errorf("failed to look for %s/go.mod: %w", dir, err)
				}
				if exists {
					dirs = append(dirs, dir)
				}
			}
		}
	}
	for _, root := range workspaces.order {
		for _, dir := range workspaces.byDir[root].memberDirs {
			if workspaces.of[dir] == "" {
				workspaces.of[dir] = root
			}
		}
	}

	var targets []goModuleTarget
	for _, dir := range dirs {
		applicable := updatesForGoModule(updates, dir)
		if len(applicable) == 0 {
			continue
		}
		// Next to a workspace, the Go installation and the module cache are no
		// applications of their own, unless the report names a module there.
		if len(workspaces.order) > 0 && workspaces.of[dir] == "" && (strings.HasPrefix(dir, "/usr/local/go/") || strings.Contains(dir, "/pkg/mod/")) &&
			!slices.ContainsFunc(applicable, func(u unversioned.UpdatePackage) bool { return goModDir(&u) != "" }) {
			continue
		}
		if workspaces.unreadable[dir] {
			continue
		}
		found, err := gm.collectGoVerifyTargets(ctx, state, dir, false, updates)
		if err != nil {
			if !ignoreErrors {
				return nil, nil, err
			}
			log.Errorf("Leaving the module at %s as it is: %v", dir, err)
			workspaces.unreadable[dir] = true
			continue
		}
		for _, target := range found {
			if root := workspaces.of[dir]; root != "" {
				target.workReplaces = workspaces.byDir[root].replacements
			}
			targets = append(targets, goModuleTarget{goVerifyTarget: target, dir: dir})
		}
	}
	if ignoreErrors {
		for _, root := range workspaces.order {
			if _, err := gm.workspaceMembers(ctx, state, workspaces.byDir[root], nil); err != nil {
				log.Errorf("Leaving the workspace at %s as it is: %v", root, err)
				for _, dir := range workspaces.byDir[root].memberDirs {
					workspaces.unreadable[dir] = true
				}
			}
		}
	}
	workspaces.dropUnreadable()
	targets = slices.DeleteFunc(targets, func(t goModuleTarget) bool { return workspaces.unreadable[t.dir] })
	return targets, workspaces, nil
}

// verifyGoModules checks every target in the final state, whatever the update steps
// reported, and records the versions in use. It returns the keys (see goUpdateKey)
// of the updates that at least one target lacks or that no module could prove, and
// an error that says why. updated has the files that are not in state yet.
func (gm *golangManager) verifyGoModules(
	ctx context.Context, state *llb.State, targets []goModuleTarget, workspaces *goWorkspaces,
	updates unversioned.LangUpdatePackages, updated map[string]*goModuleFiles, rejected map[string]bool,
) ([]string, error) {
	gm.observedModules = make(map[string][]string, len(updates))
	members := make(map[string][]*modfile.File)
	unlisted := make(map[string]map[string][]string)
	for _, root := range workspaces.order {
		parsed, err := gm.workspaceMembers(ctx, state, workspaces.byDir[root], updated)
		if err != nil {
			return goUpdateKeys(updates), err
		}
		members[root] = parsed
		if unlisted[root], err = gm.unlistedGoVersions(ctx, state, root, parsed, updated); err != nil {
			return goUpdateKeys(updates), err
		}
	}

	var failed []string
	var reasons error
	proven := make(map[string]bool, len(updates))
	for i := range targets {
		target := &targets[i]
		if rejected[target.dir] {
			// Its go.mod file can name the fixed version, and its vendor directory another.
			failed = append(failed, goUpdateKeys(target.updates)...)
			reasons = errors.Join(reasons, fmt.Errorf("%s: the update failed, so the module stays as it is", target.goModPath))
			continue
		}
		files := updated[target.dir]
		if files == nil {
			var err error
			if files, err = gm.readGoModule(ctx, state, target.dir); err != nil {
				return goUpdateKeys(updates), err
			}
		}
		for k := range target.updates {
			u := &target.updates[k]
			key := goUpdateKey(u)
			// A build can also leave out the workspaces, which are checked below.
			observed, err := observeGoModUpdates(files.goMod, files.goSum, nil, unversioned.LangUpdatePackages{*u})
			versions := observed[key]
			// A build can start in any workspace that uses the module.
			for _, root := range workspaces.order {
				if err != nil || !slices.Contains(workspaces.byDir[root].memberDirs, target.dir) {
					continue
				}
				var selected []string
				selected, err = workspaceGoVersions(workspaces.byDir[root], members[root], unlisted[root], u)
				versions = append(versions, selected...)
			}
			if err != nil {
				failed = append(failed, key)
				reasons = errors.Join(reasons, fmt.Errorf("%s: %w", target.goModPath, err))
				continue
			}
			proven[key] = true
			gm.observedModules[key] = append(gm.observedModules[key], versions...)
		}
	}
	for dir := range workspaces.unreadable {
		// An update without a path can concern this module as well.
		failed = append(failed, goUpdateKeys(updatesForGoModule(updates, dir))...)
	}
	failed = utils.DeduplicateStringSlice(failed)
	if unproven := unprovenGoUpdates(updates, proven, failed); len(unproven) > 0 {
		failed = append(failed, unproven...)
		reasons = errors.Join(reasons, errUnprovenGoUpdates(unproven))
	}
	return failed, reasons
}

// detectVendor checks if the module at modPath has a vendor directory.
func (gm *golangManager) detectVendor(ctx context.Context, currentState *llb.State, modPath string) (bool, error) {
	modulesFile := path.Join(modPath, "vendor", "modules.txt")
	exists, err := common.StateFileExists(ctx, gm.config.Client, currentState, gm.config.Platform, modulesFile)
	if err != nil {
		return false, fmt.Errorf("failed to look for %s: %w", modulesFile, err)
	}
	return exists, nil
}

// detectGoVersion attempts to detect the Go version from the binary or go.mod.
func (gm *golangManager) detectGoVersion(ctx context.Context, currentState *llb.State) string {
	// Try to get Go version from 'go version' command
	versionCmd := `sh -c 'go version 2>/dev/null | grep -oE "go[0-9]+\.[0-9]+" | sed "s/go//" > ` + goVersionFile + `'`
	versionState := currentState.Run(
		llb.Shlex(versionCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	versionBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &versionState, goVersionFile)
	if err == nil {
		version := strings.TrimSpace(string(versionBytes))
		if version != "" {
			log.Debugf("Detected Go version: %s", version)
			return version
		}
	}

	log.Debug("Could not detect Go version, using default for tooling")
	return defaultToolingGoTag
}

// goModDir returns the module directory that a report row names through the path
// of its go.mod or go.sum file, or "" if the row has no path.
func goModDir(u *unversioned.UpdatePackage) string {
	if u.PkgPath == "" {
		return ""
	}
	p := absImagePath(u.PkgPath)
	if base := path.Base(p); base == "go.mod" || base == "go.sum" {
		p = path.Dir(p)
	}
	return p
}

// goUpdateKey identifies an update among those for other modules of the image: the
// same package can need different fixes under different module directories.
func goUpdateKey(u *unversioned.UpdatePackage) string {
	if dir := goModDir(u); dir != "" {
		return u.Name + " in " + dir
	}
	return u.Name
}

// goUpdateKeys returns the keys of updates.
func goUpdateKeys(updates unversioned.LangUpdatePackages) []string {
	keys := make([]string, len(updates))
	for i := range updates {
		keys[i] = goUpdateKey(&updates[i])
	}
	return keys
}

// updatesForGoModule returns the updates that concern the module in modDir: those
// reported for it and those reported without a path.
func updatesForGoModule(updates unversioned.LangUpdatePackages, modDir string) unversioned.LangUpdatePackages {
	var applicable unversioned.LangUpdatePackages
	for i := range updates {
		if dir := goModDir(&updates[i]); dir == "" || dir == path.Clean(modDir) {
			applicable = append(applicable, updates[i])
		}
	}
	return applicable
}

// withReportedGoModules adds the module directories named by updates to detected,
// since a module can be outside the locations that are searched.
func withReportedGoModules(detected []string, updates unversioned.LangUpdatePackages) []string {
	dirs := slices.Clone(detected)
	for i := range updates {
		if dir := goModDir(&updates[i]); dir != "" && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// upgradeGoModules updates go.mod and go.sum files and records an outcome for each update.
func (gm *golangManager) upgradeGoModules(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, error) {
	unique, err := GetUniqueLatestUpdates(updates, VersionComparer{isValidGoVersion, isLessThanGoVersion}, ignoreErrors)
	if err != nil {
		return currentState, fmt.Errorf("failed to determine unique latest Go updates: %w", err)
	}
	state, failed, err := gm.upgradePackages(ctx, currentState, unique, ignoreErrors)
	if err != nil {
		// The updated state is discarded, so the caller records every update as failed.
		return currentState, err
	}

	for i := range updates {
		u, key := &updates[i], goUpdateKey(&updates[i])
		versions := gm.observedModules[key]
		if len(versions) == 0 || slices.Contains(failed, key) {
			gm.recordOutcome(u, "", unversioned.TargetStatusFailed, "the update could not be applied and verified in go.mod or go.sum")
			continue
		}
		if seen := weakestGoVersion(u, versions); satisfiesAdvisory(u, seen) {
			gm.recordOutcome(u, seen, unversioned.TargetStatusVerified, "")
		} else {
			gm.recordOutcome(u, seen, unversioned.TargetStatusFailed, fmt.Sprintf("the build selects %s, which does not have the fix", seen))
		}
	}
	return state, nil
}

// upgradePackages updates the Go modules in the image, choosing between in-image and
// tooling strategies. It returns the keys (see goUpdateKey) of updates left unapplied.
func (gm *golangManager) upgradePackages(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	// Detect if Go toolchain exists in the target image
	goExists, err := gm.detectGo(ctx, currentState)
	if err != nil {
		log.Warnf("Go detection encountered an issue; proceeding assuming Go absent: %v", err)
		goExists = false
	}

	upgrade := gm.upgradePackagesInImage
	if goExists {
		log.Debug("Go toolchain found in target image. Updating modules in-place.")
	} else {
		log.Debug("Go toolchain not found in target image. Using tooling container strategy.")
		upgrade = gm.upgradePackagesWithTooling
	}

	// The members of a workspace whose vendor directory cannot be updated have to stay
	// as they are. Start over without them, which keeps the updates of other modules.
	excluded := make(map[string]bool)
	for {
		state, failed, err := upgrade(ctx, currentState, updates, excluded, ignoreErrors)
		var vendorErr *goVendorError
		if !ignoreErrors || !errors.As(err, &vendorErr) {
			return state, failed, err
		}
		log.Warnf("Leaving the modules %v as they are: %v", vendorErr.members, err)
		for _, dir := range vendorErr.members {
			excluded[dir] = true
		}
	}
}

// goVendorError means that the vendor directory of a workspace could not be updated.
type goVendorError struct {
	members []string
	err     error
}

func (e *goVendorError) Error() string { return e.err.Error() }
func (e *goVendorError) Unwrap() error { return e.err }

// upgradePackagesInImage updates the Go modules with the image's own Go, except for
// the module directories in excluded.
func (gm *golangManager) upgradePackagesInImage(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	excluded map[string]bool,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	targets, workspaces, err := gm.planGoModules(ctx, currentState, updates, ignoreErrors)
	if err != nil {
		return currentState, goUpdateKeys(updates), err
	}

	// Update each workspace from its root, and every other module on its own.
	state := *currentState
	done := make(map[string]bool) // whether the update of a module or workspace succeeded
	for i := range targets {
		dir := targets[i].dir
		root := workspaces.of[dir]
		if root != "" {
			dir = root
		}
		if _, tried := done[dir]; tried {
			continue
		}
		done[dir] = false
		together := []string{dir}
		if root != "" {
			together = workspaces.byDir[root].memberDirs
		}
		if slices.ContainsFunc(together, func(dir string) bool { return excluded[dir] }) {
			continue
		}
		log.Debugf("Updating Go module or workspace at %s", dir)
		newState, failed, _, err := gm.updateGoModule(ctx, &state, dir, updates, root != "", ignoreErrors)
		if err != nil {
			log.Errorf("Failed to update Go modules at %s: %v", dir, err)
			if !ignoreErrors {
				return currentState, failed, err
			}
			continue // The rejected state must not be adopted.
		}
		state = newState
		done[dir] = true
	}

	// Another workspace that uses an updated module has its own vendor directory.
	others := &goWorkspaces{byDir: workspaces.byDir}
	updated := make(map[string]*goModuleFiles)
	for i := range targets {
		dir := targets[i].dir
		if !done[workspaces.of[dir]] {
			continue
		}
		for _, root := range workspaces.order {
			if root != workspaces.of[dir] && slices.Contains(workspaces.byDir[root].memberDirs, dir) {
				updated[dir] = &goModuleFiles{}
				if !slices.Contains(others.order, root) {
					others.order = append(others.order, root)
				}
			}
		}
	}
	if len(others.order) > 0 {
		vendored, err := gm.vendorGoWorkspaces(ctx, &state, others, updated, fmt.Sprintf(toolingGoTemplate, gm.detectGoVersion(ctx, currentState)))
		if err != nil {
			return currentState, goUpdateKeys(updates), err
		}
		state = vendored
	}

	rejected := make(map[string]bool)
	for i := range targets {
		dir := targets[i].dir
		if root := workspaces.of[dir]; !done[cmp.Or(root, dir)] {
			rejected[dir] = true
		}
	}
	failed, err := gm.verifyGoModules(ctx, &state, targets, workspaces, updates, nil, rejected)
	if err != nil {
		log.Error(err)
		if !ignoreErrors {
			return currentState, failed, err
		}
	}
	return &state, failed, nil
}

// rebuildFailure captures a single Go binary rebuild failure with the
// binary path and failure reason as separate fields. Using a struct
// rather than a []string of "path: reason" strings avoids fragile
// string parsing in downstream consumers.
type rebuildFailure struct {
	binaryPath string
	reason     string
}

// String implements fmt.Stringer so that slices of rebuildFailure
// produce the same "path: reason" format as the previous []string
// accumulator when formatted with %v.
func (f rebuildFailure) String() string {
	return fmt.Sprintf("%s: %s", f.binaryPath, f.reason)
}

// goVerifyTarget pairs a module's metadata files with the subset of requested
// updates that module is accountable for, captured before the update step
// mutates them. workReplaces holds the replace directives of the go.work file
// governing the module, if any, because they override the module's own metadata.
type goVerifyTarget struct {
	goModPath       string
	goSumPath       string
	beforeGoModData []byte
	beforeGoSumData []byte
	workReplaces    []*modfile.Replace
	updates         unversioned.LangUpdatePackages
}

// readOptionalGoSum returns the contents of goSumPath, or nil when the module
// has no go.sum. A module without external dependencies ships none, so absence
// is not a failure, while a broken solve still surfaces as an error.
func (gm *golangManager) readOptionalGoSum(ctx context.Context, state *llb.State, goSumPath string) ([]byte, error) {
	exists, err := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, goSumPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", goSumPath, err)
	}
	if !exists {
		return nil, nil
	}
	return buildkit.ExtractFileFromState(ctx, gm.config.Client, state, goSumPath)
}

// collectGoVerifyTargets records which modules to verify after the update and,
// for each, the updates it already referenced. For a workspace the go.work root
// has no authoritative go.mod, so every member module is collected instead,
// carrying the workspace replacements that override them.
// Reading the pre-update files matters twice over: it scopes verification to
// modules that actually depended on the vulnerable package, and it still catches
// requirements that the update step dropped.
func (gm *golangManager) collectGoVerifyTargets(
	ctx context.Context,
	state *llb.State,
	modPath string,
	isWorkspace bool,
	updates unversioned.LangUpdatePackages,
) ([]goVerifyTarget, error) {
	modDirs := []string{modPath}
	var workReplaces []*modfile.Replace
	if isWorkspace {
		goWorkBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, state, modPath+"/go.work")
		if err != nil {
			return nil, fmt.Errorf("failed to read %s/go.work: %w", modPath, err)
		}
		ws, err := parseGoWorkspace(goWorkBytes, modPath)
		if err != nil {
			return nil, err
		}
		modDirs, workReplaces = ws.memberDirs, ws.replacements
	}

	targets := make([]goVerifyTarget, 0, len(modDirs))
	for _, modDir := range modDirs {
		goModPath, goSumPath := path.Join(modDir, "go.mod"), path.Join(modDir, "go.sum")
		goModBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, state, goModPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s before update: %w", goModPath, err)
		}
		goSumBytes, err := gm.readOptionalGoSum(ctx, state, goSumPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s before update: %w", goSumPath, err)
		}
		applicable, err := filterUpdatesInGoMod(goModBytes, goSumBytes, updatesForGoModule(updates, modDir))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", goModPath, err)
		}
		if len(applicable) == 0 {
			log.Debugf("No requested Go updates apply to %s, skipping verification", goModPath)
			continue
		}
		targets = append(targets, goVerifyTarget{
			goModPath:       goModPath,
			goSumPath:       goSumPath,
			beforeGoModData: goModBytes,
			beforeGoSumData: goSumBytes,
			workReplaces:    workReplaces,
			updates:         applicable,
		})
	}
	return targets, nil
}

// verify checks that a module has the updates, in its workspace and in a build without it.
func (t *goVerifyTarget) verify(goMod, goSum []byte, updates unversioned.LangUpdatePackages) error {
	if err := verifyGoModUpdates(goMod, goSum, nil, updates); err != nil || len(t.workReplaces) == 0 {
		return err
	}
	return verifyGoModUpdates(goMod, goSum, t.workReplaces, updates)
}

// goGetCommands returns the `go get` commands for the updates that targets still
// need. Of several updates to one module the highest version wins, and a module
// that already has the fix everywhere is left alone, because `go get` lowers a
// module when it is asked for an older version.
func goGetCommands(targets []goVerifyTarget) ([]string, error) {
	versions := make(map[string]string)
	var names []string
	for _, t := range targets {
		for _, u := range t.updates {
			if u.FixedVersion == "" {
				log.Warnf("No fixed version for %s, skipping", u.Name)
				continue
			}
			if strings.ContainsAny(u.Name, shellUnsafeChars) {
				return nil, fmt.Errorf("package name contains unsafe characters: %s", u.Name)
			}
			if strings.HasPrefix(u.Name, "-") {
				return nil, fmt.Errorf("package name cannot start with '-': %s", u.Name)
			}
			if strings.ContainsAny(u.FixedVersion, shellUnsafeChars) {
				return nil, fmt.Errorf("version contains unsafe characters: %s for package %s", u.FixedVersion, u.Name)
			}
			if t.verify(t.beforeGoModData, t.beforeGoSumData, unversioned.LangUpdatePackages{u}) == nil {
				log.Debugf("%s already has %s %s or newer", t.goModPath, u.Name, u.FixedVersion)
				continue
			}
			required := goModuleRequirement(u.Name, u.FixedVersion)
			existing, seen := versions[u.Name]
			if !seen {
				names = append(names, u.Name)
			}
			if !seen || isLessThanGoVersion(existing, required) {
				versions[u.Name] = required
			}
		}
	}
	commands := make([]string, 0, len(names))
	for _, name := range names {
		commands = append(commands, fmt.Sprintf("go get %s@%s", name, versions[name]))
	}
	return commands, nil
}

// updateGoModule updates a single Go module or workspace. On failure it returns
// the names of the packages left unpatched so callers can report them.
func (gm *golangManager) updateGoModule(
	ctx context.Context,
	currentState *llb.State,
	modPath string,
	updates unversioned.LangUpdatePackages,
	isWorkspace bool,
	ignoreErrors bool,
) (llb.State, []string, []string, error) {
	state := *currentState

	// Leave out updates for modules elsewhere, so that a failure here is not theirs.
	updates = slices.DeleteFunc(slices.Clone(updates), func(u unversioned.UpdatePackage) bool {
		dir := goModDir(&u)
		// A workspace can use modules from anywhere, and leaves out others itself.
		return dir != "" && dir != path.Clean(modPath) && !isWorkspace
	})

	// Validate modPath before shell interpolation (comes from target image filesystem)
	if strings.ContainsAny(modPath, shellUnsafeChars) {
		return state, goUpdateKeys(updates), nil, fmt.Errorf("go.mod path contains unsafe characters: %s", modPath)
	}

	// Validate input package names/versions before touching BuildKit state.
	for _, u := range updates {
		if u.FixedVersion == "" {
			continue
		}
		if strings.ContainsAny(u.Name, shellUnsafeChars) {
			return state, goUpdateKeys(updates), nil, fmt.Errorf("package name contains unsafe characters: %s", u.Name)
		}
		if strings.HasPrefix(u.Name, "-") {
			return state, goUpdateKeys(updates), nil, fmt.Errorf("package name cannot start with '-': %s", u.Name)
		}
		if strings.ContainsAny(u.FixedVersion, shellUnsafeChars) {
			return state, goUpdateKeys(updates), nil, fmt.Errorf("version contains unsafe characters: %s for package %s", u.FixedVersion, u.Name)
		}
	}

	// Record what to verify while the pre-update go.mod files are still intact.
	verifyTargets, err := gm.collectGoVerifyTargets(ctx, &state, modPath, isWorkspace, updates)
	if err != nil {
		return state, goUpdateKeys(updates), nil, err
	}
	if len(verifyTargets) == 0 {
		log.Debugf("Skipping Go module update at %s: no accountable updates in go.mod/go.sum", modPath)
		return state, nil, nil, nil
	}

	// Request ONLY updates a module is accountable for, so that unrelated
	// dependencies are never passed to `go get`. A workspace root need not be a
	// module, so each member is updated in its own directory.
	for i := range verifyTargets {
		target := &verifyTargets[i]
		dir := path.Dir(target.goModPath)
		if strings.ContainsAny(dir, shellUnsafeChars) {
			return state, goUpdateKeys(updates), nil, fmt.Errorf("go.mod path contains unsafe characters: %s", dir)
		}
		getCommands, err := goGetCommands([]goVerifyTarget{*target})
		if err != nil {
			return state, goUpdateKeys(updates), nil, err
		}
		if len(getCommands) == 0 {
			continue
		}
		// Add 'go mod tidy -e' after updates. The -e flag tolerates broken
		// upstream go.mod files (missing transitive packages, stale module
		// paths) so a CVE patch is not blocked by unrelated upstream module
		// hygiene issues. The subsequent `go build` will still fail loudly
		// if the patched module graph cannot produce a working binary.
		updateCmd := buildGoUpdateCmd(dir, strings.Join(getCommands, " && "))

		log.Debugf("Executing Go module updates: %s", updateCmd)

		state = state.Run(
			llb.Shlex(updateCmd),
			llb.WithProxy(utils.GetProxy()),
		).Root()
	}

	// Confirm the bumps survived 'go mod tidy -e' instead of trusting the exit
	// code. A workspace runs the same `go get` list in every member module, so a
	// package is proven only once every member accountable for it has been
	// checked: proving it in one member says nothing about another member that
	// still requires the vulnerable version. Any failure reports every update
	// still lacking proof, since a workspace aborts with later members unread and
	// an unreported package is treated as remediated.
	pendingProofs := make(map[string]int, len(updates))
	for _, target := range verifyTargets {
		for i := range target.updates {
			pendingProofs[goUpdateKey(&target.updates[i])]++
		}
	}
	for _, target := range verifyTargets {
		goModBytes, extractErr := buildkit.ExtractFileFromState(ctx, gm.config.Client, &state, target.goModPath)
		if extractErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("failed to read %s after update: %w", target.goModPath, extractErr)
		}
		goSumBytes, goSumErr := gm.readOptionalGoSum(ctx, &state, target.goSumPath)
		if goSumErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("failed to read %s after update: %w", target.goSumPath, goSumErr)
		}
		if dirErr := verifyGoDirectivePreserved(target.beforeGoModData, goModBytes); dirErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("go module update verification failed for %s: %w", target.goModPath, dirErr)
		}
		if verifyErr := target.verify(goModBytes, goSumBytes, target.updates); verifyErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("go module update verification failed for %s: %w", target.goModPath, verifyErr)
		}
		for i := range target.updates {
			pendingProofs[goUpdateKey(&target.updates[i])]--
		}
	}

	// Update the vendor directories. A workspace has its own, and its members can have
	// theirs for builds without the workspace.
	vendorCommands := map[string]string{path.Clean(modPath): "go mod vendor"}
	if isWorkspace {
		for i := range verifyTargets {
			vendorCommands[path.Dir(verifyTargets[i].goModPath)] = "GOWORK=off go mod vendor"
		}
		vendorCommands[path.Clean(modPath)] = "go work vendor"
	}
	for _, dir := range slices.Sorted(maps.Keys(vendorCommands)) {
		hasVendor, err := gm.detectVendor(ctx, &state, dir)
		if err != nil {
			return state, goUpdateKeys(updates), nil, err
		}
		if !hasVendor {
			continue
		}
		log.Debugf("Vendor directory detected, running %q at %s", vendorCommands[dir], dir)
		state = state.Run(
			llb.Dir(dir),
			llb.Args([]string{"sh", "-c", goVendorScript(vendorCommands[dir])}),
			llb.WithProxy(utils.GetProxy()),
		).Root()
		// Run it now, so that a failure is this module's and not that of the whole image.
		if _, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &state, path.Join(dir, "vendor", "modules.txt")); err != nil {
			return state, goUpdateKeys(updates), nil, fmt.Errorf("failed to update the vendor directory at %s: %w", dir, err)
		}
	}

	// TODO: Handle binary rebuilding
	// This would require:
	// 1. Detecting binary locations from vulnerability PkgPath
	// 2. Extracting buildinfo using 'go version -m'
	// 3. Determining main package location
	// 4. Running 'go build' with appropriate flags
	// For now, we log a warning about binaries not being rebuilt

	log.Warn("Note: Go binaries are not automatically rebuilt. Updated go.mod/go.sum only.")

	return state, nil, provenUpdateNames(updates, pendingProofs), nil
}

// upgradePackagesWithTooling handles Go module updates when the Go toolchain is not in the target image.
// This uses a golang tooling container to perform the updates, except for the module
// directories in excluded.
func (gm *golangManager) upgradePackagesWithTooling(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	excluded map[string]bool,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	// Record which updates each module is accountable for before any module is
	// touched. The same updates can concern several modules, and a module that never
	// depended on a package cannot be asked for it.
	targets, workspaces, err := gm.planGoModules(ctx, currentState, updates, ignoreErrors)
	if err != nil {
		return currentState, goUpdateKeys(updates), err
	}

	// Detect Go version (or use default)
	goVersion := gm.detectGoVersion(ctx, currentState)
	toolingImage := fmt.Sprintf(toolingGoTemplate, goVersion)

	log.Debugf("Using tooling container: %s", toolingImage)

	state := *currentState

	updated := make(map[string]*goModuleFiles, len(targets))
	rejected := maps.Clone(excluded)
	for i := range targets {
		if excluded[targets[i].dir] {
			continue
		}
		newState, files, err := gm.updateGoModuleWithTooling(ctx, &state, &targets[i], toolingImage)
		if err != nil {
			log.Errorf("Failed to update module at %s: %v", targets[i].dir, err)
			if !ignoreErrors {
				return currentState, goUpdateKeys(updates), err
			}
			rejected[targets[i].dir] = true
			continue
		}
		state = newState
		updated[targets[i].dir] = files
	}

	vendored, err := gm.vendorGoWorkspaces(ctx, &state, workspaces, updated, toolingImage)
	if err != nil {
		return currentState, goUpdateKeys(updates), err
	}
	state = vendored

	log.Warn("Note: Go binaries are not automatically rebuilt in tooling container strategy. Updated go.mod/go.sum only.")

	failed, err := gm.verifyGoModules(ctx, &state, targets, workspaces, updates, updated, rejected)
	if err != nil {
		log.Error(err)
		if !ignoreErrors {
			return currentState, failed, err
		}
	}
	return &state, failed, nil
}

// goStagePath is where a goStage is mounted in the tooling container.
const goStagePath = "/copa-go"

// goStage holds directories of the image for commands in a Go tooling container. They are
// a file system of their own, which is only mounted there. Neither a path nor a symlink in
// it can replace the tools, which every command gets unchanged.
type goStage struct{ tooling, files llb.State }

func (gm *golangManager) newGoStage(toolingImage string) *goStage {
	var opts []llb.ImageOption
	if gm.config.Platform != nil {
		opts = append(opts, llb.Platform(*gm.config.Platform))
	}
	// The image's own environment is not part of the state.
	return &goStage{tooling: llb.Image(toolingImage, opts...).AddEnv("PATH", toolingGoPath), files: llb.Scratch()}
}

// stagedGoPath returns where a goStage has a directory or file of the image. Everything
// keeps its place next to the others, for relative paths. An absolute path in a go.mod or
// go.work file does not resolve there, so that such a module cannot be updated.
func stagedGoPath(name string) string { return path.Join("/src", path.Join("/", name)) }

// add copies a directory of the image.
func (s *goStage) add(state llb.State, dir string, info *llb.CopyInfo) { //nolint:gocritic // llb.State is passed by value.
	info.CreateDestPath, info.CopyDirContentsOnly = true, true
	s.files = s.files.File(llb.Copy(state, dir, stagedGoPath(dir), info))
}

// workDir returns the directory in the tooling container.
func (s *goStage) workDir(dir string) string { return path.Join(goStagePath, stagedGoPath(dir)) }

// run runs a command in a directory and keeps what it changes in the stage.
func (s *goStage) run(dir string, command llb.RunOption) {
	s.files = s.tooling.Dir(s.workDir(dir)).Run(command, llb.WithProxy(utils.GetProxy())).AddMount(goStagePath, s.files)
}

// vendorGoWorkspaces replaces the vendor directory next to each go.work file whose
// members were updated. The go command refuses one that does not match them.
func (gm *golangManager) vendorGoWorkspaces(
	ctx context.Context, currentState *llb.State, workspaces *goWorkspaces, updated map[string]*goModuleFiles, toolingImage string,
) (llb.State, error) {
	state := *currentState
	for _, root := range workspaces.order {
		members := workspaces.byDir[root].memberDirs
		if !slices.ContainsFunc(members, func(dir string) bool { return updated[dir] != nil }) {
			continue
		}
		vendorDir := path.Join(root, "vendor")
		modulesFile := path.Join(vendorDir, "modules.txt")
		exists, err := common.StateFileExists(ctx, gm.config.Client, &state, gm.config.Platform, modulesFile)
		if err != nil {
			return llb.State{}, fmt.Errorf("failed to look for %s: %w", modulesFile, err)
		}
		if !exists {
			continue
		}
		log.Debugf("Updating the vendor directory of the workspace at %s using tooling container", root)
		// The paths in go.work can be relative.
		stage := gm.newGoStage(toolingImage)
		stage.add(state, root, &llb.CopyInfo{IncludePatterns: []string{"go.work", "go.work.sum"}})
		local, err := gm.localGoReplacements(ctx, &state, root, workspaces.byDir[root].replacements)
		if err != nil {
			return llb.State{}, err
		}
		modules, err := gm.workspaceMembers(ctx, &state, workspaces.byDir[root], nil)
		if err != nil {
			return llb.State{}, err
		}
		for _, module := range modules {
			dirs, err := gm.localGoReplacements(ctx, &state, path.Dir(module.Syntax.Name), module.Replace)
			if err != nil {
				return llb.State{}, err
			}
			local = append(local, dirs...)
		}
		for _, dir := range utils.DeduplicateStringSlice(append(local, members...)) {
			stage.add(state, dir, &llb.CopyInfo{})
		}
		stage.run(root, llb.Args([]string{"sh", "-c", goVendorScript("go work vendor")}))
		if _, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &stage.files, stagedGoPath(modulesFile)); err != nil {
			// The members do not match the vendored sources, so none of them can be kept.
			return llb.State{}, &goVendorError{members: members, err: fmt.Errorf("failed to update the vendor directory of the workspace at %s: %w", root, err)}
		}
		state = state.File(llb.Rm(vendorDir).Copy(stage.files, stagedGoPath(vendorDir), vendorDir, &llb.CopyInfo{CreateDestPath: true, CopyDirContentsOnly: true}))
	}
	return state, nil
}

// localGoReplacements returns the directories in the image that take the place of a
// module by the replace lines of a go.mod or go.work file in baseDir.
func (gm *golangManager) localGoReplacements(ctx context.Context, state *llb.State, baseDir string, replaces []*modfile.Replace) ([]string, error) {
	var dirs []string
	for _, replace := range replaces {
		dir := replace.New.Path
		if replace.New.Version != "" || !modfile.IsDirectoryPath(dir) {
			continue
		}
		if !path.IsAbs(dir) {
			dir = path.Join(baseDir, dir)
		}
		dir = path.Clean(dir)
		exists, err := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, path.Join(dir, "go.mod"))
		if err != nil {
			return nil, fmt.Errorf("failed to look for %s/go.mod: %w", dir, err)
		}
		if exists && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs, nil
}

// updateGoModuleWithTooling updates one module in a container of toolingImage. It
// returns the state with the updated files, and the go.mod and go.sum files themselves.
func (gm *golangManager) updateGoModuleWithTooling(
	ctx context.Context, currentState *llb.State, target *goModuleTarget, toolingImage string,
) (llb.State, *goModuleFiles, error) {
	state, modPath := *currentState, target.dir
	// The path is interpolated into a shell command further down.
	if strings.ContainsAny(modPath, shellUnsafeChars) {
		return llb.State{}, nil, fmt.Errorf("go.mod path contains unsafe characters: %s", modPath)
	}
	log.Debugf("Updating Go module at %s using tooling container", modPath)

	// A replacement with a relative path needs the module at its place next to it.
	stage := gm.newGoStage(toolingImage)
	parsed, err := modfile.Parse(target.goModPath, target.beforeGoModData, nil)
	if err != nil {
		return llb.State{}, nil, fmt.Errorf("failed to parse %s: %w", target.goModPath, err)
	}
	local, err := gm.localGoReplacements(ctx, &state, modPath, parsed.Replace)
	if err != nil {
		return llb.State{}, nil, err
	}
	for _, dir := range local {
		stage.add(state, dir, &llb.CopyInfo{})
	}

	// The Go source, if the image has it, says which requirements are in use.
	stage.add(state, modPath, &llb.CopyInfo{
		AllowWildcard:      true,
		AllowEmptyWildcard: true,
		// A nested go.mod file shows that the source below it is another module.
		IncludePatterns: []string{"go.mod", "go.sum", "**/go.mod", "**/*.go"},
	})

	// Build update commands ONLY for this module's accountable updates so
	// unrelated dependencies are never passed to `go get`.
	getCommands, err := goGetCommands([]goVerifyTarget{target.goVerifyTarget})
	if err != nil {
		return llb.State{}, nil, err
	}
	if len(getCommands) > 0 {
		// -e tolerates broken upstream go.mod files; see comment in the
		// primary updateCmd above.
		updateCmd := buildGoUpdateCmd(stage.workDir(modPath), strings.Join(getCommands, " && "))

		log.Debugf("Executing in tooling container: %s", updateCmd)

		stage.run(modPath, llb.Shlex(updateCmd))
	}

	// Confirm the bumps survived 'go mod tidy -e' and the go directive was
	// preserved.
	goModBytes, extractErr := buildkit.ExtractFileFromState(ctx, gm.config.Client, &stage.files, stagedGoPath(modPath+"/go.mod"))
	if extractErr != nil {
		return llb.State{}, nil, fmt.Errorf("failed to read go.mod after update at %s: %w", modPath, extractErr)
	}
	goSumBytes, goSumErr := gm.readOptionalGoSum(ctx, &stage.files, stagedGoPath(modPath+"/go.sum"))
	if goSumErr != nil {
		return llb.State{}, nil, fmt.Errorf("failed to read go.sum after update at %s: %w", modPath, goSumErr)
	}
	if dirErr := verifyGoDirectivePreserved(target.beforeGoModData, goModBytes); dirErr != nil {
		return llb.State{}, nil, fmt.Errorf("go module update verification failed at %s: %w", modPath, dirErr)
	}
	if verifyErr := target.verify(goModBytes, goSumBytes, target.updates); verifyErr != nil {
		return llb.State{}, nil, fmt.Errorf("go module update verification failed at %s: %w", modPath, verifyErr)
	}

	// Check if vendor exists in original and update if so
	hasVendor, err := gm.detectVendor(ctx, &state, modPath)
	if err != nil {
		return llb.State{}, nil, err
	}
	if hasVendor {
		log.Debug("Vendor directory detected, running 'go mod vendor' in tooling container")
		stage.run(modPath, llb.Args([]string{"sh", "-c", goVendorScript("go mod vendor")}))

		// Replace the vendor directory
		state = state.File(
			llb.Rm(modPath+"/vendor").Copy(stage.files, stagedGoPath(modPath+"/vendor"), modPath+"/vendor", &llb.CopyInfo{
				CopyDirContentsOnly: true,
				CreateDestPath:      true,
			}),
		)
	}

	// Copy updated go.mod and go.sum back to target
	state = state.File(
		llb.Copy(stage.files, stagedGoPath(modPath+"/go.mod"), modPath+"/go.mod", &llb.CopyInfo{}),
	)
	state = state.File(
		llb.Copy(stage.files, stagedGoPath(modPath+"/go.sum"), modPath+"/go.sum", &llb.CopyInfo{
			AllowWildcard: true,
		}),
	)
	// Run everything now, so that a failure is this module's and not that of the image.
	definition, err := state.Marshal(ctx)
	if err == nil {
		_, err = gm.config.Client.Solve(ctx, gwclient.SolveRequest{Definition: definition.ToPB(), Evaluate: true})
	}
	if err != nil {
		return llb.State{}, nil, fmt.Errorf("failed to replace the files of the module at %s: %w", modPath, err)
	}
	return state, &goModuleFiles{goMod: goModBytes, goSum: goSumBytes}, nil
}

// extractOCISourceLabel reads org.opencontainers.image.source from the image's OCI config labels.
// Returns empty string if the label is not present or the config can't be parsed.
func extractOCISourceLabel(config *buildkit.Config) string {
	if config == nil || len(config.ConfigData) == 0 {
		return ""
	}

	var imageConfig struct {
		Config struct {
			Labels map[string]string `json:"labels"`
		} `json:"config"`
	}
	if err := json.Unmarshal(config.ConfigData, &imageConfig); err != nil {
		log.Debugf("Could not parse image config for OCI labels: %v", err)
		return ""
	}

	source := imageConfig.Config.Labels["org.opencontainers.image.source"]
	if source != "" {
		log.Debugf("Found OCI label org.opencontainers.image.source: %s", source)
	}
	return source
}

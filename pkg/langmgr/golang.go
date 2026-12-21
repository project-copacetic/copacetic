package langmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"strings"

	"github.com/moby/buildkit/client/llb"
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

const (
	goCheckFile        = "/copa-go-check"
	goModDetectFile    = "/copa-go-mod-paths"
	goWorkDetectFile   = "/copa-go-work-path"
	goVendorDetectFile = "/copa-go-vendor-check"
	goVersionFile      = "/copa-go-version"
	// defaultToolingGoTag is the fallback Docker tag when Go version can't be
	// detected from the image. Uses "1" to always get the latest stable Go 1.x.
	defaultToolingGoTag = "1"
	toolingGoTemplate   = "docker.io/library/golang:%s"
)

type goBinaryTarget struct{ name, path string }

type golangManager struct {
	config              *buildkit.Config
	workingFolder       string
	toolchainPatchLevel string
	libraryPatchLevel   string
	goVCSURL            string
	imageRef            string
	targetOutcomes      []unversioned.TargetOutcome
	reportedGoVersions  map[string]string
	binaryFixes         map[goBinaryTarget][]string
}

// Binary updates need positive, path-specific evidence. Source modules still
// use the existing go.mod/workspace proof and failure list.
func (gm *golangManager) HandledPackageTypes() []string {
	return []string{utils.GoBinary}
}

func (gm *golangManager) LastTargetOutcomes() []unversioned.TargetOutcome {
	return gm.targetOutcomes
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

func nonNewerGoTarget(u *unversioned.UpdatePackage) bool {
	return u.InstalledVersion != "" && u.FixedVersion != "" &&
		isValidGoVersion(u.InstalledVersion) && isValidGoVersion(u.FixedVersion) &&
		!isLessThanGoVersion(u.InstalledVersion, u.FixedVersion)
}

// filterGoDowngrades drops updates whose reported fixed version is not newer than
// the installed version. A stale advisory would otherwise downgrade a module that
// has already been patched. Updates with missing or unparsable versions are kept
// so that existing behavior is unchanged. The names of the skipped updates are
// returned so callers can report them as unpatched: the image is left unchanged
// for those modules, so they must not end up in the validated updates that feed
// the VEX document.
func filterGoDowngrades(updates unversioned.LangUpdatePackages) (unversioned.LangUpdatePackages, []string) {
	filtered := make(unversioned.LangUpdatePackages, 0, len(updates))
	var skipped []string
	for _, u := range updates {
		if nonNewerGoTarget(&u) {
			log.Warnf("Skipping Go module %s: installed version %s is not older than fixed version %s", u.Name, u.InstalledVersion, u.FixedVersion)
			skipped = append(skipped, u.Name)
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
func buildGoUpdateCmd(modPath, allGetCmd string) string {
	return fmt.Sprintf(`sh -c 'cd %s && %s && go mod tidy -e'`, modPath, allGetCmd)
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
	hasTargets := false
	for _, u := range updates {
		if u.FixedVersion != "" {
			hasTargets = true
			break
		}
	}
	if !hasTargets {
		return nil
	}

	f, err := modfile.Parse("go.mod", goModContent, nil)
	if err != nil {
		return fmt.Errorf("failed to parse go.mod after update: %w", err)
	}

	required := make(map[string]string, len(f.Require))
	for _, r := range f.Require {
		if r != nil && r.Mod.Path != "" {
			required[r.Mod.Path] = r.Mod.Version
		}
	}
	builtVersions := goSumBuiltVersions(goSumContent)

	for _, u := range updates {
		if u.FixedVersion == "" {
			continue
		}

		requiredVersion, inGoMod := required[u.Name]

		// A go.work replace overrides every member module, so it governs what
		// the workspace build compiles no matter what the member's go.mod says.
		if rep := governingReplacement(workReplaces, u.Name, requiredVersion); rep != nil {
			if err := verifyReplacementVersion(rep, "go.work", u.Name, u.FixedVersion); err != nil {
				return err
			}
			continue
		}

		if !inGoMod {
			// go.mod does not record which version the build selects for this
			// module, so a version-qualified replacement may be the one in effect
			// even though go.sum, which has no entry for local contents, lists
			// only patched versions. Every replacement that could govern the
			// module has to be provable before go.sum is consulted.
			governsAll, err := verifyUnselectedReplacements(workReplaces, f.Replace, u.Name, u.FixedVersion)
			if err != nil {
				return err
			}
			if governsAll {
				continue
			}
			if err := verifyGoSumVersions(builtVersions[u.Name], u.Name, u.FixedVersion); err != nil {
				return err
			}
			continue
		}

		if rep := governingReplacement(f.Replace, u.Name, requiredVersion); rep != nil {
			if err := verifyReplacementVersion(rep, "go.mod", u.Name, u.FixedVersion); err != nil {
				return err
			}
			continue
		}
		if isLessThanGoVersion(requiredVersion, u.FixedVersion) {
			return fmt.Errorf("module %s is at %s in go.mod after update, expected %s or newer", u.Name, requiredVersion, u.FixedVersion)
		}
	}

	return nil
}

// verifyGoModNoDowngrades checks that no module in go.mod was downgraded.
// Go MVS legitimately raises indirect transitive dependencies when a fix
// requires a higher minimum version, whereas a downgrade is always unauthorized.
func verifyGoModNoDowngrades(beforeGoMod, afterGoMod []byte) error {
	beforeInv, err := ParseGoModInventory(beforeGoMod)
	if err != nil {
		return fmt.Errorf("failed to parse pre-update go.mod inventory: %w", err)
	}
	afterInv, err := ParseGoModInventory(afterGoMod)
	if err != nil {
		return fmt.Errorf("failed to parse post-update go.mod inventory: %w", err)
	}
	goCmp := VersionComparer{isValidGoVersion, isLessThanGoVersion}
	violations := DiffPackageInventory(beforeInv, afterInv, nil, goCmp, nil)
	var downgrades []InventoryViolation
	for _, v := range violations {
		if v.Kind == ViolationDowngrade {
			downgrades = append(downgrades, v)
		}
	}
	return FormatInventoryViolations("go", downgrades)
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
// and a path-wide go.work directive overrides all of them. The result reports
// whether a path-wide directive governs every version, in which case go.sum
// says nothing about the code the build compiles.
func verifyUnselectedReplacements(workReplaces, modReplaces []*modfile.Replace, modPath, fixedVersion string) (bool, error) {
	overridden := make(map[string]bool)
	governsAll := false
	for _, rep := range workReplaces {
		if rep == nil || rep.Old.Path != modPath {
			continue
		}
		if err := verifyReplacementVersion(rep, "go.work", modPath, fixedVersion); err != nil {
			return false, err
		}
		overridden[rep.Old.Version] = true
		if rep.Old.Version == "" {
			governsAll = true
		}
	}
	if governsAll {
		return true, nil
	}
	for _, rep := range modReplaces {
		if rep == nil || rep.Old.Path != modPath || overridden[rep.Old.Version] {
			continue
		}
		if err := verifyReplacementVersion(rep, "go.mod", modPath, fixedVersion); err != nil {
			return false, err
		}
		if rep.Old.Version == "" {
			governsAll = true
		}
	}
	return governsAll, nil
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

// unverifiedUpdateNames returns the names of every requested update that is not
// proven yet. pendingProofs holds, per package, the number of modules
// accountable for it that still have to be checked; a package missing from the
// map was never observed in any module and is unproven as well. A verification
// step that cannot finish must report all of them, since an unproven package
// left out of the failure list is reported as remediated.
func unverifiedUpdateNames(updates unversioned.LangUpdatePackages, pendingProofs map[string]int) []string {
	names := make([]string, 0, len(updates))
	for _, u := range updates {
		if remaining, tracked := pendingProofs[u.Name]; tracked && remaining <= 0 {
			continue
		}
		names = append(names, u.Name)
	}
	return names
}

// provenUpdateNames returns the names of the requested updates that every
// module accountable for them has verified, the complement of
// unverifiedUpdateNames once verification has finished.
func provenUpdateNames(updates unversioned.LangUpdatePackages, pendingProofs map[string]int) []string {
	var names []string
	for _, u := range updates {
		if remaining, tracked := pendingProofs[u.Name]; tracked && remaining <= 0 {
			names = append(names, u.Name)
		}
	}
	return names
}

// unprovenGoUpdates returns the requested updates with a fixed version that no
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
	for _, u := range updates {
		if u.FixedVersion == "" || proven[u.Name] || reported[u.Name] {
			continue
		}
		reported[u.Name] = true
		names = append(names, u.Name)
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
		return nil, fmt.Errorf("go.work at %s lists no module directories; cannot verify Go module updates", workRoot)
	}
	return ws, nil
}

// filterGoPackages filters for Go module and binary packages.
// Returns the non-stdlib Go packages and the minimum Go version needed to fix
// stdlib vulnerabilities (empty string if none). Stdlib vulns are fixed by
// rebuilding with a newer Go compiler, not by go get.
func filterGoPackages(langUpdates unversioned.LangUpdatePackages) (unversioned.LangUpdatePackages, string) {
	var goPackages unversioned.LangUpdatePackages
	stdlibFixedVersion := ""
	for _, pkg := range langUpdates {
		if pkg.Type == utils.GoModules || pkg.Type == utils.GoBinary {
			if pkg.Name == goStdlibPackage {
				fixVer := cleanGoVersion(pkg.FixedVersion)
				if fixVer != "" && (stdlibFixedVersion == "" || isLessThanGoVersion(stdlibFixedVersion, fixVer)) {
					stdlibFixedVersion = fixVer
				}
				log.Debugf("Found stdlib vulnerability: %s → %s (will fix via Go compiler upgrade)", pkg.InstalledVersion, pkg.FixedVersion)
				continue
			}
			goPackages = append(goPackages, pkg)
			log.Debugf("filterGoPackages: keeping %s@%s → %s (type=%s, path=%s)", pkg.Name, pkg.InstalledVersion, pkg.FixedVersion, pkg.Type, pkg.PkgPath)
		}
	}
	return goPackages, stdlibFixedVersion
}

// InstallUpdates is the main entry point for patching Go module vulnerabilities.
// It handles both go.mod updates and binary rebuilding where possible.
func (gm *golangManager) InstallUpdates(
	ctx context.Context,
	currentState *llb.State,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	var errPkgsReported []string

	gm.targetOutcomes = nil
	gm.libraryPatchLevel = manifest.LibraryPatchLevel
	gm.reportedGoVersions = collectGoBinaryVersions(manifest.LangUpdates)
	gm.binaryFixes = make(map[goBinaryTarget][]string)
	var goUpdates unversioned.LangUpdatePackages
	for _, u := range manifest.LangUpdates {
		if (u.Type != utils.GoModules && u.Type != utils.GoBinary) || u.FixedVersion == "" {
			continue
		}
		if u.Name == goStdlibPackage {
			if gm.toolchainPatchLevel == "" || u.Type != utils.GoBinary {
				log.Warn("Skipping stdlib update: requires a binary target and --toolchain-patch-level")
				errPkgsReported = append(errPkgsReported, u.Name)
				continue
			}
		} else if err := validateGoPackageName(u.Name); err != nil {
			if !ignoreErrors {
				return currentState, []string{u.Name}, err
			}
			errPkgsReported = append(errPkgsReported, u.Name)
			continue
		}
		if err := validateGoVersion(u.FixedVersion); err != nil {
			if !ignoreErrors {
				return currentState, []string{u.Name}, err
			}
			errPkgsReported = append(errPkgsReported, u.Name)
			continue
		}
		// Installation deduplicates by name and path. Keep each selected
		// advisory separate: different release lines can have different fixes.
		if u.Type == utils.GoBinary && u.AdvisoryFixedVersions != "" {
			k := goBinaryTarget{u.Name, u.PkgPath}
			gm.binaryFixes[k] = append(gm.binaryFixes[k], u.AdvisoryFixedVersions)
		}
		goUpdates = append(goUpdates, u)
	}
	updatesToAttempt, err := GetUniqueLatestUpdates(goUpdates, VersionComparer{isValidGoVersion, isLessThanGoVersion}, ignoreErrors)
	if err != nil {
		return currentState, getPackageNames(goUpdates), err
	}
	updatesToAttempt, skipped := filterGoDowngrades(updatesToAttempt)
	errPkgsReported = append(errPkgsReported, skipped...)
	if len(updatesToAttempt) == 0 {
		return currentState, errPkgsReported, nil
	}

	// Perform the upgrade
	updatedImageState, failedPkgs, upgradeErr := gm.upgradePackages(ctx, currentState, updatesToAttempt, ignoreErrors)
	if upgradeErr != nil {
		log.Errorf("Failed to upgrade Go packages: %v", upgradeErr)
		errPkgsReported = append(errPkgsReported, failedPkgs...)
		if !ignoreErrors {
			return currentState, errPkgsReported, fmt.Errorf("go package upgrade operation failed: %w", upgradeErr)
		}
		log.Warnf("Go package upgrade operation failed but errors are ignored.")
		return updatedImageState, errPkgsReported, nil
	}

	errPkgsReported = append(errPkgsReported, failedPkgs...)

	if len(errPkgsReported) > 0 {
		log.Debugf("Go packages with issues: %v", errPkgsReported)
	} else {
		log.Debug("All Go packages prepared for update.")
	}

	return updatedImageState, errPkgsReported, nil
}

// getPackageNames extracts package names from update packages for logging.
func getPackageNames(updates unversioned.LangUpdatePackages) []string {
	names := make([]string, len(updates))
	for i, u := range updates {
		names[i] = u.Name
	}
	return names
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

// detectGoWorkspace checks for go.work files (Go 1.18+ workspaces).
func (gm *golangManager) detectGoWorkspace(ctx context.Context, currentState *llb.State) (string, error) {
	findCmd := `sh -c 'for dir in /app /go/src /usr/src/app /workspace /src /opt/app; do ` +
		`if [ -f "$dir/go.work" ]; then echo "$dir" > ` + goWorkDetectFile + `; exit 0; fi; ` +
		`done'`

	detected := currentState.Run(
		llb.Shlex(findCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	pathBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &detected, goWorkDetectFile)
	if err != nil {
		log.Debug("No go.work file detected")
		return "", nil
	}

	workPath := strings.TrimSpace(string(pathBytes))
	if workPath != "" {
		log.Debugf("Detected go.work workspace at: %s", workPath)
	}
	return workPath, nil
}

// detectVendor checks if a vendor directory exists at the given module path.
func (gm *golangManager) detectVendor(ctx context.Context, currentState *llb.State, modPath string) (bool, error) {
	// Defense-in-depth: validate modPath even though callers should also validate.
	if strings.ContainsAny(modPath, shellUnsafeChars) {
		return false, fmt.Errorf("modPath contains unsafe characters: %s", modPath)
	}
	checkCmd := fmt.Sprintf(`sh -c 'if [ -d "%s/vendor" ]; then echo ok > %s; fi'`, modPath, goVendorDetectFile)
	checked := currentState.Run(
		llb.Shlex(checkCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	_, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, &checked, goVendorDetectFile)
	if err != nil {
		return false, nil
	}

	log.Debugf("Vendor directory detected at %s/vendor", modPath)
	return true, nil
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

// upgradePackages handles the main upgrade logic, choosing between in-image and tooling strategies.
func (gm *golangManager) upgradePackages(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	var binaryUpdates, modUpdates unversioned.LangUpdatePackages
	for _, u := range updates {
		if u.Type == utils.GoBinary {
			binaryUpdates = append(binaryUpdates, u)
		} else {
			modUpdates = append(modUpdates, u)
		}
	}
	var failedPackages []string
	if len(binaryUpdates) > 0 {
		next, failed, err := gm.attemptBinaryRebuild(ctx, currentState, binaryUpdates)
		if len(modUpdates) == 0 {
			return next, failed, err
		}
		if err != nil && !ignoreErrors {
			return currentState, failed, err
		}
		currentState = next
		failedPackages = append(failedPackages, failed...)
	}
	updates = modUpdates

	// Detect if Go toolchain exists in the target image
	goExists, err := gm.detectGo(ctx, currentState)
	if err != nil {
		log.Warnf("Go detection encountered an issue; proceeding assuming Go absent: %v", err)
		goExists = false
	}

	if !goExists {
		log.Debug("Go toolchain not found in target image. Using tooling container strategy.")
		toolingState, toolingFailed, toolingErr := gm.upgradePackagesWithTooling(ctx, currentState, updates, ignoreErrors)
		failedPackages = append(failedPackages, toolingFailed...)
		return toolingState, utils.DeduplicateStringSlice(failedPackages), toolingErr
	}

	log.Debug("Go toolchain found in target image. Updating modules in-place.")

	// Detect go.mod locations
	goModPaths, err := gm.detectGoModules(ctx, currentState)
	if err != nil || len(goModPaths) == 0 {
		log.Warn("No go.mod files detected in image")
		for _, u := range updates {
			failedPackages = append(failedPackages, u.Name)
		}
		return currentState, failedPackages, fmt.Errorf("no go.mod files detected in image; cannot update Go modules")
	}

	// Check for workspace
	workspacePath, _ := gm.detectGoWorkspace(ctx, currentState)

	state := *currentState
	// Proof is collected across modules: without a workspace every module is
	// updated on its own, so a package is proven as long as the modules that
	// depend on it verified it, and unproven if none of them did.
	proven := make(map[string]bool, len(updates))

	// If workspace exists, update from workspace root
	if workspacePath != "" {
		log.Debugf("Updating Go workspace at %s", workspacePath)
		var modFailedPkgs, modProvenPkgs []string
		var newState llb.State
		newState, modFailedPkgs, modProvenPkgs, err = gm.updateGoModule(ctx, &state, workspacePath, updates, true, ignoreErrors)
		if err != nil {
			log.Errorf("Failed to update workspace: %v", err)
			// Report the affected packages either way: with errors ignored they
			// must still surface as unpatched instead of being claimed as fixed,
			// and the rejected workspace state must not be adopted.
			failedPackages = append(failedPackages, modFailedPkgs...)
			if !ignoreErrors {
				return currentState, failedPackages, err
			}
		} else {
			state = newState
			for _, name := range modProvenPkgs {
				proven[name] = true
			}
		}
	} else {
		// Update each module independently
		for _, modPath := range goModPaths {
			log.Debugf("Updating Go module at %s", modPath)
			newState, modFailedPkgs, modProvenPkgs, modErr := gm.updateGoModule(ctx, &state, modPath, updates, false, ignoreErrors)
			if modErr != nil {
				log.Errorf("Failed to update module at %s: %v", modPath, modErr)
				failedPackages = append(failedPackages, modFailedPkgs...)
				if !ignoreErrors {
					return currentState, failedPackages, modErr
				}
				continue
			}
			state = newState
			for _, name := range modProvenPkgs {
				proven[name] = true
			}
		}
	}

	if unproven := unprovenGoUpdates(updates, proven, failedPackages); len(unproven) > 0 {
		unprovenErr := errUnprovenGoUpdates(unproven)
		log.Error(unprovenErr)
		failedPackages = append(failedPackages, unproven...)
		if !ignoreErrors {
			return currentState, failedPackages, unprovenErr
		}
	}

	return &state, failedPackages, nil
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

// Retain compiler metadata for dependency-only fallback even when stdlib
// updates are filtered out. Never borrow the compiler version of another path.
func collectGoBinaryVersions(rows unversioned.LangUpdatePackages) map[string]string {
	versions := make(map[string]string)
	for _, u := range rows {
		if u.Type != utils.GoBinary || u.Name != goStdlibPackage || u.PkgPath == "" || u.InstalledVersion == "" {
			continue
		}
		key := "/" + strings.TrimPrefix(u.PkgPath, "/")
		v := strings.TrimPrefix(u.InstalledVersion, "v")
		if prev, ok := versions[key]; ok && prev != v {
			v = ""
		}
		versions[key] = v
	}
	return versions
}

// buildSyntheticBinaryInfo supplies fallback metadata for --go-vcs-url.
func buildSyntheticBinaryInfo(binaryPaths []string, goVCSURL string, goVersion string) []*provenance.BinaryInfo {
	var binaries []*provenance.BinaryInfo

	for _, p := range binaryPaths {
		path := p
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}

		// Derive module path from VCS URL (e.g., "https://github.com/org/repo@ref" -> "github.com/org/repo")
		modulePath := ""
		if i := strings.LastIndex(goVCSURL, "@"); i > 0 {
			modulePath = strings.TrimPrefix(goVCSURL[:i], "https://")
		}

		log.Infof("  Synthetic binary: %s (module: %s)", path, modulePath)
		release, experiments := provenance.SplitGoVersion(goVersion)
		settings := map[string]string{"CGO_ENABLED": "0"}
		if experiments != "" {
			settings["GOEXPERIMENT"] = experiments
		}
		binaries = append(binaries, &provenance.BinaryInfo{
			Path:          path,
			GoVersion:     release, // from stdlib InstalledVersion or empty
			ModulePath:    modulePath,
			Dependencies:  make(map[string]string),
			BuildSettings: settings,
			VCS:           make(map[string]string),
			FileMode:      "0755",
			FileOwner:     "0:0",
			Synthetic:     true,
		})
	}
	return binaries
}

func unsupportedBinaryModule(name string) bool {
	return strings.HasPrefix(name, "k8s.io/kubernetes")
}

func goBinaryPath(reported string) string {
	p := "/" + strings.TrimPrefix(reported, "/")
	if p == "/" || path.Clean(p) != p {
		return ""
	}
	return p
}

// buildBinaryUpdateMap collects the module requirements for one binary. Versions are normalized the same way the
// in-image `go get` path normalizes them: a missing 'v' prefix is added and
// pre-modules major>=2 dependencies gain the +incompatible build tag, since the
// rebuild writes these values straight into go.mod requirements.
func buildBinaryUpdateMap(updates unversioned.LangUpdatePackages) map[string]string {
	updateMap := make(map[string]string)
	log.Debugf("[updateMap] building from %d updates", len(updates))
	for _, update := range updates {
		if update.FixedVersion == "" {
			log.Debugf("Skipping %s: no fixed version available", update.Name)
			continue
		}

		// k8s.io/kubernetes has hundreds of replace directives and requires
		// careful version coordination - skip for now
		if unsupportedBinaryModule(update.Name) {
			log.Warnf("Skipping %s: k8s.io/kubernetes requires careful version coordination", update.Name)
			continue
		}

		version := update.FixedVersion
		if !strings.HasPrefix(version, "v") {
			version = "v" + version
		}
		// Absolute and relative report paths can share one rebuild. Keep the
		// highest pin without collapsing their separate advisory checks.
		if current := updateMap[update.Name]; current == "" || isLessThanGoVersion(current, version) {
			updateMap[update.Name] = appendIncompatibleIfNeeded(update.Name, version)
		}
	}
	return updateMap
}

// Scope requirements and proofs to one executable. A module may need different
// release lines in two binaries, even when their source repository is shared.
func binaryTargets(updates unversioned.LangUpdatePackages) (map[string]unversioned.LangUpdatePackages, []string) {
	groups := make(map[string]unversioned.LangUpdatePackages)
	var paths []string
	for _, u := range updates {
		if u.Type != utils.GoBinary {
			continue
		}
		key := goBinaryPath(u.PkgPath)
		if _, ok := groups[key]; !ok {
			paths = append(paths, key)
		}
		groups[key] = append(groups[key], u)
	}
	return groups, paths
}

// Keep the original constraints alongside each readback until all writes are
// complete. Distinct reported paths can reach the same file through symlinks.
type goBinaryProof struct {
	original, observed *provenance.BinaryInfo
	group              unversioned.LangUpdatePackages
	requirements       map[string]string
	outcomes           []unversioned.TargetOutcome
}

func (gm *golangManager) attemptBinaryRebuild(ctx context.Context, state *llb.State, updates unversioned.LangUpdatePackages) (*llb.State, []string, error) {
	groups, paths := binaryTargets(updates)
	var failures []rebuildFailure
	var failed []string
	var accepted []goBinaryProof
	for _, binaryPath := range paths {
		group := groups[binaryPath]
		next, proofs, err := gm.rebuildTarget(ctx, state, binaryPath, group, accepted)
		if err != nil {
			failures = append(failures, rebuildFailure{binaryPath: binaryPath, reason: err.Error()})
			failed = append(failed, getPackageNames(group)...)
			log.Warnf("Discarding Go rebuild of %s: %v", binaryPath, err)
			continue
		}
		state, accepted = next, proofs
	}
	if len(accepted) == 0 {
		return state, failed, fmt.Errorf("no binaries were successfully rebuilt: %v", failures)
	}
	for _, proof := range accepted {
		for _, o := range proof.outcomes {
			if o.Status != unversioned.TargetStatusVerified {
				failed = append(failed, o.Name)
			}
		}
		gm.targetOutcomes = append(gm.targetOutcomes, proof.outcomes...)
	}
	return state, failed, nil
}

func (gm *golangManager) rebuildTarget(ctx context.Context, state *llb.State, binaryPath string, group unversioned.LangUpdatePackages, accepted []goBinaryProof) (*llb.State, []goBinaryProof, error) {
	if binaryPath == "" {
		return nil, nil, fmt.Errorf("invalid reported Go binary path %q", group[0].PkgPath)
	}
	detector := provenance.NewDetector()
	binaryInfo, err := detector.DetectGoBinary(ctx, gm.config.Client, state, gm.config.Platform, binaryPath)
	if err != nil {
		if gm.goVCSURL == "" || gm.config.Client == nil || state == nil {
			return nil, nil, err
		}
		// A source override can supply missing build metadata, not a missing
		// executable. Check the input state before a copy could create the path.
		exists, statErr := common.StateFileExists(ctx, gm.config.Client, state, gm.config.Platform, binaryPath)
		if statErr != nil {
			return nil, nil, fmt.Errorf("checking reported Go binary %s: %w", binaryPath, statErr)
		}
		if !exists {
			return nil, nil, fmt.Errorf("reported Go binary %s not found in the image", binaryPath)
		}
		goVersion := gm.reportedGoVersions[binaryPath]
		binaryInfo = buildSyntheticBinaryInfo([]string{binaryPath}, gm.goVCSURL, goVersion)[0]
	}
	buildInfo := detector.ConvertBinaryInfoToBuildInfoWithLabels(binaryInfo, gm.config.ImageLabels)
	buildInfo.BaseImage, err = goCompilerImage(binaryInfo.GoVersion, gm.toolchainPatchLevel)
	if err != nil {
		return nil, nil, err
	}
	modules, stdlib := filterGoPackages(group)
	requirements := buildBinaryUpdateMap(modules)
	for name := range requirements {
		if name == buildInfo.ModulePath || strings.HasPrefix(name, buildInfo.ModulePath+"/") {
			delete(requirements, name)
		}
	}
	if len(requirements) == 0 && stdlib == "" {
		return nil, nil, fmt.Errorf("no applicable updates for %s", binaryPath)
	}
	rebuildCtx := &provenance.RebuildContext{
		Strategy:         provenance.RebuildStrategyHeuristic,
		BuildInfo:        buildInfo,
		BinaryInfo:       []*provenance.BinaryInfo{binaryInfo},
		ImageLabels:      gm.config.ImageLabels,
		ImageRef:         gm.imageRef,
		GoVCSURL:         gm.goVCSURL,
		ImageSourceLabel: extractOCISourceLabel(gm.config),
	}
	newState, result, err := provenance.NewRebuilder().RebuildBinary(rebuildCtx, requirements, gm.config.Platform, state, binaryPath)
	if err != nil {
		return nil, nil, err
	}
	if !result.Success {
		return nil, nil, fmt.Errorf("rebuilding %s: %v", binaryPath, result.Error)
	}

	// Stage refreshed proofs together with the candidate. If any readback fails,
	// the caller keeps both the previous state and its unmodified outcomes.
	proofs := make([]goBinaryProof, len(accepted)+1)
	copy(proofs, accepted)
	proofs[len(accepted)] = goBinaryProof{original: binaryInfo, group: group, requirements: requirements}
	for i := len(proofs) - 1; i >= 0; i-- {
		p := &proofs[i]
		// Different pre-write metadata rules out an alias. Matching metadata
		// alone cannot prove one, so inspect each possible alias by its own path.
		if prev := p.observed; prev != nil && !binaryInfo.Synthetic && (prev.ModulePath != binaryInfo.ModulePath || !maps.Equal(prev.Dependencies, binaryInfo.Dependencies)) {
			continue
		}
		p.observed, err = detector.DetectGoBinary(ctx, gm.config.Client, &newState, gm.config.Platform, p.original.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("reading rebuilt binary %s: %w", p.original.Path, err)
		}
		if err := verifyGoBuildParity(p.original, p.observed, gm.toolchainPatchLevel); err != nil {
			return nil, nil, err
		}
		p.outcomes, err = gm.verifyBinaryUpdates(p.group, p.requirements, p.original, p.observed)
		if err != nil {
			return nil, nil, fmt.Errorf("verifying %s: %w", p.original.Path, err)
		}
	}
	return &newState, proofs, nil
}

// Go's minimum version selection can raise both requested pins and indirect
// dependencies. Use the same upgrade policy that selected the requested fixes.
func (gm *golangManager) checkDependencyUpgrade(name, installed, observed string) error {
	if gm.libraryPatchLevel == "" {
		return nil
	}
	if !isValidGoVersion(installed) || report.SelectOptimalVersionForAdvisories(installed, []string{observed}, gm.libraryPatchLevel) == "" {
		return fmt.Errorf("rebuilt dependency %s: %s -> %s violates library patch level %s", name, installed, observed, gm.libraryPatchLevel)
	}
	return nil
}

func (gm *golangManager) verifyBinaryUpdates(group unversioned.LangUpdatePackages, requirements map[string]string, before, after *provenance.BinaryInfo) ([]unversioned.TargetOutcome, error) {
	if before.ModulePath != "" && before.Main != "" && before.ModulePath != after.ModulePath {
		return nil, fmt.Errorf("changed main package from %s to %s", before.ModulePath, after.ModulePath)
	}
	for name, old := range before.Dependencies {
		got, ok := after.Dependencies[name]
		if !ok || old == got || !isValidGoVersion(old) {
			continue
		}
		if isLessThanGoVersion(got, old) {
			return nil, fmt.Errorf("rebuilt dependency %s downgraded from %s to %s", name, old, got)
		}
		if isLessThanGoVersion(old, got) {
			if err := gm.checkDependencyUpgrade(name, old, got); err != nil {
				return nil, err
			}
		}
	}
	outcomes := make([]unversioned.TargetOutcome, 0, len(group))
	for _, u := range group {
		o := unversioned.TargetOutcome{
			Type: u.Type, Name: u.Name, PkgPath: u.PkgPath,
			InstalledVersion: u.InstalledVersion, SelectedVersion: u.FixedVersion,
		}
		switch {
		case u.Name == goStdlibPackage:
			o.ObservedVersion = strings.TrimPrefix(after.GoVersion, "go")
		case requirements[u.Name] == "":
			o.Status = unversioned.TargetStatusSkipped
			o.Reason = "module not eligible for binary update"
			outcomes = append(outcomes, o)
			continue
		default:
			o.ObservedVersion = after.Dependencies[u.Name]
		}
		if !isValidGoVersion(o.ObservedVersion) || isLessThanGoVersion(o.ObservedVersion, u.FixedVersion) {
			return nil, fmt.Errorf("could not verify %s >= %s in rebuilt binary (observed %q)", u.Name, u.FixedVersion, o.ObservedVersion)
		}
		// Also enforce the report baseline when it differs or the original
		// build information was unavailable. Stdlib uses the compiler policy.
		if u.Name != goStdlibPackage {
			original := before.Dependencies[u.Name]
			if !isValidGoVersion(original) || (isValidGoVersion(u.InstalledVersion) && u.InstalledVersion != original) {
				if err := gm.checkDependencyUpgrade(u.Name, u.InstalledVersion, o.ObservedVersion); err != nil {
					return nil, err
				}
			}
		}
		for _, fixes := range gm.binaryFixes[goBinaryTarget{u.Name, u.PkgPath}] {
			if !report.AdvisorySatisfiedByVersion(fixes, o.ObservedVersion) {
				return nil, fmt.Errorf("rebuilt %s version %s does not satisfy advisory fixes %s", u.Name, o.ObservedVersion, fixes)
			}
		}
		o.Status = unversioned.TargetStatusVerified
		outcomes = append(outcomes, o)
	}
	return outcomes, nil
}

// goVerifyTarget pairs a module's metadata files with the subset of requested
// updates that module is accountable for, captured before the update step
// mutates them. workReplaces holds the replace directives of the go.work file
// governing the module, if any, because they override the module's own metadata.
type goVerifyTarget struct {
	goModPath       string
	goSumPath       string
	beforeGoModData []byte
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
		goModPath, goSumPath := modDir+"/go.mod", modDir+"/go.sum"
		goModBytes, err := buildkit.ExtractFileFromState(ctx, gm.config.Client, state, goModPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s before update: %w", goModPath, err)
		}
		goSumBytes, err := gm.readOptionalGoSum(ctx, state, goSumPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s before update: %w", goSumPath, err)
		}
		applicable, err := filterUpdatesInGoMod(goModBytes, goSumBytes, updates)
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
			workReplaces:    workReplaces,
			updates:         applicable,
		})
	}
	return targets, nil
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

	// Validate modPath before shell interpolation (comes from target image filesystem)
	if strings.ContainsAny(modPath, shellUnsafeChars) {
		return state, getPackageNames(updates), nil, fmt.Errorf("go.mod path contains unsafe characters: %s", modPath)
	}

	// Validate input package names/versions before touching BuildKit state.
	for _, u := range updates {
		if u.FixedVersion == "" {
			continue
		}
		if strings.ContainsAny(u.Name, shellUnsafeChars) {
			return state, getPackageNames(updates), nil, fmt.Errorf("package name contains unsafe characters: %s", u.Name)
		}
		if strings.HasPrefix(u.Name, "-") {
			return state, getPackageNames(updates), nil, fmt.Errorf("package name cannot start with '-': %s", u.Name)
		}
		if strings.ContainsAny(u.FixedVersion, shellUnsafeChars) {
			return state, getPackageNames(updates), nil, fmt.Errorf("version contains unsafe characters: %s for package %s", u.FixedVersion, u.Name)
		}
	}

	// Record what to verify while the pre-update go.mod files are still intact.
	verifyTargets, err := gm.collectGoVerifyTargets(ctx, &state, modPath, isWorkspace, updates)
	if err != nil {
		return state, getPackageNames(updates), nil, err
	}
	// Collect ONLY the updates accountable to at least one member module in
	// verifyTargets so unrelated dependencies from other modules are never passed
	// to `go get` here.
	scopedByName := make(map[string]unversioned.UpdatePackage)
	var scopedUpdates unversioned.LangUpdatePackages
	for _, t := range verifyTargets {
		for _, u := range t.updates {
			if _, seen := scopedByName[u.Name]; !seen {
				scopedByName[u.Name] = u
				scopedUpdates = append(scopedUpdates, u)
			}
		}
	}
	if len(scopedUpdates) == 0 {
		log.Debugf("Skipping Go module update at %s: no accountable updates in go.mod/go.sum", modPath)
		return state, nil, nil, nil
	}

	// Build list of 'go get' commands ONLY for scopedUpdates with input validation
	var getCommands []string
	for _, u := range scopedUpdates {
		if u.FixedVersion != "" {
			if strings.ContainsAny(u.Name, shellUnsafeChars) {
				return state, getPackageNames(updates), nil, fmt.Errorf("package name contains unsafe characters: %s", u.Name)
			}
			if strings.HasPrefix(u.Name, "-") {
				return state, getPackageNames(updates), nil, fmt.Errorf("package name cannot start with '-': %s", u.Name)
			}
			if strings.ContainsAny(u.FixedVersion, shellUnsafeChars) {
				return state, getPackageNames(updates), nil, fmt.Errorf("version contains unsafe characters: %s for package %s", u.FixedVersion, u.Name)
			}
			// Ensure version has 'v' prefix
			version := u.FixedVersion
			if !strings.HasPrefix(version, "v") {
				version = "v" + version
			}
			version = appendIncompatibleIfNeeded(u.Name, version)
			spec := fmt.Sprintf("%s@%s", u.Name, version)
			getCommands = append(getCommands, fmt.Sprintf("go get %s", spec))
		} else {
			log.Warnf("No fixed version for %s, skipping", u.Name)
		}
	}

	if len(getCommands) == 0 {
		log.Debug("No package updates to apply")
		return state, nil, nil, nil
	}

	// Execute all 'go get' commands
	allGetCmd := strings.Join(getCommands, " && ")

	// Add 'go mod tidy -e' after updates. The -e flag tolerates broken
	// upstream go.mod files (missing transitive packages, stale module
	// paths) so a CVE patch is not blocked by unrelated upstream module
	// hygiene issues. The subsequent `go build` will still fail loudly
	// if the patched module graph cannot produce a working binary.
	updateCmd := buildGoUpdateCmd(modPath, allGetCmd)

	log.Debugf("Executing Go module updates: %s", updateCmd)

	state = state.Run(
		llb.Shlex(updateCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Confirm the bumps survived 'go mod tidy -e' instead of trusting the exit
	// code. A workspace runs the same `go get` list in every member module, so a
	// package is proven only once every member accountable for it has been
	// checked: proving it in one member says nothing about another member that
	// still requires the vulnerable version. Any failure reports every update
	// still lacking proof, since a workspace aborts with later members unread and
	// an unreported package is treated as remediated.
	pendingProofs := make(map[string]int, len(updates))
	for _, target := range verifyTargets {
		for _, u := range target.updates {
			pendingProofs[u.Name]++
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
		if invErr := verifyGoModNoDowngrades(target.beforeGoModData, goModBytes); invErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("go module update verification failed for %s: %w", target.goModPath, invErr)
		}
		if verifyErr := verifyGoModUpdates(goModBytes, goSumBytes, target.workReplaces, target.updates); verifyErr != nil {
			return state, unverifiedUpdateNames(updates, pendingProofs), nil, fmt.Errorf("go module update verification failed for %s: %w", target.goModPath, verifyErr)
		}
		for _, u := range target.updates {
			pendingProofs[u.Name]--
		}
	}

	// Check for vendor directory and update if present
	hasVendor, _ := gm.detectVendor(ctx, &state, modPath)
	if hasVendor {
		log.Debugf("Vendor directory detected, running 'go mod vendor' at %s", modPath)
		vendorCmd := fmt.Sprintf(`sh -c 'cd %s && go mod vendor'`, modPath)
		state = state.Run(
			llb.Shlex(vendorCmd),
			llb.WithProxy(utils.GetProxy()),
		).Root()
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
// This uses a golang tooling container to perform the updates.
func (gm *golangManager) upgradePackagesWithTooling(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	var failedPackages []string

	// Detect go.mod locations
	goModPaths, err := gm.detectGoModules(ctx, currentState)
	if err != nil || len(goModPaths) == 0 {
		log.Warn("No go.mod files detected in image for tooling container strategy")
		for _, u := range updates {
			failedPackages = append(failedPackages, u.Name)
		}
		return currentState, failedPackages, fmt.Errorf("no go.mod files detected in image; cannot update Go modules")
	}

	// Detect Go version (or use default)
	goVersion := gm.detectGoVersion(ctx, currentState)
	toolingImage := fmt.Sprintf(toolingGoTemplate, goVersion)

	log.Debugf("Using tooling container: %s", toolingImage)

	state := *currentState

	// Validate every module path before one of them is interpolated into a shell
	// command further down.
	for _, modPath := range goModPaths {
		if strings.ContainsAny(modPath, shellUnsafeChars) {
			return currentState, getPackageNames(updates), fmt.Errorf("go.mod path contains unsafe characters: %s", modPath)
		}
	}

	// Record which updates each module is accountable for before any module is
	// touched. The same `go get` list runs against every module in the image, so
	// verifying all of them against one module would fail a module that never
	// depended on the vulnerable package. Collecting up front also keeps
	// reporting honest: a failure partway through leaves the remaining modules
	// unprocessed, and the packages they carry must still be reported as
	// unpatched instead of assumed remediated.
	accountableUpdates := make(map[string]unversioned.LangUpdatePackages, len(goModPaths))
	beforeGoModByPath := make(map[string][]byte, len(goModPaths))
	pendingProofs := make(map[string]int, len(updates))
	for _, modPath := range goModPaths {
		targets, targetErr := gm.collectGoVerifyTargets(ctx, currentState, modPath, false, updates)
		if targetErr != nil {
			return currentState, getPackageNames(updates), targetErr
		}
		for _, target := range targets {
			accountableUpdates[modPath] = target.updates
			beforeGoModByPath[modPath] = target.beforeGoModData
			for _, u := range target.updates {
				pendingProofs[u.Name]++
			}
		}
	}

	// Process each module path that actually has accountable updates.
	for _, modPath := range goModPaths {
		moduleUpdates := accountableUpdates[modPath]
		if len(moduleUpdates) == 0 {
			log.Debugf("Skipping Go module at %s in tooling container: no accountable updates", modPath)
			continue
		}
		log.Debugf("Updating Go module at %s using tooling container", modPath)

		// Create tooling container state with target platform
		var toolingState llb.State
		if gm.config.Platform != nil {
			toolingState = llb.Image(toolingImage, llb.Platform(*gm.config.Platform))
		} else {
			toolingState = llb.Image(toolingImage)
		}

		// Copy go.mod, go.sum, and go.work if exists from target to tooling
		toolingState = toolingState.File(
			llb.Copy(state, modPath+"/go.mod", "/workspace/go.mod", &llb.CopyInfo{
				CreateDestPath: true,
			}),
		)

		// Copy go.sum if it exists
		copyGoSum := llb.Copy(state, modPath+"/go.sum", "/workspace/go.sum", &llb.CopyInfo{
			AllowWildcard:  true,
			CreateDestPath: true,
		})
		toolingState = toolingState.File(copyGoSum)

		// Build update commands ONLY for this module's accountable updates so
		// unrelated dependencies are never passed to `go get`.
		var getCommands []string
		for _, u := range moduleUpdates {
			if u.FixedVersion != "" {
				if strings.ContainsAny(u.Name, shellUnsafeChars) {
					return currentState, getPackageNames(updates), fmt.Errorf("package name contains unsafe characters: %s", u.Name)
				}
				if strings.HasPrefix(u.Name, "-") {
					return currentState, getPackageNames(updates), fmt.Errorf("package name cannot start with '-': %s", u.Name)
				}
				if strings.ContainsAny(u.FixedVersion, shellUnsafeChars) {
					return currentState, getPackageNames(updates), fmt.Errorf("version contains unsafe characters: %s for package %s", u.FixedVersion, u.Name)
				}
				version := u.FixedVersion
				if !strings.HasPrefix(version, "v") {
					version = "v" + version
				}
				version = appendIncompatibleIfNeeded(u.Name, version)
				spec := fmt.Sprintf("%s@%s", u.Name, version)
				getCommands = append(getCommands, fmt.Sprintf("go get %s", spec))
			}
		}

		if len(getCommands) == 0 {
			continue
		}

		allGetCmd := strings.Join(getCommands, " && ")
		// -e tolerates broken upstream go.mod files; see comment in the
		// primary updateCmd above.
		updateCmd := buildGoUpdateCmd("/workspace", allGetCmd)

		log.Debugf("Executing in tooling container: %s", updateCmd)

		toolingState = toolingState.Dir("/workspace").Run(
			llb.Shlex(updateCmd),
			llb.WithProxy(utils.GetProxy()),
		).Root()

		// Confirm the bumps survived 'go mod tidy -e' and the go directive was
		// preserved. Because returning currentState discards all prior module
		// mutations in this loop, every update in `updates` must be reported as
		// failed on error.
		goModBytes, extractErr := buildkit.ExtractFileFromState(ctx, gm.config.Client, &toolingState, "/workspace/go.mod")
		if extractErr != nil {
			return currentState, getPackageNames(updates), fmt.Errorf("failed to read go.mod after update at %s: %w", modPath, extractErr)
		}
		goSumBytes, goSumErr := gm.readOptionalGoSum(ctx, &toolingState, "/workspace/go.sum")
		if goSumErr != nil {
			return currentState, getPackageNames(updates), fmt.Errorf("failed to read go.sum after update at %s: %w", modPath, goSumErr)
		}
		if dirErr := verifyGoDirectivePreserved(beforeGoModByPath[modPath], goModBytes); dirErr != nil {
			return currentState, getPackageNames(updates), fmt.Errorf("go module update verification failed at %s: %w", modPath, dirErr)
		}
		if invErr := verifyGoModNoDowngrades(beforeGoModByPath[modPath], goModBytes); invErr != nil {
			return currentState, getPackageNames(updates), fmt.Errorf("go module update verification failed at %s: %w", modPath, invErr)
		}
		if verifyErr := verifyGoModUpdates(goModBytes, goSumBytes, nil, moduleUpdates); verifyErr != nil {
			return currentState, getPackageNames(updates), fmt.Errorf("go module update verification failed at %s: %w", modPath, verifyErr)
		}
		for _, u := range moduleUpdates {
			pendingProofs[u.Name]--
		}

		// Check if vendor exists in original and update if so
		hasVendor, _ := gm.detectVendor(ctx, &state, modPath)
		if hasVendor {
			log.Debug("Vendor directory detected, running 'go mod vendor' in tooling container")
			vendorCmd := `sh -c 'cd /workspace && go mod vendor'`
			toolingState = toolingState.Dir("/workspace").Run(
				llb.Shlex(vendorCmd),
				llb.WithProxy(utils.GetProxy()),
			).Root()

			// Copy vendor directory back
			state = state.File(
				llb.Copy(toolingState, "/workspace/vendor", modPath+"/vendor", &llb.CopyInfo{
					CopyDirContentsOnly: true,
					CreateDestPath:      true,
				}),
			)
		}

		// Copy updated go.mod and go.sum back to target
		state = state.File(
			llb.Copy(toolingState, "/workspace/go.mod", modPath+"/go.mod", &llb.CopyInfo{}),
		)
		state = state.File(
			llb.Copy(toolingState, "/workspace/go.sum", modPath+"/go.sum", &llb.CopyInfo{
				AllowWildcard: true,
			}),
		)
	}

	log.Warn("Note: Go binaries are not automatically rebuilt in tooling container strategy. Updated go.mod/go.sum only.")

	proven := make(map[string]bool, len(updates))
	for _, name := range provenUpdateNames(updates, pendingProofs) {
		proven[name] = true
	}
	if unproven := unprovenGoUpdates(updates, proven, failedPackages); len(unproven) > 0 {
		unprovenErr := errUnprovenGoUpdates(unproven)
		log.Error(unprovenErr)
		failedPackages = append(failedPackages, unproven...)
		if !ignoreErrors {
			return currentState, failedPackages, unprovenErr
		}
	}

	return &state, failedPackages, nil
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

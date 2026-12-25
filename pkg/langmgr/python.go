package langmgr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	pep440 "github.com/aquasecurity/go-pep440-version"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

const (
	sitePackagesSuffix              = "/site-packages"
	distPackagesSuffix              = "/dist-packages"
	pipNoDeps                       = "--no-deps"
	defaultPipInstallTimeoutSeconds = 300
	pipCheckFile                    = "/copa-pip-check"
	sitePackagesDetectFile          = "/copa-site-packages-path"
	defaultToolingPythonTag         = "3-slim" // fallback tooling image tag if version can't be inferred
	toolingImageTemplate            = "docker.io/library/python:%s"
)

type pythonManager struct {
	config         *buildkit.Config
	workingFolder  string
	targetOutcomes []unversioned.TargetOutcome
}

func (pm *pythonManager) LastTargetOutcomes() []unversioned.TargetOutcome {
	out := make([]unversioned.TargetOutcome, len(pm.targetOutcomes))
	copy(out, pm.targetOutcomes)
	return out
}

func (pm *pythonManager) HandledPackageTypes() []string {
	return []string{utils.PythonPackages}
}

func (pm *pythonManager) recordOutcome(u *unversioned.UpdatePackage, observed string, status unversioned.TargetOutcomeStatus, reason string) {
	pm.targetOutcomes = append(pm.targetOutcomes, unversioned.TargetOutcome{
		Type:             u.Type,
		Name:             u.Name,
		PkgPath:          u.PkgPath,
		InstalledVersion: u.InstalledVersion,
		SelectedVersion:  u.FixedVersion,
		ObservedVersion:  observed,
		Status:           status,
		Reason:           reason,
	})
}

// validPythonPackageNamePattern defines the regex pattern for valid Python package names
// Based on PEP 508: https://www.python.org/dev/peps/pep-0508/
var validPythonPackageNamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// validatePythonPackageName validates that a package name is safe for use in shell commands.
func validatePythonPackageName(name string) error {
	if name == "" {
		return fmt.Errorf("package name cannot be empty")
	}
	if len(name) > 214 {
		return fmt.Errorf("package name too long (max 214 characters)")
	}
	if !validPythonPackageNamePattern.MatchString(name) {
		return fmt.Errorf("invalid package name format: %s", name)
	}
	// Additional safety checks for shell injection
	if strings.ContainsAny(name, ";&|`$(){}[]<>\"'\\") {
		return fmt.Errorf("package name contains unsafe characters: %s", name)
	}
	return nil
}

// validatePythonVersion validates that a version string is safe for use in shell commands.
func validatePythonVersion(version string) error {
	if version == "" {
		return fmt.Errorf("version cannot be empty")
	}
	// Check if it's a valid PEP440 version
	if !isValidPythonVersion(version) {
		return fmt.Errorf("invalid version format: %s", version)
	}
	// Additional safety checks for shell injection
	if strings.ContainsAny(version, ";&|`$(){}[]<>\"'\\") {
		return fmt.Errorf("version contains unsafe characters: %s", version)
	}
	return nil
}

// isValidPythonVersion checks if a version string is a valid PEP440 version.
func isValidPythonVersion(v string) bool {
	_, err := pep440.Parse(v)
	return err == nil
}

// isLessThanPythonVersion compares two PEP440 version strings.
// It returns true if v1 is less than v2, and false if there's an error.
func isLessThanPythonVersion(v1, v2 string) bool {
	ver1, err1 := pep440.Parse(v1)
	if err1 != nil {
		log.Warnf("Error parsing Python version '%s': %v", v1, err1)
		return false
	}
	ver2, err2 := pep440.Parse(v2)
	if err2 != nil {
		log.Warnf("Error parsing Python version '%s': %v", v2, err2)
		return false
	}
	return ver1.LessThan(ver2)
}

// validVenvRootPattern restricts venv root paths to safe filesystem characters,
// preventing shell metacharacter injection when the path is interpolated into commands.
var validVenvRootPattern = regexp.MustCompile(`^[A-Za-z0-9/_.\-~]+$`)

// pythonMinorVersionPattern finds the Python version in a path such as
// /usr/lib/python3.12/site-packages.
var pythonMinorVersionPattern = regexp.MustCompile(`python(\d+\.\d+)`)

// staleSitePackagesCleanupScript removes the old copy of each package from a
// site-packages directory before the upgraded files are copied in. $1 is the
// site-packages directory; the remaining arguments come in pairs of a package's
// lowercase hyphenated name and a glob that matches the package's *.dist-info
// directory name. The glob is expanded unquoted.
//
// The files to remove are those that the dist-info RECORD lists. Only without a
// RECORD is a top-level directory with the package's name taken to be the package.
const staleSitePackagesCleanupScript = `sp="$1"; shift
real=$(cd "$sp" && pwd -P) || exit 0
# inside succeeds if the directory $1, with symlinks resolved, is in site-packages.
inside() { case "$(cd "$1" 2>/dev/null && pwd -P)/" in "$real"/*) return 0 ;; esac; return 1; }
while [ "$#" -ge 2 ]; do
  p="$1"; g="$2"; shift 2; recorded=
  for d in "$sp"/$g-[0-9]*.dist-info; do
    [ -d "$d" ] || continue
    if [ -f "$d/RECORD" ]; then
      recorded=1
      while IFS= read -r line || [ -n "$line" ]; do
        # RECORD is CSV: a name with a comma or a quote is quoted, with quotes doubled.
        case "$line" in
          \"*\"\"*) continue ;;
          \"*) f="${line#?}"; f="${f%%\"*}" ;;
          *) f="${line%%,*}" ;;
        esac
        case "$f" in ""|/*|..|../*|*/..|*/../*) continue ;; */*) dir="$sp/${f%/*}" ;; *) dir="$sp" ;; esac
        inside "$dir" || continue
        rm -f "$sp/$f" 2>/dev/null || true
        case "$f" in */*.py) if [ -d "$dir/__pycache__" ] && inside "$dir/__pycache__"; then rm -rf "$dir/__pycache__"; fi ;; esac
      done < "$d/RECORD"
    fi
    rm -rf "$d" || true
  done
  if [ -z "$recorded" ]; then rm -rf "$sp/$p" 2>/dev/null || true; fi
done`

var pep503SeparatorRe = regexp.MustCompile(`[-_.]+`)

// normalizePythonPackageName applies PEP 503 name normalization (lowercase,
// collapsing runs of '-', '_', and '.' into a single '-') so METADATA names
// like "PyYAML" or "typing_extensions" match scanner report names like "pyyaml"
// or "typing-extensions".
func normalizePythonPackageName(name string) string {
	return pep503SeparatorRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// distInfoNameGlob builds a shell glob matching PEP 503 equivalent distribution
// names (case-insensitive, treating runs of '-', '_', and '.' as interchangeable)
// following the PEP 503 normalization rules.
func distInfoNameGlob(name string) string {
	var b strings.Builder
	inSeparator := false
	for _, r := range name {
		switch {
		case r == '-' || r == '_' || r == '.':
			if !inSeparator {
				b.WriteString("[-_.]")
			}
			inSeparator = true
			continue
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			fmt.Fprintf(&b, "[%c%c]", unicode.ToLower(r), unicode.ToUpper(r))
		default:
			b.WriteRune(r)
		}
		inSeparator = false
	}
	return b.String()
}

// staleSitePackagesCleanupArgs builds the argv that runs staleSitePackagesCleanupScript
// against sitePkgsDir for the given "name==version" install specs. Specs whose
// name is not a valid package name are skipped, since the name becomes a shell glob.
func staleSitePackagesCleanupArgs(sitePkgsDir string, installPkgSpecs []string) []string {
	args := []string{"sh", "-c", staleSitePackagesCleanupScript, "clean-script", sitePkgsDir}
	for _, spec := range installPkgSpecs {
		name := strings.SplitN(spec, "==", 2)[0]
		if err := validatePythonPackageName(name); err != nil {
			log.Warnf("Skipping cleanup of old files for %q: %v", spec, err)
			continue
		}
		args = append(args, strings.ToLower(strings.ReplaceAll(name, "_", "-")), distInfoNameGlob(name))
	}
	return args
}

// validateVenvRoot ensures a venv root path contains only safe filesystem characters
// and cannot be used for shell command injection.
func validateVenvRoot(venvRoot string) error {
	if venvRoot == "" {
		return fmt.Errorf("venv root cannot be empty")
	}
	if !strings.HasPrefix(venvRoot, "/") {
		return fmt.Errorf("venv root must be an absolute path: %s", venvRoot)
	}
	if !validVenvRootPattern.MatchString(venvRoot) {
		return fmt.Errorf("venv root contains unsafe characters (shell metacharacters not allowed): %s", venvRoot)
	}
	// Reject path traversal sequences. The regex allows '.' individually, so
	// ".." would pass the pattern check above without this explicit guard.
	if strings.Contains(venvRoot, "..") {
		return fmt.Errorf("venv root must not contain path traversal sequences: %s", venvRoot)
	}
	return nil
}

// isUserSiteRoot reports whether a root returned by deriveVenvRoot is a user
// installation (`pip install --user`). It has no interpreter of its own: the system
// Python uses it in addition to the system site-packages.
func isUserSiteRoot(root string) bool {
	return filepath.Base(root) == ".local"
}

// systemPythonPrefixes are path prefixes that are NOT virtual environments.
// Paths under these prefixes are treated as system Python installations.
var systemPythonPrefixes = []string{
	"/usr/lib/az", // Azure CLI custom Python path
	"/usr",        // covers /usr/lib/python* and /usr/local/lib/python*
}

// deriveVenvRoot extracts the venv root directory from a package PkgPath.
// For example: "opt/venv/lib/python3.12/site-packages" → "/opt/venv"
// Returns "" if the path is a system path or does not contain the expected pattern.
func deriveVenvRoot(pkgPath string) string {
	if pkgPath == "" {
		return ""
	}

	// Ensure leading slash.
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	// Find the /lib/pythonX.Y/site-packages segment.
	idx := strings.Index(p, "/lib/python")
	if idx == -1 {
		return ""
	}
	// Ensure site-packages follows (dist-packages for Debian is a system path).
	rest := p[idx:]
	if !strings.Contains(rest, sitePackagesSuffix) {
		return ""
	}

	prefix := p[:idx]
	if prefix == "" || prefix == "/" {
		return ""
	}

	for _, sys := range systemPythonPrefixes {
		if prefix == sys || strings.HasPrefix(prefix, sys+"/") {
			return ""
		}
	}

	return prefix
}

// isNestedSitePackage returns true when pkgPath points to a location inside
// another package's directory rather than directly in site-packages.
//
// Trivy may report PkgPath in two forms:
//   - Just the site-packages directory:   ".../site-packages"
//   - A dist-info METADATA path:          ".../site-packages/pkg-1.0.dist-info/METADATA"
//   - A vendored dist-info path:          ".../site-packages/setuptools/_vendor/pkg-1.0.dist-info/METADATA"
//
// The first and second forms are top-level packages that pip can patch directly.
// The third form is a vendored copy embedded inside another package's directory;
// pip install targets the top-level site-packages and cannot fix these.
//
// Detection rule: after stripping the ".../site-packages/" prefix, if the first
// path component does NOT end in ".dist-info" or ".egg-info", the path goes through
// another package's directory first and is therefore a nested (vendored) location.
func isNestedSitePackage(pkgPath string) bool {
	if pkgPath == "" {
		return false
	}
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	rest := ""
	found := false
	for _, suffix := range []string{sitePackagesSuffix, distPackagesSuffix} {
		if idx := strings.Index(p, suffix); idx != -1 {
			rest = strings.TrimPrefix(p[idx+len(suffix):], "/")
			found = true
			break
		}
	}
	if !found || rest == "" {
		return false
	}
	// Check the first component after site-packages/ or dist-packages/.
	firstComponent := rest
	if i := strings.Index(rest, "/"); i != -1 {
		firstComponent = rest[:i]
	}
	// A dist-info or egg-info directory directly under site-packages/dist-packages
	// means the package is at the top level — it is patchable by pip.
	if strings.HasSuffix(firstComponent, ".dist-info") || strings.HasSuffix(firstComponent, ".egg-info") {
		return false
	}
	// The first component is a package directory (e.g. "setuptools"), meaning
	// the path descends into another package's tree — this is a vendored copy.
	return true
}

// extractVendorParent returns the name of the package that vendors the package at pkgPath.
// For example, ".../site-packages/setuptools/_vendor/wheel-0.45.1.dist-info/METADATA"
// yields "setuptools" — the package whose directory tree contains the vendored copy.
// Returns "" if pkgPath is not a nested (vendored) site-packages/dist-packages path.
func extractVendorParent(pkgPath string) string {
	if !isNestedSitePackage(pkgPath) {
		return ""
	}
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, suffix := range []string{sitePackagesSuffix, distPackagesSuffix} {
		if idx := strings.Index(p, suffix); idx != -1 {
			rest := strings.TrimPrefix(p[idx+len(suffix):], "/")
			if i := strings.Index(rest, "/"); i != -1 {
				return rest[:i]
			}
			return rest
		}
	}
	return ""
}

// explicitSitePackagesTargetDir returns the package installation directory for
// any PkgPath that points to or inside a site-packages or Debian dist-packages
// directory (including bare directory paths), so targeted installs always modify
// and verify the exact reported directory instead of whichever pip is on PATH.
func explicitSitePackagesTargetDir(pkgPath string) string {
	if pkgPath == "" {
		return ""
	}
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, suffix := range []string{sitePackagesSuffix, distPackagesSuffix} {
		if idx := strings.Index(p, suffix); idx != -1 {
			return p[:idx+len(suffix)]
		}
	}
	return ""
}

// unpatchablePython is an update that Copa does not attempt.
type unpatchablePython struct {
	update unversioned.UpdatePackage
	reason string
}

// splitUnpatchablePython sets aside the updates that pip cannot apply to the copy that
// was reported, so that they are reported as unpatched instead of being applied to
// another copy.
func splitUnpatchablePython(updates unversioned.LangUpdatePackages) (patchable unversioned.LangUpdatePackages, unpatchable []unpatchablePython) {
	for _, u := range updates {
		reason := ""
		switch {
		case isNestedSitePackage(u.PkgPath):
			// Running an unbounded `pip install --upgrade` on the parent package (e.g.
			// setuptools) can jump across major versions regardless of --library-patch-level.
			reason = fmt.Sprintf("vendored inside %q; skipping unbounded parent upgrade", extractVendorParent(u.PkgPath))
		case u.PkgPath != "" && explicitSitePackagesTargetDir(u.PkgPath) == "":
			// For example `pip install --target /var/task`. Nothing says which Python
			// uses the directory, and pip would install into its own site-packages.
			reason = "not in a site-packages or dist-packages directory of a Python installation"
		case isValidPythonVersion(u.InstalledVersion) && !isLessThanPythonVersion(u.InstalledVersion, u.FixedVersion):
			reason = fmt.Sprintf("installed version %s is not older than fixed version %s", u.InstalledVersion, u.FixedVersion)
		default:
			patchable = append(patchable, u)
			continue
		}
		unpatchable = append(unpatchable, unpatchablePython{update: u, reason: reason})
	}
	return patchable, unpatchable
}

// groupPackagesByEnv separates packages into those belonging to the system Python
// installation and those residing in virtual environments or user installations.
// Vendored copies (see splitUnpatchablePython) are in neither.
// Returns:
//   - system: packages with no PkgPath or a system site-packages PkgPath
//   - venvs: map from venv root (e.g. "/opt/venv"), or the site-packages directory of
//     a user installation, to the packages found there
func groupPackagesByEnv(updates unversioned.LangUpdatePackages) (
	system unversioned.LangUpdatePackages,
	venvs map[string]unversioned.LangUpdatePackages,
) {
	venvs = make(map[string]unversioned.LangUpdatePackages)
	for _, pkg := range updates {
		if isNestedSitePackage(pkg.PkgPath) {
			continue
		}
		root := deriveVenvRoot(pkg.PkgPath)
		if root == "" {
			system = append(system, pkg)
		} else {
			if isUserSiteRoot(root) {
				// Every Python version has its own directory below ~/.local.
				root = explicitSitePackagesTargetDir(pkg.PkgPath)
			}
			venvs[root] = append(venvs[root], pkg)
		}
	}
	return system, venvs
}

// filterPythonPackages returns only the packages that are Python packages.
func filterPythonPackages(langUpdates unversioned.LangUpdatePackages) unversioned.LangUpdatePackages {
	var pythonPackages unversioned.LangUpdatePackages
	for _, pkg := range langUpdates {
		if pkg.Type == utils.PythonPackages {
			pythonPackages = append(pythonPackages, pkg)
		}
	}
	return pythonPackages
}

func (pm *pythonManager) InstallUpdates(
	ctx context.Context,
	currentState *llb.State,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	// Reset per-invocation target outcomes.
	pm.targetOutcomes = nil
	var errPkgsReported []string // Packages that will be reported as problematic

	// Filter for Python packages only
	pythonUpdates := filterPythonPackages(manifest.LangUpdates)
	if len(pythonUpdates) == 0 {
		log.Debug("No Python packages found to update.")
		return currentState, []string{}, nil
	}

	pythonComparer := VersionComparer{isValidPythonVersion, isLessThanPythonVersion}
	updatesToAttempt, err := GetUniqueLatestUpdates(pythonUpdates, pythonComparer, ignoreErrors)
	if err != nil {
		// Collect error packages when GetUniqueLatestUpdates fails
		for _, u := range pythonUpdates {
			errPkgsReported = append(errPkgsReported, u.Name)
		}
		return currentState, errPkgsReported, fmt.Errorf("failed to determine unique latest Python updates: %w", err)
	}

	errPkgsReported = append([]string{}, invalidUpdateNames(pythonUpdates, pythonComparer)...)
	updatesToAttempt, unpatchable := splitUnpatchablePython(updatesToAttempt)
	for i := range unpatchable {
		u := &unpatchable[i].update
		log.Warnf("Skipping %s@%s at %q: %s", u.Name, u.InstalledVersion, u.PkgPath, unpatchable[i].reason)
		pm.recordOutcome(u, "", unversioned.TargetStatusSkipped, unpatchable[i].reason)
		errPkgsReported = append(errPkgsReported, u.Name)
	}
	errPkgsReported = utils.DeduplicateStringSlice(errPkgsReported)
	if len(updatesToAttempt) == 0 {
		log.Warn("No Python update packages were specified to apply.")
		return currentState, errPkgsReported, nil
	}
	log.Debugf("Attempting to update latest unique pips: %v", updatesToAttempt)

	// Split packages by environment: system Python vs virtual environments.
	systemPkgs, venvPkgs := groupPackagesByEnv(updatesToAttempt)

	// Further partition system packages: any package whose PkgPath names a
	// site-packages directory (either bare ".../site-packages" or a dist-info
	// subpath) uses the targeted tooling strategy (exact --target path), because
	// a plain "pip install" may resolve to a different location when PATH or
	// sys.path points to a venv that shadows /usr/lib or /usr/local/.
	// Only packages with no site-packages PkgPath use the generic pip path.
	explicitSiteMap := make(map[string]unversioned.LangUpdatePackages)
	var explicitSiteDirs []string // sorted for deterministic ordering
	var genericSystemPkgs unversioned.LangUpdatePackages
	for _, pkg := range systemPkgs {
		if dir := explicitSitePackagesTargetDir(pkg.PkgPath); dir != "" {
			if _, seen := explicitSiteMap[dir]; !seen {
				explicitSiteDirs = append(explicitSiteDirs, dir)
			}
			explicitSiteMap[dir] = append(explicitSiteMap[dir], pkg)
		} else {
			genericSystemPkgs = append(genericSystemPkgs, pkg)
		}
	}
	sort.Strings(explicitSiteDirs)

	workingState := currentState

	// --- System packages with explicit site-packages path (tooling container) ---
	for _, sitePkgsDir := range explicitSiteDirs {
		pkgs := explicitSiteMap[sitePkgsDir]
		var installSpecs []string
		for _, u := range pkgs {
			if err := validatePythonPackageName(u.Name); err != nil {
				log.Errorf("Invalid package name %s for explicit site target: %v", u.Name, err)
				if !ignoreErrors {
					return workingState, errPkgsReported, fmt.Errorf("package name validation failed for %s: %w", u.Name, err)
				}
				continue
			}
			if u.FixedVersion == "" {
				continue
			}
			if err := validatePythonVersion(u.FixedVersion); err != nil {
				log.Errorf("Invalid version %s for %s in explicit site target: %v", u.FixedVersion, u.Name, err)
				if !ignoreErrors {
					return workingState, errPkgsReported, fmt.Errorf("version validation failed for %s: %w", u.Name, err)
				}
				continue
			}
			installSpecs = append(installSpecs, u.Name+"=="+u.FixedVersion)
		}
		if len(installSpecs) == 0 {
			continue
		}
		log.Infof("Upgrading %d package(s) targeting explicit site-packages path %s", len(installSpecs), sitePkgsDir)
		updatedState, resultsBytes, upgradeErr := pm.upgradePackagesToSitePackagesDir(ctx, workingState, sitePkgsDir, installSpecs)
		// A candidate can introduce a requirement absent from the image. Retry
		// once from the original state, never from the incompatible candidate.
		var conflicts pythonConflicts
		if errors.As(upgradeErr, &conflicts) {
			remaining, skipped := splitPythonConflicts(pkgs, conflicts)
			if len(remaining) > 0 && len(skipped) > 0 {
				for i := range skipped {
					u := &skipped[i]
					reason := conflicts[normalizePythonPackageName(u.Name)]
					log.Warnf("Skipping %s: %s", u.Name, reason)
					pm.recordOutcome(u, "", unversioned.TargetStatusSkipped, reason)
					errPkgsReported = append(errPkgsReported, u.Name)
				}
				pkgs = remaining
				installSpecs = slices.DeleteFunc(installSpecs, func(spec string) bool {
					name, _, _ := strings.Cut(spec, "==")
					_, bad := conflicts[normalizePythonPackageName(name)]
					return bad
				})
				if len(installSpecs) == 0 {
					continue
				}
				updatedState, resultsBytes, upgradeErr = pm.upgradePackagesToSitePackagesDir(ctx, workingState, sitePkgsDir, installSpecs)
			}
		}
		if upgradeErr != nil {
			log.Errorf("Failed to upgrade packages at explicit site-packages path %s: %v", sitePkgsDir, upgradeErr)
			for i := range pkgs {
				u := &pkgs[i]
				pm.recordOutcome(u, "", unversioned.TargetStatusFailed, upgradeErr.Error())
				errPkgsReported = append(errPkgsReported, u.Name)
			}
			if !ignoreErrors {
				return workingState, errPkgsReported, fmt.Errorf("explicit site-packages upgrade failed for %s: %w", sitePkgsDir, upgradeErr)
			}
		} else {
			var err error
			workingState, errPkgsReported, err = pm.applyValidatedPythonBatch(
				ctx, workingState, updatedState, resultsBytes, pkgs, errPkgsReported, ignoreErrors,
				fmt.Sprintf("explicit site-packages %s", sitePkgsDir),
			)
			if err != nil {
				return workingState, errPkgsReported, err
			}
		}
	}

	// --- Generic system Python packages (rely on pip's default install location) ---
	if len(genericSystemPkgs) > 0 {
		log.Debugf("Upgrading %d generic system Python package(s)", len(genericSystemPkgs))
		updatedImageState, resultsBytes, upgradeErr := pm.upgradePackages(ctx, workingState, genericSystemPkgs, ignoreErrors)
		if upgradeErr != nil {
			log.Errorf("Failed to upgrade system Python packages: %v.", upgradeErr)
			for i := range genericSystemPkgs {
				u := &genericSystemPkgs[i]
				pm.recordOutcome(u, "", unversioned.TargetStatusFailed, upgradeErr.Error())
				errPkgsReported = append(errPkgsReported, u.Name)
			}
			if !ignoreErrors {
				return currentState, errPkgsReported, fmt.Errorf("python package upgrade operation failed: %w", upgradeErr)
			}
			log.Warnf("System Python package upgrade failed but errors are ignored.")
		} else {
			var err error
			workingState, errPkgsReported, err = pm.applyValidatedPythonBatch(
				ctx, workingState, updatedImageState, resultsBytes, genericSystemPkgs, errPkgsReported, ignoreErrors,
				"python package",
			)
			if err != nil {
				return workingState, errPkgsReported, err
			}
		}
	}

	// --- Virtual environment packages ---
	// Sort venv roots for deterministic ordering.
	var venvRoots []string
	for root := range venvPkgs {
		venvRoots = append(venvRoots, root)
	}
	sort.Strings(venvRoots)

	for _, venvRoot := range venvRoots {
		pkgs := venvPkgs[venvRoot]
		log.Infof("Upgrading %d Python package(s) in venv %s", len(pkgs), venvRoot)
		updatedImageState, resultsBytes, upgradeErr := pm.upgradeVenvPackages(ctx, workingState, venvRoot, pkgs, ignoreErrors)
		if upgradeErr != nil {
			log.Errorf("Failed to upgrade packages in venv %s: %v.", venvRoot, upgradeErr)
			for i := range pkgs {
				u := &pkgs[i]
				pm.recordOutcome(u, "", unversioned.TargetStatusFailed, upgradeErr.Error())
				errPkgsReported = append(errPkgsReported, u.Name)
			}
			if !ignoreErrors {
				// Return workingState (not currentState) so any successfully applied
				// system package upgrades are preserved in the returned image state.
				return workingState, errPkgsReported, fmt.Errorf("venv %s package upgrade operation failed: %w", venvRoot, upgradeErr)
			}
			log.Warnf("Venv %s package upgrade failed but errors are ignored.", venvRoot)
			continue
		}

		var err error
		workingState, errPkgsReported, err = pm.applyValidatedPythonBatch(
			ctx, workingState, updatedImageState, resultsBytes, pkgs, errPkgsReported, ignoreErrors,
			fmt.Sprintf("venv %s package", venvRoot),
		)
		if err != nil {
			return workingState, errPkgsReported, err
		}
	}

	if len(errPkgsReported) > 0 {
		log.Infof("Python packages reported as problematic (failed update or validation): %v", errPkgsReported)
	} else {
		log.Info("All Python packages successfully updated and validated.")
	}

	return workingState, errPkgsReported, nil
}

// applyValidatedPythonBatch validates a candidate batch state and promotes
// workingState only when both failedValidationPkgs is empty and validationErr
// is nil. Under --ignore-errors a failed target can yield a nil validationErr,
// so checking both prevents unverified writes from being exported.
func (pm *pythonManager) applyValidatedPythonBatch(
	ctx context.Context,
	workingState *llb.State,
	candidateState *llb.State,
	resultsBytes []byte,
	pkgs unversioned.LangUpdatePackages,
	errPkgsReported []string,
	ignoreErrors bool,
	scopeLabel string,
) (*llb.State, []string, error) {
	failedValidationPkgs, validationErr := pm.validatePythonPackageVersions(ctx, resultsBytes, pkgs, ignoreErrors)
	if len(failedValidationPkgs) > 0 || validationErr != nil {
		for i := range pkgs {
			u := &pkgs[i]
			reason := "post-install version validation failed"
			if !slices.Contains(failedValidationPkgs, u.Name) {
				reason = "rolled back due to batch validation failure"
			}
			pm.recordOutcome(u, "", unversioned.TargetStatusFailed, reason)
			if !slices.Contains(errPkgsReported, u.Name) {
				errPkgsReported = append(errPkgsReported, u.Name)
			}
		}
		if validationErr != nil {
			log.Warnf("%s validation issues: %v", scopeLabel, validationErr)
			if !ignoreErrors {
				return workingState, errPkgsReported, fmt.Errorf("%s validation failed: %w", scopeLabel, validationErr)
			}
		}
		return workingState, errPkgsReported, nil
	}

	for i := range pkgs {
		u := &pkgs[i]
		pm.recordOutcome(u, u.FixedVersion, unversioned.TargetStatusVerified, "")
	}
	return candidateState, errPkgsReported, nil
}

// validatePythonPackageVersions checks if the installed packages match the expected versions.
// resultsBytes: content of 'pip freeze' for the relevant packages.
// expectedUpdates: list of packages that were attempted to be updated.
// ignoreErrors: if true, validation failures are logged as warnings instead of returning an error.
func (pm *pythonManager) validatePythonPackageVersions(
	_ context.Context,
	resultsBytes []byte,
	expectedUpdates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) ([]string, error) {
	var failedPackages []string
	var validationIssues []string

	if resultsBytes == nil {
		if len(expectedUpdates) > 0 {
			log.Warn("validatePythonPackageVersions: resultsBytes is nil, cannot validate package versions.")
			for _, pkgUpdate := range expectedUpdates {
				failedPackages = append(failedPackages, pkgUpdate.Name)
				validationIssues = append(validationIssues, fmt.Sprintf("package %s: no freeze data to validate", pkgUpdate.Name))
			}
			if !ignoreErrors && len(failedPackages) > 0 {
				uniqueFailedPkgsList := utils.DeduplicateStringSlice(failedPackages)
				return uniqueFailedPkgsList, fmt.Errorf(
					"failed to validate python packages: %s", strings.Join(validationIssues, "; "))
			}
		}
		return failedPackages, nil
	}

	installedPkgs := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(resultsBytes)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Handle strict package==version format first
		if parts := strings.SplitN(line, "==", 2); len(parts) == 2 {
			pkgName := normalizePythonPackageName(strings.TrimSpace(parts[0]))
			version := strings.TrimSpace(parts[1])
			installedPkgs[pkgName] = version
		} else {
			// Handle other formats that might be encountered in pip freeze output
			// Examples: "package>=1.0", "package~=1.0", etc.
			// For compatibility, we'll extract the package name but skip version parsing
			// since we only care about packages with exact version matches (==)
			log.Debugf("Skipping line without strict '==' format in pip freeze output: %s", line)
		}
	}
	if err := scanner.Err(); err != nil {
		log.Errorf("Error reading pip freeze results: %v", err)
		for _, pkgUpdate := range expectedUpdates {
			failedPackages = append(failedPackages, pkgUpdate.Name)
		}
		// Create a unique list of failed packages
		uniqueFailedPkgsList := utils.DeduplicateStringSlice(failedPackages)
		return uniqueFailedPkgsList, fmt.Errorf("error reading pip freeze results: %w", err)
	}

	for _, expectedPkg := range expectedUpdates {
		actualVersion, found := installedPkgs[normalizePythonPackageName(expectedPkg.Name)]
		if !found {
			errMsg := fmt.Sprintf("package %s was not found in pip freeze output after update attempt", expectedPkg.Name)
			validationIssues = append(validationIssues, errMsg)
			failedPackages = append(failedPackages, expectedPkg.Name)
			log.Warnf("%s", errMsg)
			continue
		}

		if !isValidPythonVersion(actualVersion) {
			errMsg := fmt.Sprintf("package %s has an invalid actual version format: %s", expectedPkg.Name, actualVersion)
			validationIssues = append(validationIssues, errMsg)
			failedPackages = append(failedPackages, expectedPkg.Name)
			log.Warnf("%s", errMsg)
			continue
		}

		if expectedPkg.FixedVersion != "" {
			if !isValidPythonVersion(expectedPkg.FixedVersion) {
				errMsg := fmt.Sprintf("package %s has an invalid expected fixed version format: %s",
					expectedPkg.Name, expectedPkg.FixedVersion)
				validationIssues = append(validationIssues, errMsg)
				failedPackages = append(failedPackages, expectedPkg.Name)
				log.Warnf("%s", errMsg)
				continue
			}

			vActual, _ := pep440.Parse(actualVersion)
			vExpected, _ := pep440.Parse(expectedPkg.FixedVersion)

			if !vActual.Equal(vExpected) {
				errMsg := fmt.Sprintf("package %s: expected version %s, but found %s",
					expectedPkg.Name, expectedPkg.FixedVersion, actualVersion)
				validationIssues = append(validationIssues, errMsg)
				failedPackages = append(failedPackages, expectedPkg.Name)
				log.Warnf("%s", errMsg)
			}
		} else {
			if expectedPkg.InstalledVersion != "" && isValidPythonVersion(expectedPkg.InstalledVersion) {
				vActual, _ := pep440.Parse(actualVersion)
				vInstalled, errInstalled := pep440.Parse(expectedPkg.InstalledVersion)
				if errInstalled == nil {
					switch {
					case vActual.LessThan(vInstalled):
						errMsg := fmt.Sprintf(
							"package %s: upgraded to version %s, which is older than installed version %s",
							expectedPkg.Name, actualVersion, expectedPkg.InstalledVersion)
						validationIssues = append(validationIssues, errMsg)
						failedPackages = append(failedPackages, expectedPkg.Name)
						log.Warnf("%s", errMsg)
					case vActual.Equal(vInstalled):
						log.Infof("Package %s version %s remained unchanged after upgrade attempt.", expectedPkg.Name, actualVersion)
					default:
						log.Infof("Package %s successfully upgraded from %s to %s.",
							expectedPkg.Name, expectedPkg.InstalledVersion, actualVersion)
					}
				} else {
					log.Infof("Package %s updated to %s (InstalledVersion %s was not parsable for comparison).",
						expectedPkg.Name, actualVersion, expectedPkg.InstalledVersion)
				}
			} else {
				log.Infof("Package %s updated to %s (no valid InstalledVersion for comparison or no FixedVersion specified).",
					expectedPkg.Name, actualVersion)
			}
		}
	}

	var uniqueFailedPkgsList []string
	if len(failedPackages) > 0 {
		uniqueFailedPkgsList = utils.DeduplicateStringSlice(failedPackages)
	}

	if len(validationIssues) > 0 {
		summaryError := errors.New(strings.Join(validationIssues, "; "))
		if !ignoreErrors {
			return uniqueFailedPkgsList, summaryError
		}
		log.Warnf("Python package validation issues (ignored): %v", summaryError)
	}

	return uniqueFailedPkgsList, nil
}

func (pm *pythonManager) upgradePackages(
	ctx context.Context,
	currentState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []byte, error) {
	var installPkgSpecs []string
	for _, u := range updates {
		// Validate package name for security
		if err := validatePythonPackageName(u.Name); err != nil {
			log.Errorf("Invalid package name %s: %v", u.Name, err)
			if !ignoreErrors {
				return nil, nil, fmt.Errorf("package name validation failed for %s: %w", u.Name, err)
			}
			continue
		}

		if u.FixedVersion != "" {
			// Validate version for security
			if err := validatePythonVersion(u.FixedVersion); err != nil {
				log.Errorf("Invalid version %s for package %s: %v", u.FixedVersion, u.Name, err)
				if !ignoreErrors {
					return nil, nil, fmt.Errorf("version validation failed for %s: %w", u.Name, err)
				}
				continue
			}
			// Use validated package name and version to create spec
			installPkgSpecs = append(installPkgSpecs, u.Name+"=="+u.FixedVersion)
		}
	}

	if len(installPkgSpecs) == 0 {
		log.Info("No Python packages to install or upgrade.")
		return currentState, []byte{}, nil
	}

	// First, detect if pip (or pip3) exists in the target image. If not, use tooling container fallback.
	pipExists, detectErr := pm.detectPip(ctx, currentState)
	if detectErr != nil {
		log.Warnf("pip detection encountered an issue; proceeding assuming pip absent: %v", detectErr)
	}

	if !pipExists {
		log.Infof("pip not found in target image. Falling back to tooling container strategy for Python updates.")
		return pm.upgradePackagesWithTooling(ctx, currentState, installPkgSpecs)
	}

	// Install all requested update packages using validated package specifications directly in target image
	pipInstalled := pm.installPythonPackages(currentState, installPkgSpecs, ignoreErrors)
	pipInstalled = pipInstalled.Run(llb.Args([]string{"pip", "check"})).Root()

	// Write updates-manifest to host for post-patch validation (pip freeze)
	const outputResultsTemplate = `sh -c 'pip freeze --all > %s; if [ $? -ne 0 ]; then echo "WARN: pip freeze returned $?"; fi'`
	outputResultsCmd := fmt.Sprintf(outputResultsTemplate, resultManifest)
	mkFolders := pipInstalled.File(llb.Mkdir(resultsPath, 0o744, llb.WithParents(true)))
	resultsWritten := mkFolders.Dir(resultsPath).Run(llb.Shlex(outputResultsCmd)).Root()
	resultsDiff := llb.Diff(pipInstalled, resultsWritten)

	resultsBytes, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &resultsDiff, filepath.Join(resultsPath, resultManifest))
	if err != nil {
		return nil, nil, err
	}
	return &pipInstalled, resultsBytes, nil
}

// installPythonPackages installs packages with --no-deps to prevent pip from
// silently floating unrelated dependencies to their latest published versions.
// If ignoreErrors is true, each package is attempted individually.
func (pm *pythonManager) installPythonPackages(currentState *llb.State, packageSpecs []string, ignoreErrors bool) llb.State {
	if len(packageSpecs) == 0 {
		return *currentState
	}
	if ignoreErrors {
		var installCommands []string
		for _, spec := range packageSpecs {
			installCommands = append(installCommands,
				fmt.Sprintf(`pip install --no-deps --timeout %d '%s' || printf "WARN: pip install failed for %s\n"`,
					defaultPipInstallTimeoutSeconds, spec, spec))
		}
		installCmd := fmt.Sprintf(`sh -c '%s'`, strings.Join(installCommands, "; "))
		return currentState.Run(
			llb.Shlex(installCmd),
			llb.WithProxy(utils.GetProxy()),
		).Root()
	}
	// Standard single command install (fail-fast)
	args := []string{"pip", "install", pipNoDeps, fmt.Sprintf("--timeout=%d", defaultPipInstallTimeoutSeconds)}
	args = append(args, packageSpecs...)
	return currentState.Run(
		llb.Args(args),
		llb.WithProxy(utils.GetProxy()),
	).Root()
}

// detectPip checks if pip or pip3 exists in the target image by creating a marker file if found.
func (pm *pythonManager) detectPip(ctx context.Context, currentState *llb.State) (bool, error) {
	checkCmd := `sh -c 'if command -v pip >/dev/null 2>&1; then echo ok > ` + pipCheckFile + `; elif command -v pip3 >/dev/null 2>&1; then echo ok > ` + pipCheckFile + `; fi'`
	checked := currentState.Run(llb.Shlex(checkCmd)).Root()
	_, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &checked, pipCheckFile)
	if err != nil {
		// File not found implies pip absent; treat other errors the same for now
		return false, nil
	}
	return true, nil
}

// detectPipAt checks if a pip binary exists at the given absolute path in the image.
// pipPath is passed as a positional argument ($1) rather than interpolated into the
// script string, preventing shell injection.
func (pm *pythonManager) detectPipAt(ctx context.Context, currentState *llb.State, pipPath string) (bool, error) {
	// sh -c 'SCRIPT' -- "$1": $0 is set to "copa-check", $1 is pipPath.
	script := `if [ -x "$1" ]; then echo ok > ` + pipCheckFile + `; fi`
	checked := currentState.Run(llb.Args([]string{"sh", "-c", script, "copa-check", pipPath})).Root()
	_, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &checked, pipCheckFile)
	if err != nil {
		return false, nil
	}
	return true, nil
}

// installPythonPackagesWithPip installs packages using a specific pip binary path
// with --no-deps so unrelated dependencies are not silently floated.
func (pm *pythonManager) installPythonPackagesWithPip(currentState *llb.State, pipPath string, packageSpecs []string, ignoreErrors bool) llb.State {
	if len(packageSpecs) == 0 {
		return *currentState
	}
	if ignoreErrors {
		// Pass pipPath as $1 and each package spec as subsequent positional args to prevent
		// shell injection from pipPath being interpolated into the command string.
		script := fmt.Sprintf(
			`pip="$1"; shift; for s in "$@"; do "$pip" install --no-deps --timeout %d "$s" || printf "WARN: pip install failed for %%s\n" "$s"; done`,
			defaultPipInstallTimeoutSeconds)
		args := []string{"sh", "-c", script, "copa-install", pipPath}
		args = append(args, packageSpecs...)
		return currentState.Run(
			llb.Args(args),
			llb.WithProxy(utils.GetProxy()),
		).Root()
	}
	args := []string{pipPath, "install", pipNoDeps, fmt.Sprintf("--timeout=%d", defaultPipInstallTimeoutSeconds)}
	args = append(args, packageSpecs...)
	return currentState.Run(
		llb.Args(args),
		llb.WithProxy(utils.GetProxy()),
	).Root()
}

// Resolve the interpreter independently of PATH so an activated venv cannot
// capture a system update. Let pip manage scripts only for its own scheme.
const pythonOwnsSite = `import importlib.util, os, sys, sysconfig
if (importlib.util.find_spec("pip") is not None and
    os.path.realpath(sys.argv[1]) == os.path.realpath(sysconfig.get_path("purelib"))):
    print("owned")
`

func (pm *pythonManager) siteInterpreter(ctx context.Context, state *llb.State, site string) string {
	if deriveVenvRoot(site) != "" || pm.config == nil || pm.config.Client == nil {
		return ""
	}
	const result = "/copa-site-owner"
	for _, py := range []string{"/usr/local/bin/python3", "/usr/bin/python3"} {
		probe := state.Run(llb.Args([]string{"sh", "-c", `"$1" -I -c "$2" "$3" > ` + result, "copa-owner", py, pythonOwnsSite, site}), llb.Network(llb.NetModeNone)).Root()
		data, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &probe, result)
		if err == nil && strings.TrimSpace(string(data)) == "owned" {
			return py
		}
	}
	return ""
}

func pythonSiteInstallArgs(py string, specs []string) []string {
	return append([]string{py, "-I", "-m", "pip", "--isolated", "install", "--no-cache-dir", "--disable-pip-version-check", pipNoDeps}, specs...)
}

func installPythonSiteWithTooling(current *llb.State, image, dir string, specs []string) llb.State {
	args := append([]string{"pip", "install", "--no-cache-dir", "--disable-pip-version-check", pipNoDeps, "--target", "/copa-pkgs"}, specs...)
	staged := llb.Image(image).Run(llb.Args(args), llb.WithProxy(utils.GetProxy())).Root()
	const guard = `if [ -e /copa-pkgs/bin ]; then echo "cannot safely install console scripts without the owning pip" >&2; exit 1; fi`
	staged = staged.Run(llb.Args([]string{"sh", "-c", guard}), llb.Network(llb.NetModeNone)).Root()
	cleaned := current.Run(llb.Args(staleSitePackagesCleanupArgs(dir, specs))).Root()
	return cleaned.File(llb.Copy(staged, "/copa-pkgs/", dir+"/", &llb.CopyInfo{CopyDirContentsOnly: true, CreateDestPath: true}))
}

// upgradePackagesToSitePackagesDir uses the owning installer to regenerate
// entry points. The fallback must not place console scripts in site-packages.
func (pm *pythonManager) upgradePackagesToSitePackagesDir(
	ctx context.Context,
	currentState *llb.State,
	sitePkgsDir string,
	installPkgSpecs []string,
) (*llb.State, []byte, error) {
	if len(installPkgSpecs) == 0 {
		return currentState, []byte{}, nil
	}
	if !strings.HasPrefix(sitePkgsDir, "/") {
		return nil, nil, fmt.Errorf("site-packages dir must be an absolute path: %s", sitePkgsDir)
	}
	if !validVenvRootPattern.MatchString(sitePkgsDir) {
		return nil, nil, fmt.Errorf("site-packages dir contains unsafe characters: %s", sitePkgsDir)
	}

	// Infer Python version from path (e.g. python3.12). When the path lacks a
	// minor version (such as Debian's /usr/lib/python3/dist-packages), query the
	// owning system interpreter (/usr/bin/python3, not PATH which may be shadowed
	// by a venv). If the minor version still cannot be determined, fail instead of
	// silently pulling python:3-slim with an incompatible CPython ABI.
	toolingTag := ""
	if m := pythonMinorVersionPattern.FindStringSubmatch(sitePkgsDir); len(m) == 2 {
		toolingTag = fmt.Sprintf("%s-slim", m[1])
	} else if detectedVer := pm.detectPythonMinorVersion(ctx, currentState, sitePkgsDir); detectedVer != "" {
		toolingTag = fmt.Sprintf("%s-slim", detectedVer)
	} else {
		return nil, nil, fmt.Errorf("cannot determine Python minor version for %s; refusing to guess CPython ABI with %s", sitePkgsDir, defaultToolingPythonTag)
	}
	toolingImage := fmt.Sprintf(toolingImageTemplate, toolingTag)
	log.Infof("Using tooling image %s for explicit site-packages path %s", toolingImage, sitePkgsDir)

	var merged llb.State
	if py := pm.siteInterpreter(ctx, currentState, sitePkgsDir); py != "" {
		merged = currentState.Run(llb.Args(pythonSiteInstallArgs(py, installPkgSpecs)), llb.WithProxy(utils.GetProxy())).Root()
	} else {
		merged = installPythonSiteWithTooling(currentState, toolingImage, sitePkgsDir, installPkgSpecs)
	}

	// Read back actual installed Name==Version metadata from the target
	// site-packages directory in the merged image instead of synthesizing
	// results from the requested specs.
	if err := pm.checkToolingDependencies(ctx, toolingImage, &merged, sitePkgsDir); err != nil {
		return nil, nil, err
	}
	resultsBytes, readErr := pm.readInstalledSitePackagesVersions(ctx, &merged, sitePkgsDir)
	if readErr != nil {
		return nil, nil, fmt.Errorf("failed to verify installed Python packages in %s: %w", sitePkgsDir, readErr)
	}
	return &merged, resultsBytes, nil
}

// detectPythonMinorVersion queries the interpreter owning sitePkgsDir (e.g.
// /usr/bin/python3 for /usr/lib/python3/dist-packages, never PATH which may be
// shadowed by a venv) for its major.minor version (e.g. "3.11").
func (pm *pythonManager) detectPythonMinorVersion(ctx context.Context, currentState *llb.State, sitePkgsDir string) string {
	if pm.config == nil || pm.config.Client == nil {
		return ""
	}
	const verFile = "/copa-python-minor-version"
	const script = `sp="$1"
py=""
case "$sp" in
  /usr/local/*) [ -x /usr/local/bin/python3 ] && py=/usr/local/bin/python3 ;;
  /usr/*) [ -x /usr/bin/python3 ] && py=/usr/bin/python3 ;;
esac
if [ -n "$py" ]; then
  "$py" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")' > ` + verFile + ` 2>/dev/null || true
fi`
	checked := currentState.Run(llb.Args([]string{"sh", "-c", script, "copa-py-ver", sitePkgsDir})).Root()
	data, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &checked, verFile)
	if err != nil {
		return ""
	}
	ver := strings.TrimSpace(string(data))
	if regexp.MustCompile(`^\d+\.\d+$`).MatchString(ver) {
		return ver
	}
	return ""
}

// readInstalledSitePackagesVersions inspects *.dist-info/METADATA files inside
// sitePkgsDir in the target BuildKit state and returns pip-freeze-style
// "Name==Version" lines positively observed on disk.
func (pm *pythonManager) readInstalledSitePackagesVersions(
	ctx context.Context,
	state *llb.State,
	sitePkgsDir string,
) ([]byte, error) {
	if pm.config == nil || pm.config.Client == nil {
		return nil, fmt.Errorf("buildkit client is nil")
	}
	const inspectScript = `set -eu
sp="$1"
out="$2"
: > "$out"
for meta in "$sp"/*.dist-info/METADATA; do
  [ -f "$meta" ] || continue
  name=$(awk -F': ' '/^Name:/{print $2; exit}' "$meta" | tr -d '\r')
  ver=$(awk -F': ' '/^Version:/{print $2; exit}' "$meta" | tr -d '\r')
  if [ -n "$name" ] && [ -n "$ver" ]; then
    printf '%s==%s\n' "$name" "$ver" >> "$out"
  fi
done`
	mkFolders := state.File(llb.Mkdir(resultsPath, 0o744, llb.WithParents(true)))
	outFile := filepath.Join(resultsPath, resultManifest)
	resultsWritten := mkFolders.Run(
		llb.Args([]string{"sh", "-c", inspectScript, "copa-read-dist-info", sitePkgsDir, outFile}),
	).Root()
	resultsDiff := llb.Diff(*state, resultsWritten)
	return buildkit.ExtractFileFromState(ctx, pm.config.Client, &resultsDiff, outFile)
}

// upgradeVenvPackages installs package upgrades in a specific virtual environment.
// It tries <venvRoot>/bin/pip first, then <venvRoot>/bin/pip3.
// If neither pip binary is found in the venv, it falls back to the tooling container
// strategy targeting <venvRoot>/lib/python*/site-packages/.
func (pm *pythonManager) upgradeVenvPackages(
	ctx context.Context,
	currentState *llb.State,
	venvRoot string,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []byte, error) {
	// Validate venvRoot before using it in any shell command to prevent injection.
	if err := validateVenvRoot(venvRoot); err != nil {
		return nil, nil, fmt.Errorf("invalid venv root path: %w", err)
	}

	var installPkgSpecs []string
	for _, u := range updates {
		if err := validatePythonPackageName(u.Name); err != nil {
			log.Errorf("Invalid package name %s in venv %s: %v", u.Name, venvRoot, err)
			if !ignoreErrors {
				return nil, nil, fmt.Errorf("package name validation failed for %s: %w", u.Name, err)
			}
			continue
		}
		if u.FixedVersion != "" {
			if err := validatePythonVersion(u.FixedVersion); err != nil {
				log.Errorf("Invalid version %s for package %s in venv %s: %v", u.FixedVersion, u.Name, venvRoot, err)
				if !ignoreErrors {
					return nil, nil, fmt.Errorf("version validation failed for %s: %w", u.Name, err)
				}
				continue
			}
			installPkgSpecs = append(installPkgSpecs, u.Name+"=="+u.FixedVersion)
		}
	}
	if len(installPkgSpecs) == 0 {
		return currentState, []byte{}, nil
	}

	// Determine whether the updates name a specific site-packages directory
	// inside this venv (e.g. /opt/venv/lib/python3.11/site-packages).
	reportedSiteDir := ""
	for _, u := range updates {
		if dir := explicitSitePackagesTargetDir(u.PkgPath); dir != "" {
			if reportedSiteDir == "" {
				reportedSiteDir = dir
			} else if reportedSiteDir != dir {
				return nil, nil, fmt.Errorf("ambiguous venv site-packages paths in %s: %q vs %q", venvRoot, reportedSiteDir, dir)
			}
		}
	}

	// Locate pip inside the venv.
	pipPath := ""
	candidates := []string{venvRoot + "/bin/pip", venvRoot + "/bin/pip3"}
	if isUserSiteRoot(deriveVenvRoot(venvRoot)) {
		// A pip found there installs into the system site-packages if it can write to it.
		candidates = nil
	}
	for _, candidate := range candidates {
		exists, err := pm.detectPipAt(ctx, currentState, candidate)
		if err != nil {
			log.Warnf("Error checking for pip at %s: %v", candidate, err)
		}
		if exists {
			pipPath = candidate
			break
		}
	}

	if pipPath == "" {
		// Fall back: use tooling container. Prefer the exact reported site-packages
		// directory from the updates when available so a venv containing multiple
		// lib/python*/site-packages trees never targets the wrong one.
		if reportedSiteDir != "" {
			log.Infof("No pip binary found in venv %s; using tooling container targeting reported %s.", venvRoot, reportedSiteDir)
			return pm.upgradePackagesToSitePackagesDir(ctx, currentState, reportedSiteDir, installPkgSpecs)
		}
		log.Infof("No pip binary found in venv %s; falling back to tooling container strategy.", venvRoot)
		return pm.upgradeVenvPackagesWithTooling(ctx, currentState, venvRoot, installPkgSpecs)
	}

	log.Infof("[venv %s] Installing packages using %s: %v", venvRoot, pipPath, installPkgSpecs)
	pipInstalled := pm.installPythonPackagesWithPip(currentState, pipPath, installPkgSpecs, ignoreErrors)
	pipInstalled = pipInstalled.Run(llb.Args([]string{pipPath, "check"})).Root()

	// When the report named a specific site-packages tree inside the venv,
	// read back metadata from THAT exact directory rather than trusting
	// `pip freeze` (which could report a different Python minor tree if the
	// venv contains multiple lib/python*/site-packages directories).
	if reportedSiteDir != "" {
		resultsBytes, err := pm.readInstalledSitePackagesVersions(ctx, &pipInstalled, reportedSiteDir)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to verify installed packages in %s: %w", reportedSiteDir, err)
		}
		return &pipInstalled, resultsBytes, nil
	}

	// Capture pip freeze for post-patch validation.
	// pipPath is passed as $1 to prevent shell injection.
	freezeScript := `"$1" freeze --all > ` + resultManifest + `; rc=$?; if [ $rc -ne 0 ]; then echo "WARN: pip freeze returned $rc"; fi`
	mkFolders := pipInstalled.File(llb.Mkdir(resultsPath, 0o744, llb.WithParents(true)))
	resultsWritten := mkFolders.Dir(resultsPath).Run(llb.Args([]string{"sh", "-c", freezeScript, "copa-freeze", pipPath})).Root()
	resultsDiff := llb.Diff(pipInstalled, resultsWritten)

	resultsBytes, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &resultsDiff, filepath.Join(resultsPath, resultManifest))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to capture pip freeze for venv %s: %w", venvRoot, err)
	}
	return &pipInstalled, resultsBytes, nil
}

// upgradeVenvPackagesWithTooling is the fallback when no pip binary is found in a venv.
// It detects the venv's site-packages directory and uses a tooling container to install packages there.
func (pm *pythonManager) upgradeVenvPackagesWithTooling(
	ctx context.Context,
	currentState *llb.State,
	venvRoot string,
	installPkgSpecs []string,
) (*llb.State, []byte, error) {
	// Detect site-packages directory inside the venv (glob for pythonX.Y).
	// venvRoot is validated by the caller (upgradeVenvPackages) before this point.
	// Pass it as a positional argument ($1) for defense-in-depth.
	detectScript := `for d in "$1"/lib/python*/site-packages; do if [ -d "$d" ]; then echo "$d" > ` + sitePackagesDetectFile + `; break; fi; done`
	detected := currentState.Run(llb.Args([]string{"sh", "-c", detectScript, "copa-detect", venvRoot})).Root()
	pathBytes, extractErr := buildkit.ExtractFileFromState(ctx, pm.config.Client, &detected, sitePackagesDetectFile)
	sitePkgsPath := strings.TrimSpace(string(pathBytes))
	if sitePkgsPath == "" {
		if extractErr != nil {
			return nil, nil, fmt.Errorf("unable to locate site-packages directory in venv %s: %w", venvRoot, extractErr)
		}
		return nil, nil, fmt.Errorf("unable to locate site-packages directory in venv %s", venvRoot)
	}
	log.Infof("Detected venv site-packages path: %s", sitePkgsPath)

	// Infer Python version from detected path.
	toolingTag := defaultToolingPythonTag
	if m := pythonMinorVersionPattern.FindStringSubmatch(sitePkgsPath); len(m) == 2 {
		toolingTag = fmt.Sprintf("%s-slim", m[1])
	}
	toolingImage := fmt.Sprintf(toolingImageTemplate, toolingTag)
	log.Infof("Using tooling image %s for venv %s", toolingImage, venvRoot)

	merged := installPythonSiteWithTooling(currentState, toolingImage, sitePkgsPath, installPkgSpecs)

	// Read back actual installed Name==Version metadata from the venv's
	// site-packages directory in the merged image instead of synthesizing results.
	if err := pm.checkToolingDependencies(ctx, toolingImage, &merged, sitePkgsPath); err != nil {
		return nil, nil, err
	}
	resultsBytes, readErr := pm.readInstalledSitePackagesVersions(ctx, &merged, sitePkgsPath)
	if readErr != nil {
		return nil, nil, fmt.Errorf("failed to verify installed Python packages in %s: %w", sitePkgsPath, readErr)
	}
	return &merged, resultsBytes, nil
}

// upgradePackagesWithTooling performs Python package upgrades using an external tooling container when pip is absent in target image.
// Strategy:
// 1. Detect an appropriate site-packages directory in target image from a list of candidate paths.
// 2. Infer Python version from detected path (pattern pythonX.Y) to select a matching tooling image; fallback to default tag.
// 3. In tooling image, pip install packages into /copa-pkgs using --target (no deps, expect fixed versions).
// 4. Copy installed package contents into detected site-packages path in target image state.
// 5. Synthesize a pip freeze style resultsBytes for validation (package==version per line) since pip isn't present in target.
func (pm *pythonManager) upgradePackagesWithTooling(
	ctx context.Context,
	currentState *llb.State,
	installPkgSpecs []string,
) (*llb.State, []byte, error) {
	// Candidate site-packages paths (we'll choose the path that already contains the most target packages)
	candidatePaths := []string{
		"/usr/local/lib/python*/site-packages",
		"/usr/lib/python*/site-packages",
		"/opt/python*/site-packages",
		"/usr/lib/az/lib/python*/site-packages", // Az CLI custom path
	}

	// Build list of package base names (lowercase, normalize underscores to hyphens) for detection heuristics
	var pkgBaseNames []string
	for _, spec := range installPkgSpecs {
		parts := strings.SplitN(spec, "==", 2)
		name := parts[0]
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		pkgBaseNames = append(pkgBaseNames, name)
	}

	// Shell logic to pick directory with highest match count of existing packages
	detectScriptBuilder := strings.Builder{}
	detectScriptBuilder.WriteString("set -e; best=''; bestc=-1; pkgs=\"")
	for i, n := range pkgBaseNames {
		if i > 0 {
			detectScriptBuilder.WriteString(" ")
		}
		detectScriptBuilder.WriteString(n)
	}
	detectScriptBuilder.WriteString("\"; for pattern in")
	for _, p := range candidatePaths {
		fmt.Fprintf(&detectScriptBuilder, " '%s'", p)
	}
	detectScriptBuilder.WriteString("; do for d in $pattern; do [ -d \"$d\" ] || continue; c=0; for p in $pkgs; do if [ -d \"$d/$p\" ] || ls \"$d\" 2>/dev/null | grep -i -q \"^$p-.*\\.dist-info$\"; then c=$((c+1)); fi; done; if [ $c -gt $bestc ]; then bestc=$c; best=$d; fi; done; done; if [ -n \"$best\" ]; then echo $best > ") // nolint: lll
	detectScriptBuilder.WriteString(sitePackagesDetectFile)
	detectScriptBuilder.WriteString("; else for pattern in")
	for _, p := range candidatePaths {
		fmt.Fprintf(&detectScriptBuilder, " '%s'", p)
	}
	detectScriptBuilder.WriteString("; do for d in $pattern; do if [ -d \"$d\" ]; then echo $d > ")
	detectScriptBuilder.WriteString(sitePackagesDetectFile)
	detectScriptBuilder.WriteString("; exit 0; fi; done; done; fi")

	detectCmd := fmt.Sprintf("sh -c '%s'", detectScriptBuilder.String())
	detected := currentState.Run(llb.Shlex(detectCmd)).Root()
	pathBytes, _ := buildkit.ExtractFileFromState(ctx, pm.config.Client, &detected, sitePackagesDetectFile)
	sitePkgsPath := strings.TrimSpace(string(pathBytes))
	if sitePkgsPath == "" {
		return nil, nil, fmt.Errorf("unable to locate site-packages directory in target image (searched: %v)", candidatePaths)
	}
	// Validate sitePkgsPath to prevent shell injection via crafted image filesystem paths
	validSitePackagesPath := regexp.MustCompile(`^/[a-zA-Z0-9/_.\-]+$`)
	if !validSitePackagesPath.MatchString(sitePkgsPath) {
		return nil, nil, fmt.Errorf("detected site-packages path contains invalid characters: %q", sitePkgsPath)
	}
	log.Infof("Detected Python site-packages path: %s", sitePkgsPath)

	// Infer python version from path
	pyVersion := ""
	if m := pythonMinorVersionPattern.FindStringSubmatch(sitePkgsPath); len(m) == 2 {
		pyVersion = m[1]
	}

	toolingTag := defaultToolingPythonTag
	if pyVersion != "" {
		// produce e.g. 3.12-slim
		toolingTag = fmt.Sprintf("%s-slim", pyVersion)
	}
	toolingImage := fmt.Sprintf(toolingImageTemplate, toolingTag)
	log.Infof("Using tooling image %s for Python package operations", toolingImage)

	// Build install command in tooling image
	merged := installPythonSiteWithTooling(currentState, toolingImage, sitePkgsPath, installPkgSpecs)

	// Read back actual installed Name==Version metadata from the detected
	// site-packages directory in the merged image instead of synthesizing results.
	if err := pm.checkToolingDependencies(ctx, toolingImage, &merged, sitePkgsPath); err != nil {
		return nil, nil, err
	}
	resultsBytes, readErr := pm.readInstalledSitePackagesVersions(ctx, &merged, sitePkgsPath)
	if readErr != nil {
		return nil, nil, fmt.Errorf("failed to verify installed Python packages in %s: %w", sitePkgsPath, readErr)
	}
	return &merged, resultsBytes, nil
}

// Inspect only the candidate tree. Adding it to sys.path or using the tooling
// image's installed distribution list could mask an absent runtime dependency.
const pythonCheckRequirements = `
import json
import sys
from importlib.metadata import distributions
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name

# The first distribution on the target's search path wins. Check
# requirements of the patched tree even if another copy shadows it.
packages = {}
target = {}
markers = json.loads(sys.argv[3])
for directory in sys.argv[4:]:
    local = {}
    for dist in distributions(path=[directory]):
        name = canonicalize_name(dist.metadata["Name"])
        if name in local:
            sys.exit("ambiguous installed distribution: " + name)
        local[name] = dist
        packages.setdefault(name, dist)
    if directory == sys.argv[1]:
        target = local

conflicts = {}
for name, dist in list(packages.items()) + list(target.items()):
    for spec in dist.requires or []:
        req = Requirement(spec)
        if req.marker:
            if not markers:
                sys.exit("cannot verify Python dependency markers without target interpreter metadata")
            if not req.marker.evaluate(markers):
                continue
        installed = packages.get(canonicalize_name(req.name))
        if installed is None or not req.specifier.contains(installed.version, prereleases=True):
            conflicts[name] = (name + " requires " + str(req) + ", found " +
                     (installed.version if installed else "no installed distribution"))
with open(sys.argv[2], "w") as report:
    json.dump(conflicts, report)
`

type pythonConflicts map[string]string

func (c pythonConflicts) Error() string {
	return fmt.Sprintf("unsatisfied Python requirements: %v", map[string]string(c))
}

func splitPythonConflicts(pkgs unversioned.LangUpdatePackages, conflicts pythonConflicts) (remaining, skipped unversioned.LangUpdatePackages) {
	for _, pkg := range pkgs {
		if _, bad := conflicts[normalizePythonPackageName(pkg.Name)]; bad {
			skipped = append(skipped, pkg)
		} else {
			remaining = append(remaining, pkg)
		}
	}
	return remaining, skipped
}

// Probe the target with site hooks disabled. The tooling Python can have
// a different patch release, architecture, or implementation.
const pythonTargetEnvironment = `import json, os, platform, site, sys
v = sys.implementation.version
impl = ".".join(map(str, v[:3]))
if v.releaselevel != "final":
    impl += v.releaselevel[0] + str(v.serial)
print(json.dumps(dict(
    implementation_name=sys.implementation.name, implementation_version=impl,
    os_name=os.name, platform_machine=platform.machine(),
    platform_python_implementation=platform.python_implementation(),
    platform_release=platform.release(), platform_system=platform.system(),
    platform_version=platform.version(), python_full_version=platform.python_version(),
    python_version=".".join(platform.python_version_tuple()[:2]),
    sys_platform=sys.platform, extra="")))
paths = [os.path.realpath(p) for p in site.getsitepackages() if os.path.isdir(p)]
if os.path.realpath(sys.argv[1]) in paths or sys.argv[2:] == ["user"]:
    for path in paths:
        print(path)`

func (pm *pythonManager) targetPythonEnvironment(ctx context.Context, candidate *llb.State, siteDir string) (string, []string) {
	const result = "/copa-python-sites"
	root := deriveVenvRoot(siteDir)
	// A user installation belongs to the system Python of the version in its path.
	userVersion := ""
	if m := pythonMinorVersionPattern.FindStringSubmatch(siteDir); isUserSiteRoot(root) && m != nil {
		userVersion = m[1]
	}
	const script = `py=/usr/bin/python3
 if [ -n "$4" ]; then
    py="/usr/local/bin/python$4"
    if [ ! -x "$py" ]; then py="/usr/bin/python$4"; fi
 elif [ -n "$2" ]; then
    py="$2/bin/python"
    if [ ! -x "$py" ]; then py="$2/bin/python3"; fi
 elif [ -x /usr/local/bin/python3 ] && [ "${1#/usr/local/}" != "$1" ]; then
    py=/usr/local/bin/python3
 fi
 "$py" -I -S -c "$3" "$1" ${4:+user} > ` + result
	probe := candidate.Run(llb.Args([]string{"sh", "-c", script, "copa-sites", siteDir, root, pythonTargetEnvironment, userVersion}), llb.Network(llb.NetModeNone)).Root()
	data, err := buildkit.ExtractFileFromState(ctx, pm.config.Client, &probe, result)
	if err != nil || len(data) == 0 {
		return "null", nil
	}
	markers, dirs, _ := strings.Cut(string(data), "\n")
	var paths []string
	if userVersion != "" {
		paths = append(paths, siteDir)
	} else if root != "" {
		return markers, nil
	}
	for _, dir := range strings.Split(dirs, "\n") {
		if filepath.IsAbs(dir) && filepath.Clean(dir) == dir && validVenvRootPattern.MatchString(dir) &&
			(strings.HasSuffix(dir, sitePackagesSuffix) || strings.HasSuffix(dir, distPackagesSuffix)) && !slices.Contains(paths, dir) {
			paths = append(paths, dir)
		}
	}
	return markers, paths
}

// checkToolingDependencies runs without importing any target application code.
// An invalid environment fails the batch before its candidate can be promoted.
func (pm *pythonManager) checkToolingDependencies(ctx context.Context, image string, candidate *llb.State, siteDir string) error {
	const reportPath = "/copa-requirements.json"
	args := []string{"python", "-I", "-c", pythonCheckRequirements, "/copa-site", reportPath}
	runOpts := []llb.RunOption{llb.AddMount("/copa-site", *candidate, llb.SourcePath(siteDir), llb.Readonly), llb.Network(llb.NetModeNone)}
	markers, sites := pm.targetPythonEnvironment(ctx, candidate, siteDir)
	args = append(args, markers)
	if !slices.Contains(sites, siteDir) {
		sites = []string{siteDir}
	}
	for i, dir := range sites {
		if dir == siteDir {
			args = append(args, "/copa-site")
			continue
		}
		mount := fmt.Sprintf("/copa-deps-%d", i)
		args = append(args, mount)
		runOpts = append(runOpts, llb.AddMount(mount, *candidate, llb.SourcePath(dir), llb.Readonly))
	}
	check := llb.Image(image).Run(append(runOpts, llb.Args(args))...).Root()
	var opts []llb.ConstraintsOpt
	if pm.config.Platform != nil {
		opts = append(opts, llb.Platform(*pm.config.Platform))
	}
	def, err := check.Marshal(ctx, opts...)
	if err != nil {
		return fmt.Errorf("preparing Python requirements check: %w", err)
	}
	res, err := pm.config.Client.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	if err != nil {
		return fmt.Errorf("checking Python dependencies in %s: %w", siteDir, err)
	}
	ref, err := res.SingleRef()
	if err != nil {
		return err
	}
	data, err := ref.ReadFile(ctx, gwclient.ReadRequest{Filename: reportPath})
	if err != nil {
		return err
	}
	var conflicts pythonConflicts
	if err = json.Unmarshal(data, &conflicts); err != nil {
		return err
	}
	if len(conflicts) > 0 {
		return conflicts
	}
	return nil
}

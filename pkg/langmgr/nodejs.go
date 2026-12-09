package langmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

const (
	npmInstallTimeoutSeconds    = 600
	npmCheckFile                = "/copa-npm-check"
	packageJSONDetectFile       = "/copa-package-json-path"
	globalNodeModulesDetectFile = "/copa-global-node-modules-path"
	defaultToolingNodeTag       = "lts-alpine" // Latest Active LTS (automatically tracks current LTS version)
	toolingNodeTemplate         = "docker.io/library/node:%s"
	npmVersionLatest            = "latest" // Fallback npm version when Node.js version is unknown
)

type nodejsManager struct {
	config         *buildkit.Config
	workingFolder  string
	targetOutcomes []unversioned.TargetOutcome
}

func (nm *nodejsManager) LastTargetOutcomes() []unversioned.TargetOutcome {
	out := make([]unversioned.TargetOutcome, len(nm.targetOutcomes))
	copy(out, nm.targetOutcomes)
	return out
}

func (nm *nodejsManager) HandledPackageTypes() []string {
	return []string{utils.NodePackages}
}

func (nm *nodejsManager) recordOutcome(u *unversioned.UpdatePackage, observed string, status unversioned.TargetOutcomeStatus, reason string) {
	nm.targetOutcomes = append(nm.targetOutcomes, unversioned.TargetOutcome{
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

// validNodePackageNamePattern defines the regex pattern for valid npm package names
// Based on npm package naming rules: https://docs.npmjs.com/cli/v7/configuring-npm/package-json#name
var validNodePackageNamePattern = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)

// getPackageBaseName returns the base name of an npm package for tarball URLs.
// For scoped packages like "@babel/core", the tarball is named "core-1.0.0.tgz".
// For unscoped packages like "lodash", the tarball is named "lodash-1.0.0.tgz".
func getPackageBaseName(name string) string {
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		return name[idx+1:]
	}
	return name
}

// getNpmTarballURL returns a shell expression that resolves the npm registry tarball URL for a package.
// It respects custom npm registries configured via .npmrc or NPM_CONFIG_REGISTRY.
// Scoped packages like "@babel/core" use URL encoding: @babel%2Fcore.
func getNpmTarballURL(name, version string) string {
	encodedName := name
	if strings.HasPrefix(name, "@") {
		encodedName = strings.Replace(name, "/", "%2F", 1)
	}
	return fmt.Sprintf("https://registry.npmjs.org/%s/-/%s-%s.tgz", encodedName, getPackageBaseName(name), version)
}

// validateNodePackageName validates that a package name is safe for use in shell commands.
func validateNodePackageName(name string) error {
	if name == "" {
		return fmt.Errorf("package name cannot be empty")
	}
	if len(name) > 214 {
		return fmt.Errorf("package name too long (max 214 characters)")
	}
	if !validNodePackageNamePattern.MatchString(name) {
		return fmt.Errorf("invalid package name format: %s", name)
	}
	// Additional safety checks for shell injection
	if strings.ContainsAny(name, ";&|`$(){}[]<>\"'\\") {
		return fmt.Errorf("package name contains unsafe characters: %s", name)
	}
	return nil
}

// validateNodeVersion validates that a version string is safe for use in shell commands.
func validateNodeVersion(version string) error {
	if version == "" {
		return fmt.Errorf("version cannot be empty")
	}
	// Check if it's a valid semver version
	if !isValidNodeVersion(version) {
		return fmt.Errorf("invalid version format: %s", version)
	}
	// Additional safety checks for shell injection
	if strings.ContainsAny(version, ";&|`$(){}[]<>\"'\\") {
		return fmt.Errorf("version contains unsafe characters: %s", version)
	}
	return nil
}

// isValidNodeVersion checks if a version string is a valid semver version.
func isValidNodeVersion(v string) bool {
	// Trivy can return a list like "1.2.3, 2.0.0". We just need one to be valid.
	parts := strings.Split(v, ",")
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		trimmed = strings.TrimPrefix(trimmed, "v")
		if _, err := semver.NewVersion(trimmed); err == nil {
			return true // Found at least one valid version.
		}
	}
	return false
}

// cleanAndGetFirstVersion extracts the first valid version from a potentially comma-separated string.
func cleanAndGetFirstVersion(v string) string {
	parts := strings.Split(v, ",")
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		trimmed = strings.TrimPrefix(trimmed, "v")
		if _, err := semver.NewVersion(trimmed); err == nil {
			return trimmed // Return the first one that's valid.
		}
	}
	return v // Fallback to original if none are valid
}

// isLessThanNodeVersion compares two semver version strings.
// It returns true if v1 is less than v2, and false if there's an error.
func isLessThanNodeVersion(v1, v2 string) bool {
	// Clean the version strings to get a single, valid version for comparison.
	cleanV1 := cleanAndGetFirstVersion(v1)
	cleanV2 := cleanAndGetFirstVersion(v2)

	ver1, err1 := semver.NewVersion(cleanV1)
	if err1 != nil {
		log.Warnf("Error parsing Node version '%s' from '%s': %v", cleanV1, v1, err1)
		return false
	}
	ver2, err2 := semver.NewVersion(cleanV2)
	if err2 != nil {
		log.Warnf("Error parsing Node version '%s' from '%s': %v", cleanV2, v2, err2)
		return false
	}
	return ver1.LessThan(ver2)
}

// getDirectDependencies reads a package.json from the image state and returns a set of its direct dependencies.
func getDirectDependencies(ctx context.Context, c gwclient.Client, st *llb.State, workDir string) (map[string]bool, error) {
	deps := make(map[string]bool)
	pkgJSONPath := filepath.Join(workDir, "package.json")

	reader := st.File(llb.Copy(*st, pkgJSONPath, "/tmp/package.json.out", &llb.CopyInfo{AllowWildcard: true}))

	def, err := reader.Marshal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal state for reading package.json: %w", err)
	}

	// Step 1: Solve the state to get a result.
	result, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB()})
	if err != nil {
		return nil, fmt.Errorf("could not solve for package.json in %s: %w", workDir, err)
	}

	// Step 2: Get the file reference from the result.
	ref, err := result.SingleRef()
	if err != nil {
		return nil, fmt.Errorf("failed to get reference from solved package.json: %w", err)
	}

	// Step 3: Read the file from the reference.
	data, err := ref.ReadFile(ctx, gwclient.ReadRequest{Filename: "/tmp/package.json.out"})
	if err != nil {
		return nil, fmt.Errorf("could not read package.json from %s: %w", workDir, err)
	}

	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("could not parse package.json from %s: %w", workDir, err)
	}

	for dep := range pkg.Dependencies {
		deps[dep] = true
	}
	for dep := range pkg.DevDependencies {
		deps[dep] = true
	}

	return deps, nil
}

// hasNpmVulnerabilities checks if any updates target npm's dependencies.
// Returns true if any vulnerability is in npm's dependency tree.
func hasNpmVulnerabilities(updates unversioned.LangUpdatePackages) bool {
	for _, u := range updates {
		if strings.Contains(u.PkgPath, "/node_modules/npm/") {
			return true
		}
	}
	return false
}

// selectNpmVersionForNode returns the appropriate npm version for a given Node.js major version.
// This ensures compatibility between npm and Node.js versions.
func selectNpmVersionForNode(nodeVersion string) string { //nolint:unused // kept for potential future use
	if nodeVersion == "" {
		return npmVersionLatest // Fallback when Node version unknown
	}

	parts := strings.Split(nodeVersion, ".")
	if len(parts) == 0 {
		return npmVersionLatest
	}

	majorVersion, err := strconv.Atoi(parts[0])
	if err != nil {
		return npmVersionLatest
	}

	switch {
	case majorVersion >= 23:
		return "^11.0.0" // Future versions use npm 11+
	case majorVersion == 22:
		return "^10.0.0" // Node 22 can use npm 10 or 11, use 10 for safety
	case majorVersion >= 18:
		return "^10.0.0" // Node 18-21 use npm 10
	case majorVersion >= 14:
		return "^9.0.0" // Node 14-17 use npm 9
	default:
		return npmVersionLatest // Old versions: best effort
	}
}

// selectToolingNodeVersion selects the appropriate Node.js tooling image version.
// It uses the detected version from the image if available, otherwise falls back to latest Active LTS.
// Returns a tag like "18-alpine" or "22-alpine".
func selectToolingNodeVersion(detectedVersion string) string {
	if detectedVersion == "" {
		log.Debugf("No Node.js version detected from image, using latest LTS: %s", defaultToolingNodeTag)
		return defaultToolingNodeTag
	}

	// Extract major version from detected version (e.g., "18" from "18.20.3")
	parts := strings.Split(detectedVersion, ".")
	if len(parts) == 0 {
		log.Warnf("Invalid Node.js version format '%s', using default: %s", detectedVersion, defaultToolingNodeTag)
		return defaultToolingNodeTag
	}

	majorVersion := parts[0]

	// Validate it's a number
	if _, err := strconv.Atoi(majorVersion); err != nil {
		log.Warnf("Invalid major version '%s' in detected version '%s', using default: %s",
			majorVersion, detectedVersion, defaultToolingNodeTag)
		return defaultToolingNodeTag
	}

	toolingTag := fmt.Sprintf("%s-alpine", majorVersion)
	log.Infof("Using Node.js tooling image version %s (detected from image: %s)", toolingTag, detectedVersion)
	return toolingTag
}

// extractAppPathsFromUpdates derives application directories from vulnerability PkgPath fields.
// Example: "var/lib/ghost/versions/6.2.0/node_modules/@babel/runtime/package.json"
//
//	-> "/var/lib/ghost/versions/6.2.0".
func extractAppPathsFromUpdates(updates unversioned.LangUpdatePackages) []string {
	pathMap := make(map[string]bool)

	for _, u := range updates {
		if u.PkgPath == "" {
			continue
		}

		// Ensure leading slash
		pkgPath := u.PkgPath
		if !strings.HasPrefix(pkgPath, "/") {
			pkgPath = "/" + pkgPath
		}

		// Find first node_modules in path and extract everything before it so
		// nested app dependencies (e.g. /app/node_modules/a/node_modules/b/package.json)
		// still resolve to their owning app directory (/app).
		if idx := strings.Index(pkgPath, "/node_modules/"); idx != -1 {
			appPath := pkgPath[:idx]
			pathMap[appPath] = true
		}
	}

	var paths []string
	for p := range pathMap {
		paths = append(paths, p)
	}
	return paths
}

// filterNodePackages returns only the packages that are Node.js packages.
func filterNodePackages(langUpdates unversioned.LangUpdatePackages) unversioned.LangUpdatePackages {
	var nodePackages unversioned.LangUpdatePackages
	for _, pkg := range langUpdates {
		if pkg.Type == utils.NodePackages {
			nodePackages = append(nodePackages, pkg)
		}
	}
	return nodePackages
}

// InstallUpdates installs Node.js package updates using npm.
func (nm *nodejsManager) InstallUpdates(
	ctx context.Context,
	currentState *llb.State,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	nm.targetOutcomes = nil
	var errPkgsReported []string

	// Filter for Node.js packages only
	nodeUpdates := filterNodePackages(manifest.LangUpdates)
	if len(nodeUpdates) == 0 {
		log.Debug("No Node.js packages found to update.")
		return currentState, []string{}, nil
	}

	nodeComparer := VersionComparer{isValidNodeVersion, isLessThanNodeVersion}
	updatesToAttempt, err := GetUniqueLatestUpdates(nodeUpdates, nodeComparer, ignoreErrors)
	if err != nil {
		for _, u := range nodeUpdates {
			errPkgsReported = append(errPkgsReported, u.Name)
		}
		return currentState, errPkgsReported, fmt.Errorf("failed to determine unique latest Node updates: %w", err)
	}

	if len(updatesToAttempt) == 0 {
		log.Warn("No Node.js update packages were specified to apply.")
		return currentState, []string{}, nil
	}
	ResolveHealthyTargetVersions(ctx, utils.NodePackages, updatesToAttempt, NewRegistryChecker())
	log.Debugf("Attempting to update latest unique npm packages: %v", updatesToAttempt)

	// Perform the upgrade
	updatedImageState, upgradeErr := nm.upgradePackages(ctx, currentState, &manifest.Metadata, updatesToAttempt, ignoreErrors)
	if upgradeErr != nil {
		log.Errorf("Failed to upgrade Node.js packages: %v", upgradeErr)
		for _, u := range updatesToAttempt {
			if !slices.Contains(errPkgsReported, u.Name) {
				errPkgsReported = append(errPkgsReported, u.Name)
			}
		}
		if !ignoreErrors {
			return currentState, errPkgsReported, fmt.Errorf("nodejs package upgrade operation failed: %w", upgradeErr)
		}
		log.Warnf("Node.js package upgrade operation failed but errors are ignored.")
		return currentState, errPkgsReported, nil
	}

	// Surface any individual failed/skipped target outcomes as errored packages
	// so callers that fall back to name-based filtering also exclude them.
	for _, o := range nm.targetOutcomes {
		if o.Status != unversioned.TargetStatusVerified && !slices.Contains(errPkgsReported, o.Name) {
			errPkgsReported = append(errPkgsReported, o.Name)
		}
	}

	if len(errPkgsReported) > 0 {
		log.Infof("Node.js packages reported as problematic: %v", errPkgsReported)
	} else {
		log.Info("All Node.js packages successfully updated.")
	}

	return updatedImageState, errPkgsReported, nil
}

func (nm *nodejsManager) upgradePackages(
	ctx context.Context,
	currentState *llb.State,
	metadata *unversioned.Metadata,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, error) {
	// Validate and filter all package names and versions first so rejected
	// updates are never passed to downstream commands or tooling containers.
	validUpdates := make(unversioned.LangUpdatePackages, 0, len(updates))
	for i := range updates {
		u := &updates[i]
		if err := validateNodePackageName(u.Name); err != nil {
			log.Errorf("Invalid package name %s: %v", u.Name, err)
			nm.recordOutcome(u, "", unversioned.TargetStatusFailed, err.Error())
			if !ignoreErrors {
				return nil, fmt.Errorf("package name validation failed for %s: %w", u.Name, err)
			}
			continue
		}

		if u.FixedVersion != "" {
			if err := validateNodeVersion(u.FixedVersion); err != nil {
				log.Errorf("Invalid version %s for package %s: %v", u.FixedVersion, u.Name, err)
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, err.Error())
				if !ignoreErrors {
					return nil, fmt.Errorf("version validation failed for %s: %w", u.Name, err)
				}
				continue
			}
		}
		validUpdates = append(validUpdates, *u)
	}
	updates = validUpdates
	if len(updates) == 0 {
		return currentState, nil
	}

	// Detect if npm exists in the target image
	npmExists, detectErr := nm.detectNpm(ctx, currentState)
	if detectErr != nil {
		log.Warnf("npm detection encountered an issue; proceeding assuming npm absent: %v", detectErr)
	}

	if !npmExists {
		log.Infof("npm not found in target image. Falling back to tooling container strategy for Node.js updates.")
		return nm.upgradePackagesWithTooling(ctx, currentState, metadata, updates, ignoreErrors)
	}

	// Separate vulnerabilities into two lists
	var userAppUpdates unversioned.LangUpdatePackages
	var globalUpdates unversioned.LangUpdatePackages

	// Get the global root path to distinguish between global and app vulnerabilities.
	globalNodeModules, _ := nm.detectGlobalNodeModules(ctx, currentState)
	globalPathSet := make(map[string]bool)
	for _, p := range globalNodeModules {
		globalPathSet[p] = true
	}

	for _, u := range updates {
		isGlobal := false
		// Normalize the package path to ensure it has a leading slash
		pkgPath := u.PkgPath
		if !strings.HasPrefix(pkgPath, "/") {
			pkgPath = "/" + pkgPath
		}

		for pathPrefix := range globalPathSet {
			if strings.HasPrefix(pkgPath, pathPrefix) || strings.Contains(pkgPath, "/node_modules/npm/") {
				globalUpdates = append(globalUpdates, u)
				isGlobal = true
				break
			}
		}
		if !isGlobal {
			userAppUpdates = append(userAppUpdates, u)
		}
	}

	updatedState := *currentState

	appPaths := extractAppPathsFromUpdates(userAppUpdates)
	switch {
	case len(appPaths) > 0:
		log.Infof("Detected Node.js application paths from vulnerability report: %v", appPaths)
		for _, appPath := range appPaths {
			if _, err := getDirectDependencies(ctx, nm.config.Client, &updatedState, appPath); err != nil {
				log.Warnf("Path %s does not appear to be a valid Node.js project (missing package.json?), skipping.", appPath)
				for i := range userAppUpdates {
					u := &userAppUpdates[i]
					if pkgDir := nodePackageDirFromPkgPath(u.PkgPath); pkgDir != "" && nodePkgDirOwnedByApp(pkgDir, appPath) {
						nm.recordOutcome(u, "", unversioned.TargetStatusSkipped, fmt.Sprintf("invalid Node.js project at %s", appPath))
					}
				}
				continue
			}
			log.Infof("Updating packages in %s", appPath)
			// Pass ONLY the user app updates to the installer.
			nextState, installErr := nm.installNodePackages(ctx, &updatedState, appPath, userAppUpdates, ignoreErrors)
			if installErr != nil {
				if !ignoreErrors {
					return nil, installErr
				}
				log.Warnf("Some Node.js updates failed in %s (ignored): %v", appPath, installErr)
			}
			updatedState = nextState
		}
	case len(userAppUpdates) > 0:
		log.Warn("No Node.js application paths could be derived from user app updates; marking targets as skipped.")
		for i := range userAppUpdates {
			nm.recordOutcome(&userAppUpdates[i], "", unversioned.TargetStatusSkipped, "no owning Node.js application path found")
		}
	default:
		log.Debug("No user application vulnerabilities found to patch.")
	}

	// --- Process Global Vulnerabilities ---
	if len(globalUpdates) > 0 {
		log.Info("Checking for globally installed Node.js packages with vulnerable dependencies...")
		// Pass ONLY the global updates to the global patcher.
		globalPatchedState, globalErr := nm.upgradeGlobalPackages(ctx, &updatedState, metadata, globalUpdates, ignoreErrors)
		if globalErr != nil {
			if !ignoreErrors {
				return nil, fmt.Errorf("failed to patch global packages: %w", globalErr)
			}
			log.Warnf("Failed to patch global packages but continuing due to ignore-errors: %v", globalErr)
		} else {
			updatedState = *globalPatchedState
		}
	} else {
		log.Debug("No global package vulnerabilities found to patch.")
	}

	// Clean up npm cache and remove old vulnerable package tarballs
	// This is crucial to prevent Trivy from detecting old cached vulnerable packages
	log.Info("Aggressively cleaning npm cache and removing all cached package files")
	cleanupCmd := `sh -c '` +
		// Run npm cache clean (may fail if npm not available, that's ok)
		`npm cache clean --force 2>&1 || echo "WARN: npm cache clean command failed"; ` +
		// Find and remove ALL .npm cache directories across the entire filesystem
		`find / -type d -path "*/.npm/_cacache" -prune -exec rm -rf {} \; 2>&1 || echo "WARN: find command for .npm/_cacache failed"; ` +
		// Also target common known cache locations explicitly
		`rm -rf /root/.npm 2>&1 || echo "WARN: Failed to remove /root/.npm"; ` +
		`rm -rf ~/.npm 2>&1 || echo "WARN: Failed to remove ~/.npm"; ` +
		`rm -rf /home/*/.npm 2>&1 || echo "WARN: Failed to remove /home/*/.npm"; ` +
		// Remove npm's global cache if it exists
		`rm -rf /tmp/npm-* 2>&1 || echo "WARN: Failed to remove /tmp/npm-*"'`
	updatedState = updatedState.Run(llb.Shlex(cleanupCmd), llb.WithProxy(utils.GetProxy())).Root()

	return &updatedState, nil
}

// shellQuote wraps s in single quotes and escapes embedded single quotes so it can be
// safely passed as a shell argument.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// nodePackageDirFromPkgPath resolves the exact package directory from a Trivy
// PkgPath (e.g. "app/node_modules/a/node_modules/minimatch/package.json" ->
// "/app/node_modules/a/node_modules/minimatch"). Returns "" when pkgPath does
// not point to an actual package root directly under node_modules (rejecting
// path traversal segments and vendored/compiled subpaths such as
// "node_modules/next/dist/compiled/cookie/package.json").
func nodePackageDirFromPkgPath(pkgPath string) string {
	if pkgPath == "" {
		return ""
	}
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimSuffix(p, "/package.json")
	cleaned := filepath.Clean(p)
	// Verify containment AFTER cleaning so "../" traversal cannot escape node_modules.
	const marker = "/node_modules/"
	idx := strings.LastIndex(cleaned, marker)
	if idx == -1 {
		return ""
	}
	rel := cleaned[idx+len(marker):]
	if rel == "" {
		return ""
	}
	// A real npm package root directly under node_modules is either:
	//   - unscoped: "<pkg>" (1 path segment)
	//   - scoped:   "@scope/<pkg>" (2 path segments)
	// Deeper subpaths (e.g. "next/dist/compiled/cookie") are bundled/vendored
	// internals, not independently replaceable npm package roots.
	parts := strings.Split(rel, "/")
	if strings.HasPrefix(parts[0], "@") {
		if len(parts) != 2 || parts[1] == "" {
			return ""
		}
	} else if len(parts) != 1 {
		return ""
	}
	return cleaned
}

// nodePkgDirOwnedByApp returns true when pkgDir resides inside appDir's own
// node_modules tree (e.g. /app/node_modules/...), excluding separate child
// projects like /app/admin/node_modules/... when appDir is /app.
func nodePkgDirOwnedByApp(pkgDir, appDir string) bool {
	if pkgDir == "" || appDir == "" {
		return false
	}
	base := strings.TrimRight(appDir, "/")
	return strings.HasPrefix(pkgDir, base+"/node_modules/")
}

// scopedNodeReplaceScript is a static POSIX sh script executed via llb.Args
// (never interpolated with report data) to replace a single Node.js package
// directory safely:
//
//	$1 = pkgDir (absolute path to package directory)
//	$2 = package name
//	$3 = expected installed version (empty skips version pre-check)
//	$4 = fixed version
//	$5 = tarball URL
//	$6 = temp tarball file path
//
// It verifies package.json exists and matches $3 (when non-empty), preserves
// any nested node_modules/ directory instead of deleting it, downloads and
// safely extracts the tarball (rejecting traversal/symlinks), and verifies the
// extracted package.json version equals $4.
const scopedNodeReplaceScript = `set -eu
PKG_DIR="$1"
PKG_NAME="$2"
EXPECTED_VER="$3"
FIXED_VER="$4"
TARBALL_URL="$5"
TARBALL_FILE="$6"

if [ ! -f "$PKG_DIR/package.json" ]; then
  echo "ERROR: $PKG_NAME not found at $PKG_DIR" >&2
  exit 1
fi

ACTUAL_NAME=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.name||""))}catch(e){process.exit(1)}' "$PKG_DIR/package.json")
if [ "$ACTUAL_NAME" != "$PKG_NAME" ]; then
  echo "ERROR: package name mismatch at $PKG_DIR: found $ACTUAL_NAME, expected $PKG_NAME" >&2
  exit 1
fi

if [ -n "$EXPECTED_VER" ]; then
  ACTUAL_VER=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.version||""))}catch(e){process.exit(1)}' "$PKG_DIR/package.json")
  if [ "$ACTUAL_VER" != "$EXPECTED_VER" ]; then
    echo "ERROR: version mismatch at $PKG_DIR: found $ACTUAL_VER, expected $EXPECTED_VER" >&2
    exit 1
  fi
fi

node -e '
const h=require("https"),f=require("fs");
function dl(u){
  h.get(u,function(r){
    if(r.statusCode>300&&r.statusCode<400&&r.headers.location){dl(r.headers.location);}
    else if(r.statusCode!==200){console.error("HTTP "+r.statusCode+" for "+u);process.exit(1);}
    else{r.pipe(f.createWriteStream(process.argv[2])).on("finish",function(){process.exit(0);});}
  }).on("error",function(e){console.error(e);process.exit(1);});
}
dl(process.argv[1]);
' "$TARBALL_URL" "$TARBALL_FILE"

tar -tzf "$TARBALL_FILE" | while IFS= read -r entry; do
  entry="${entry#./}"
  [ -z "$entry" ] && continue
  case "$entry" in /*|..|../*|*/..|*/../*) echo "ERROR: unsafe tar entry: $entry" >&2; exit 1;; esac
done
if ! tar -tzvf "$TARBALL_FILE" | awk 'substr($1,1,1) ~ /[lh]/ { exit 1 }'; then
  echo "ERROR: tarball contains symlink/hardlink entries" >&2
  exit 1
fi

# Guard against silently wiping or partially dropping package-owned compiled
# native addons (*.node). Exclude nested node_modules so companion packages are
# not confused with this package's own native bindings.
ORIG_MODE=$(stat -c '%a' "$PKG_DIR" 2>/dev/null || stat -f '%OLp' "$PKG_DIR" 2>/dev/null || echo 755)
STAGE_DIR=$(mktemp -d /tmp/copa-node-stage.XXXXXX)
chmod "${ORIG_MODE:-755}" "$STAGE_DIR" 2>/dev/null || chmod 755 "$STAGE_DIR"
tar xzf "$TARBALL_FILE" --no-same-owner --no-same-permissions --strip-components=1 -C "$STAGE_DIR"
OLD_NATIVE=$(find -H "$PKG_DIR" -path "$PKG_DIR/node_modules" -prune -o -type f -name '*.node' -print 2>/dev/null | sed "s|^$PKG_DIR/||" | sort)
if [ -n "$OLD_NATIVE" ]; then
  NEW_NATIVE=$(find "$STAGE_DIR" -path "$STAGE_DIR/node_modules" -prune -o -type f -name '*.node' -print 2>/dev/null | sed "s|^$STAGE_DIR/||" | sort)
  MISSING_NATIVE=$(printf '%s\n' "$OLD_NATIVE" | while IFS= read -r rel; do
    [ -z "$rel" ] && continue
    if ! printf '%s\n' "$NEW_NATIVE" | grep -Fxq "$rel"; then
      printf '%s\n' "$rel"
    fi
  done)
  if [ -n "$MISSING_NATIVE" ]; then
    echo "ERROR: refusing tarball replacement for $PKG_NAME at $PKG_DIR: installed native addon(s) would be removed without a replacement binary in the tarball: $MISSING_NATIVE" >&2
    rm -rf "$STAGE_DIR" "$TARBALL_FILE"
    exit 1
  fi
fi

NESTED_BACKUP=""
if [ -d "$PKG_DIR/node_modules" ]; then
  NESTED_BACKUP=$(mktemp -d /tmp/copa-nested-nm.XXXXXX)
  mv "$PKG_DIR/node_modules" "$NESTED_BACKUP/node_modules"
fi

rm -rf "$PKG_DIR" && mv "$STAGE_DIR" "$PKG_DIR"
rm -f "$TARBALL_FILE"

if [ -n "$NESTED_BACKUP" ]; then
  if [ -e "$PKG_DIR/node_modules" ]; then
    echo "ERROR: replacement tarball for $PKG_NAME includes bundled node_modules colliding with preserved nested dependencies at $PKG_DIR" >&2
    rm -rf "$NESTED_BACKUP"
    exit 1
  fi
  mv "$NESTED_BACKUP/node_modules" "$PKG_DIR/node_modules"
  rmdir "$NESTED_BACKUP"
fi

if [ ! -f "$PKG_DIR/package.json" ]; then
  echo "ERROR: extraction failed for $PKG_NAME at $PKG_DIR" >&2
  exit 1
fi
NEW_VER=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.version||""))}catch(e){process.exit(1)}' "$PKG_DIR/package.json")
if [ "$NEW_VER" != "$FIXED_VER" ]; then
  echo "ERROR: post-extract version mismatch at $PKG_DIR: found $NEW_VER, expected $FIXED_VER" >&2
  exit 1
fi`

// buildScopedNodeReplaceArgs returns an llb.Args-safe argv for replacing a
// single Node.js package directory without shell interpolation of report data.
func buildScopedNodeReplaceArgs(pkgDir, name, expectedInstalled, fixedVersion string) []string {
	tarballURL := getNpmTarballURL(name, fixedVersion)
	tarballFile := fmt.Sprintf("/tmp/%s-%s.tgz", getPackageBaseName(name), fixedVersion)
	return []string{
		"sh", "-c", scopedNodeReplaceScript, "copa-node-replace",
		pkgDir, name, expectedInstalled, fixedVersion, tarballURL, tarballFile,
	}
}

// scopedNodeTransitiveReplaceScript replaces transitive copies matching
// expectedInstalled when a report omitted PkgPath. All report data is passed
// as positional arguments ($1..$6) via llb.Args.
const scopedNodeTransitiveReplaceScript = `set -eu
WORK_DIR="$1"
PKG_NAME="$2"
EXPECTED_VER="$3"
FIXED_VER="$4"
TARBALL_URL="$5"
TARBALL_FILE="$6"

cd -- "$WORK_DIR"
node -e '
const h=require("https"),f=require("fs");
function dl(u){
  h.get(u,function(r){
    if(r.statusCode>300&&r.statusCode<400&&r.headers.location){dl(r.headers.location);}
    else if(r.statusCode!==200){console.error("HTTP "+r.statusCode+" for "+u);process.exit(1);}
    else{r.pipe(f.createWriteStream(process.argv[2])).on("finish",function(){process.exit(0);});}
  }).on("error",function(e){console.error(e);process.exit(1);});
}
dl(process.argv[1]);
' "$TARBALL_URL" "$TARBALL_FILE"

tar -tzf "$TARBALL_FILE" | while IFS= read -r entry; do
  entry="${entry#./}"
  [ -z "$entry" ] && continue
  case "$entry" in /*|..|../*|*/..|*/../*) echo "ERROR: unsafe tar entry: $entry" >&2; exit 1;; esac
done
if ! tar -tzvf "$TARBALL_FILE" | awk 'substr($1,1,1) ~ /[lh]/ { exit 1 }'; then
  echo "ERROR: tarball contains symlink/hardlink entries" >&2
  exit 1
fi

FOUND=0
DIRS_FILE=$(mktemp /tmp/copa-node-dirs.XXXXXX)
printf '%s\n' "node_modules/$PKG_NAME" > "$DIRS_FILE"
find node_modules -type d -path "*/node_modules/$PKG_NAME" 2>/dev/null >> "$DIRS_FILE" || true
while IFS= read -r dir; do
  [ -z "$dir" ] && continue
  if [ -f "$dir/package.json" ]; then
    ACTUAL_NAME=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.name||""))}catch(e){}' "$dir/package.json")
    if [ "$ACTUAL_NAME" != "$PKG_NAME" ]; then
      continue
    fi
    if [ -n "$EXPECTED_VER" ]; then
      ACTUAL_VER=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.version||""))}catch(e){}' "$dir/package.json")
      if [ "$ACTUAL_VER" != "$EXPECTED_VER" ]; then
        continue
      fi
    fi
    ORIG_MODE=$(stat -c '%a' "$dir" 2>/dev/null || stat -f '%OLp' "$dir" 2>/dev/null || echo 755)
    STAGE_DIR=$(mktemp -d /tmp/copa-node-stage.XXXXXX)
    chmod "${ORIG_MODE:-755}" "$STAGE_DIR" 2>/dev/null || chmod 755 "$STAGE_DIR"
    tar xzf "$TARBALL_FILE" --no-same-owner --no-same-permissions --strip-components=1 -C "$STAGE_DIR"
    OLD_NATIVE=$(find -H "$dir" -path "$dir/node_modules" -prune -o -type f -name '*.node' -print 2>/dev/null | sed "s|^$dir/||" | sort)
    if [ -n "$OLD_NATIVE" ]; then
      NEW_NATIVE=$(find "$STAGE_DIR" -path "$STAGE_DIR/node_modules" -prune -o -type f -name '*.node' -print 2>/dev/null | sed "s|^$STAGE_DIR/||" | sort)
      MISSING_NATIVE=$(printf '%s\n' "$OLD_NATIVE" | while IFS= read -r rel; do
        [ -z "$rel" ] && continue
        if ! printf '%s\n' "$NEW_NATIVE" | grep -Fxq "$rel"; then
          printf '%s\n' "$rel"
        fi
      done)
      if [ -n "$MISSING_NATIVE" ]; then
        echo "ERROR: refusing tarball replacement for $PKG_NAME in $dir: installed native addon(s) would be removed without a replacement binary in the tarball: $MISSING_NATIVE" >&2
        rm -rf "$STAGE_DIR" "$DIRS_FILE" "$TARBALL_FILE"
        exit 1
      fi
    fi
    NESTED_BACKUP=""
    if [ -d "$dir/node_modules" ]; then
      NESTED_BACKUP=$(mktemp -d /tmp/copa-nested-nm.XXXXXX)
      mv "$dir/node_modules" "$NESTED_BACKUP/node_modules"
    fi
    rm -rf "$dir" && mv "$STAGE_DIR" "$dir"
    if [ -n "$NESTED_BACKUP" ]; then
      if [ -e "$dir/node_modules" ]; then
        echo "ERROR: replacement tarball for $PKG_NAME includes bundled node_modules colliding with preserved nested dependencies in $dir" >&2
        rm -rf "$NESTED_BACKUP" "$DIRS_FILE" "$TARBALL_FILE"
        exit 1
      fi
      mv "$NESTED_BACKUP/node_modules" "$dir/node_modules"
      rmdir "$NESTED_BACKUP"
    fi
    if [ ! -f "$dir/package.json" ]; then
      echo "ERROR: extraction failed for $PKG_NAME in $dir" >&2
      rm -f "$DIRS_FILE" "$TARBALL_FILE"
      exit 1
    fi
    NEW_VER=$(node -e 'try{const p=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(p.version||""))}catch(e){process.exit(1)}' "$dir/package.json")
    if [ "$NEW_VER" != "$FIXED_VER" ]; then
      echo "ERROR: post-extract version mismatch in $dir: found $NEW_VER, expected $FIXED_VER" >&2
      rm -f "$DIRS_FILE" "$TARBALL_FILE"
      exit 1
    fi
    FOUND=$((FOUND+1))
  fi
done < "$DIRS_FILE"
rm -f "$DIRS_FILE" "$TARBALL_FILE"
if [ "$FOUND" -eq 0 ]; then
  echo "ERROR: $PKG_NAME not found in node_modules with expected version" >&2
  exit 1
fi`

func buildScopedNodeTransitiveReplaceArgs(workDir, name, expectedInstalled, fixedVersion string) []string {
	tarballURL := getNpmTarballURL(name, fixedVersion)
	tarballFile := fmt.Sprintf("/tmp/%s-%s.tgz", getPackageBaseName(name), fixedVersion)
	return []string{
		"sh", "-c", scopedNodeTransitiveReplaceScript, "copa-node-transitive-replace",
		workDir, name, expectedInstalled, fixedVersion, tarballURL, tarballFile,
	}
}

// readInstalledNodePackageVersion reads package.json at pkgDir from state and
// verifies its name matches expectedName, returning the observed version.
func (nm *nodejsManager) readInstalledNodePackageVersion(ctx context.Context, st *llb.State, pkgDir, expectedName string) (string, error) {
	if nm.config == nil || nm.config.Client == nil {
		return "", fmt.Errorf("buildkit client is nil")
	}
	data, err := buildkit.ExtractFileFromState(ctx, nm.config.Client, st, filepath.Join(pkgDir, "package.json"))
	if err != nil {
		return "", err
	}
	var pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return "", err
	}
	if expectedName != "" && pkg.Name != expectedName {
		return "", fmt.Errorf("package name mismatch at %s: got %q want %q", pkgDir, pkg.Name, expectedName)
	}
	return pkg.Version, nil
}

// evaluateState forces BuildKit to execute state so failures surface
// immediately during per-package installation rather than aborting the final
// image export when --ignore-errors is set.
func (nm *nodejsManager) evaluateState(ctx context.Context, st *llb.State) error {
	if nm.config == nil || nm.config.Client == nil {
		return nil
	}
	var marshalOpts []llb.ConstraintsOpt
	if nm.config.Platform != nil {
		marshalOpts = append(marshalOpts, llb.Platform(*nm.config.Platform))
	}
	def, err := st.Marshal(ctx, marshalOpts...)
	if err != nil {
		return err
	}
	_, err = nm.config.Client.Solve(ctx, gwclient.SolveRequest{
		Definition: def.ToPB(),
		Evaluate:   true,
	})
	return err
}

// installNodePackages updates both direct and transitive dependencies.
// Each update is scoped to its exact package directory when PkgPath is present,
// verifies the installed version before writing, preserves nested node_modules,
// and evaluates each candidate step so a failed update never corrupts the
// exported state under --ignore-errors.
func (nm *nodejsManager) installNodePackages(
	ctx context.Context,
	currentState *llb.State,
	workDir string,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (llb.State, error) {
	if len(updates) == 0 {
		return *currentState, nil
	}

	// Get the direct dependencies from the app's package.json
	directDeps, err := getDirectDependencies(ctx, nm.config.Client, currentState, workDir)
	if err != nil {
		log.Warnf("Could not determine direct dependencies for %s, proceeding without filtering: %v", workDir, err)
	}

	state := *currentState

	// Remove devDependencies from package.json to prevent them from being installed
	// This ensures production images don't include development dependencies
	log.Debugf("Removing devDependencies from package.json in %s", workDir)
	removeDevDepsCmd := fmt.Sprintf(
		`sh -c 'cd -- "$1" && `+
			`node -e "const fs=require('\''fs'\''); const pkg=JSON.parse(fs.readFileSync('\''package.json'\'')); `+
			`delete pkg.devDependencies; fs.writeFileSync('\''package.json'\'', JSON.stringify(pkg, null, 2));"' -- %s`,
		shellQuote(workDir),
	)
	state = state.Run(llb.Shlex(removeDevDepsCmd), llb.WithProxy(utils.GetProxy())).Root()

	var transitiveUpdates unversioned.LangUpdatePackages

	// == Step 1: Replace Direct / Path-Scoped Dependencies via Tarball Download ==
	// Use direct tarball replacement instead of npm install to avoid
	// re-resolving the dependency tree and introducing new vulnerabilities.
	log.Infof("Processing direct dependency updates for %s...", workDir)
	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}
		if u.PkgPath != "" {
			// Skip root application manifests (e.g. var/lib/ghost/versions/6.60.0/package.json)
			// that are not dependencies under node_modules/: Copa patches dependencies
			// inside node_modules, not the top-level application itself.
			if !strings.Contains("/"+strings.TrimPrefix(u.PkgPath, "/"), "/node_modules/") {
				nm.recordOutcome(u, "", unversioned.TargetStatusSkipped, fmt.Sprintf("application manifest %q is outside node_modules", u.PkgPath))
				log.Warnf("Skipping %s@%s: PkgPath %q is not under node_modules (application root cannot be tarball-swapped)", u.Name, u.FixedVersion, u.PkgPath)
				continue
			}
			pkgDir := nodePackageDirFromPkgPath(u.PkgPath)
			if pkgDir == "" {
				// A non-empty PkgPath under node_modules that failed validation/normalization
				// (e.g. traversal or vendored subpath) must NEVER fall back to name-based discovery.
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, fmt.Sprintf("invalid or out-of-scope Node.js PkgPath %q", u.PkgPath))
				if !ignoreErrors {
					return state, fmt.Errorf("invalid Node.js package path %q for %s", u.PkgPath, u.Name)
				}
				log.Warnf("Skipping %s@%s: invalid PkgPath %q", u.Name, u.FixedVersion, u.PkgPath)
				continue
			}
			// Only apply updates whose PkgPath belongs to this app's own node_modules tree.
			if !nodePkgDirOwnedByApp(pkgDir, workDir) {
				continue
			}
			replaceArgs := buildScopedNodeReplaceArgs(pkgDir, u.Name, u.InstalledVersion, u.FixedVersion)
			log.Infof("Replacing %s@%s -> %s at %s", u.Name, u.InstalledVersion, u.FixedVersion, pkgDir)
			candidate := state.Run(
				llb.Args(replaceArgs),
				llb.WithProxy(utils.GetProxy()),
			).Root()
			if evalErr := nm.evaluateState(ctx, &candidate); evalErr != nil {
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, evalErr.Error())
				if !ignoreErrors {
					return state, fmt.Errorf("failed to replace %s@%s at %s: %w", u.Name, u.FixedVersion, pkgDir, evalErr)
				}
				log.Warnf("Failed to replace %s@%s at %s (ignored; keeping prior state): %v", u.Name, u.FixedVersion, pkgDir, evalErr)
				continue
			}
			state = candidate
			nm.recordOutcome(u, u.FixedVersion, unversioned.TargetStatusVerified, "")
			continue
		}
		if directDeps[u.Name] {
			pkgDir := filepath.Join(workDir, "node_modules", u.Name)
			replaceArgs := buildScopedNodeReplaceArgs(pkgDir, u.Name, u.InstalledVersion, u.FixedVersion)
			log.Infof("Replacing direct dependency %s@%s in %s", u.Name, u.FixedVersion, workDir)
			candidate := state.Run(
				llb.Args(replaceArgs),
				llb.WithProxy(utils.GetProxy()),
			).Root()
			if evalErr := nm.evaluateState(ctx, &candidate); evalErr != nil {
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, evalErr.Error())
				if !ignoreErrors {
					return state, fmt.Errorf("failed to replace direct dependency %s@%s in %s: %w", u.Name, u.FixedVersion, workDir, evalErr)
				}
				log.Warnf("Failed to replace direct dependency %s@%s in %s (ignored; keeping prior state): %v", u.Name, u.FixedVersion, workDir, evalErr)
				continue
			}
			state = candidate
			nm.recordOutcome(u, u.FixedVersion, unversioned.TargetStatusVerified, "")
		} else {
			transitiveUpdates = append(transitiveUpdates, *u)
		}
	}

	// == Step 2: Replace Transitive Dependencies without explicit PkgPath ==
	// Only reached when the scanner report omitted PkgPath; checks the installed
	// version before replacing and preserves nested node_modules.
	if len(transitiveUpdates) > 0 {
		log.Infof("Processing %d transitive dependency update(s) without explicit PkgPath for %s...", len(transitiveUpdates), workDir)

		for i := range transitiveUpdates {
			u := &transitiveUpdates[i]
			if u.FixedVersion == "" {
				continue
			}
			replaceArgs := buildScopedNodeTransitiveReplaceArgs(workDir, u.Name, u.InstalledVersion, u.FixedVersion)
			log.Infof("Replacing transitive dependency %s@%s in %s", u.Name, u.FixedVersion, workDir)
			candidate := state.Run(
				llb.Args(replaceArgs),
				llb.WithProxy(utils.GetProxy()),
			).Root()
			if evalErr := nm.evaluateState(ctx, &candidate); evalErr != nil {
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, evalErr.Error())
				if !ignoreErrors {
					return state, fmt.Errorf("failed to replace transitive dependency %s@%s in %s: %w", u.Name, u.FixedVersion, workDir, evalErr)
				}
				log.Warnf("Failed to replace transitive dependency %s@%s in %s (ignored; keeping prior state): %v", u.Name, u.FixedVersion, workDir, evalErr)
				continue
			}
			state = candidate
			nm.recordOutcome(u, u.FixedVersion, unversioned.TargetStatusVerified, "")
		}
	}

	// == Step 3: Cache Cleanup (without tree-wide npm prune/dedupe mutations) ==
	log.Infof("Cleaning npm caches for %s...", workDir)
	cleanupCmd := fmt.Sprintf(
		`sh -c 'cd -- "$1" && `+
			`(rm -rf /root/.npm ~/.npm /home/*/.npm /tmp/npm-* 2>&1 || echo "WARN: Cache cleanup failed")' -- %s`,
		shellQuote(workDir),
	)
	state = state.Run(
		llb.Shlex(cleanupCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	return state, nil
}

// detectNpm checks if npm exists in the target image.
func (nm *nodejsManager) detectNpm(ctx context.Context, currentState *llb.State) (bool, error) {
	checkCmd := `sh -c 'if command -v npm >/dev/null 2>&1; then echo ok > ` + npmCheckFile + `; fi'`
	checked := currentState.Run(llb.Shlex(checkCmd)).Root()
	_, err := buildkit.ExtractFileFromState(ctx, nm.config.Client, &checked, npmCheckFile)
	if err != nil {
		return false, nil
	}
	return true, nil
}

// detectPackageJSON finds package.json files in the target image.
// It uses a two-phase approach:
// 1. First check common application directories (fast).
// 2. If nothing found, do a broader filesystem search (slower but comprehensive).
func (nm *nodejsManager) detectPackageJSON(ctx context.Context, currentState *llb.State) ([]string, error) {
	// Phase 1: Check common application locations (fast path)
	candidatePaths := []string{
		"/app",
		"/usr/src/app",
		"/opt/app",
		"/workspace",
		"/home/node/app",
		"/usr/local/lib/node",
	}

	var findCmd strings.Builder
	findCmd.WriteString(`sh -c 'paths=""; for dir in`)
	for _, p := range candidatePaths {
		fmt.Fprintf(&findCmd, " %s", p)
	}
	findCmd.WriteString(`; do if [ -f "$dir/package.json" ]; then paths="$paths $dir"; fi; done; `)

	// Phase 2: If no candidate paths found, do a broader search
	// Search common root directories but exclude node_modules, .npm cache, etc.
	findCmd.WriteString(`if [ -z "$paths" ]; then `)
	findCmd.WriteString(`paths=$(find /var /home /usr /opt -maxdepth 6 -type f -name "package.json" 2>/dev/null | `)
	findCmd.WriteString(`grep -v "/node_modules/" | grep -v "/.npm/" | grep -v "/test/" | grep -v "/tests/" | `)
	findCmd.WriteString(`xargs -r dirname | sort -u | tr "\\n" " "); `)
	findCmd.WriteString(`fi; `)

	findCmd.WriteString(`if [ -n "$paths" ]; then echo "$paths" > `)
	findCmd.WriteString(packageJSONDetectFile)
	findCmd.WriteString(`; fi'`)

	detected := currentState.Run(llb.Shlex(findCmd.String())).Root()
	pathBytes, err := buildkit.ExtractFileFromState(ctx, nm.config.Client, &detected, packageJSONDetectFile)
	if err != nil {
		return nil, fmt.Errorf("failed to detect package.json files: %w", err)
	}

	pathsStr := strings.TrimSpace(string(pathBytes))
	if pathsStr == "" {
		return nil, nil
	}

	return strings.Fields(pathsStr), nil
}

// detectGlobalNodeModules finds globally installed npm packages in the target image.
// It looks for the global node_modules directory and returns root-level package paths.
func (nm *nodejsManager) detectGlobalNodeModules(ctx context.Context, currentState *llb.State) ([]string, error) {
	// Find global node_modules path using npm root -g
	// Then find all root-level packages (depth 1) with package.json
	findCmd := fmt.Sprintf(
		`sh -c 'if command -v npm >/dev/null 2>&1; then globalRoot=$(npm root -g 2>/dev/null); `+
			`if [ -d "$globalRoot" ]; then find "$globalRoot" -mindepth 1 -maxdepth 1 -type d `+
			`-exec sh -c "[ -f \"{}/package.json\" ] && echo \"{} \"" \; | tr -d \"\\n\" > %s; fi; fi'`,
		globalNodeModulesDetectFile,
	)

	detected := currentState.Run(llb.Shlex(findCmd)).Root()
	pathBytes, err := buildkit.ExtractFileFromState(ctx, nm.config.Client, &detected, globalNodeModulesDetectFile)
	if err != nil {
		return nil, fmt.Errorf("failed to detect global node_modules: %w", err)
	}

	pathsStr := strings.TrimSpace(string(pathBytes))
	if pathsStr == "" {
		return nil, nil
	}

	return strings.Fields(pathsStr), nil
}

// upgradePackagesWithTooling performs Node.js package upgrades using an external tooling container.
func (nm *nodejsManager) upgradePackagesWithTooling(
	ctx context.Context,
	currentState *llb.State,
	metadata *unversioned.Metadata,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, error) {
	// Try to detect package.json locations even without npm
	pkgJSONPaths, err := nm.detectPackageJSON(ctx, currentState)
	if err != nil || len(pkgJSONPaths) == 0 {
		// If we can't detect any package.json files, this image doesn't have a Node.js app
		// But we should still check for globally installed packages
		log.Warn("No Node.js application detected in image (no package.json found).")
		log.Info("Checking for globally installed Node.js packages...")

		// Try to patch global packages even without an app
		globalState, globalErr := nm.upgradeGlobalPackages(ctx, currentState, metadata, updates, ignoreErrors)
		if globalErr != nil {
			if !ignoreErrors {
				return nil, fmt.Errorf("failed to patch global packages: %w", globalErr)
			}
			log.Warnf("Failed to patch global packages: %v", globalErr)
		}
		return globalState, nil
	}

	// Select tooling image version based on detected Node.js version
	toolingTag := selectToolingNodeVersion(metadata.NodeVersion)
	toolingImage := fmt.Sprintf(toolingNodeTemplate, toolingTag)
	if metadata.NodeVersion != "" {
		log.Infof("Using tooling image %s for Node.js package operations (detected version: %s)", toolingImage, metadata.NodeVersion)
	} else {
		log.Infof("Using tooling image %s for Node.js package operations (no version detected, using LTS)", toolingImage)
	}

	state := *currentState

	// For each package.json location, use a tooling container to update only
	// packages belonging to that app (never falling back from a rejected PkgPath).
	for _, pkgPath := range pkgJSONPaths {
		log.Infof("Attempting to update packages in %s using tooling container", pkgPath)

		var appUpdates unversioned.LangUpdatePackages
		var pkgSpecs []string
		for i := range updates {
			u := &updates[i]
			if u.FixedVersion == "" {
				continue
			}
			if u.PkgPath != "" {
				if !strings.Contains("/"+strings.TrimPrefix(u.PkgPath, "/"), "/node_modules/") {
					nm.recordOutcome(u, "", unversioned.TargetStatusSkipped, fmt.Sprintf("application manifest %q is outside node_modules", u.PkgPath))
					continue
				}
				pkgDir := nodePackageDirFromPkgPath(u.PkgPath)
				if pkgDir == "" {
					nm.recordOutcome(u, "", unversioned.TargetStatusFailed, fmt.Sprintf("invalid Node.js PkgPath %q", u.PkgPath))
					if !ignoreErrors {
						return currentState, fmt.Errorf("invalid Node.js package path %q for %s", u.PkgPath, u.Name)
					}
					continue
				}
				if !nodePkgDirOwnedByApp(pkgDir, pkgPath) {
					continue
				}
			}
			appUpdates = append(appUpdates, *u)
			pkgSpecs = append(pkgSpecs, fmt.Sprintf("%s@%s", u.Name, u.FixedVersion))
		}

		if len(pkgSpecs) == 0 {
			continue
		}

		// Pass package specs via llb.Args positional parameters (no shell interpolation).
		installArgs := []string{
			"sh", "-c",
			fmt.Sprintf(`npm install --save --save-exact --no-audit --timeout=%d "$@" && npm install --package-lock-only --no-audit`, npmInstallTimeoutSeconds),
			"copa-npm-tooling",
		}
		installArgs = append(installArgs, pkgSpecs...)

		// Create a tooling state that copies package.json (and package-lock.json
		// only if it exists in the target image), installs, and copies back.
		toolingState := llb.Image(toolingImage)
		toolingState = toolingState.File(
			llb.Copy(state, pkgPath+"/package.json", "/app/package.json", &llb.CopyInfo{CreateDestPath: true}),
		)
		hasLockfile, _ := common.StateFileExists(ctx, nm.config.Client, &state, nm.config.Platform, pkgPath+"/package-lock.json")
		if hasLockfile {
			toolingState = toolingState.File(
				llb.Copy(state, pkgPath+"/package-lock.json", "/app/package-lock.json", &llb.CopyInfo{}),
			)
		}
		toolingState = toolingState.Dir("/app").Run(
			llb.Args(installArgs),
			llb.WithProxy(utils.GetProxy()),
		).Root()

		// Use CopyDirContentsOnly: true so BuildKit overwrites into
		// pkgPath/node_modules rather than nesting node_modules/node_modules.
		candidate := state.File(
			llb.Copy(toolingState, "/app/node_modules/", pkgPath+"/node_modules/", &llb.CopyInfo{CopyDirContentsOnly: true, CreateDestPath: true}),
		)
		candidate = candidate.File(
			llb.Copy(toolingState, "/app/package.json", pkgPath+"/package.json", &llb.CopyInfo{}),
		)
		if hasLockfile {
			candidate = candidate.File(
				llb.Copy(toolingState, "/app/package-lock.json", pkgPath+"/package-lock.json", &llb.CopyInfo{}),
			)
		}
		if evalErr := nm.evaluateState(ctx, &candidate); evalErr != nil {
			for i := range appUpdates {
				nm.recordOutcome(&appUpdates[i], "", unversioned.TargetStatusFailed, evalErr.Error())
			}
			if !ignoreErrors {
				return currentState, fmt.Errorf("tooling Node.js upgrade failed in %s: %w", pkgPath, evalErr)
			}
			log.Warnf("Tooling Node.js upgrade failed in %s (ignored; keeping prior state): %v", pkgPath, evalErr)
			continue
		}

		// Read back and verify every update belonging to this app before adopting
		// candidate. If any verification fails, reject the whole candidate batch
		// and invalidate its outcomes so unverified writes are never exported.
		type verifiedResult struct {
			update   *unversioned.UpdatePackage
			observed string
		}
		var verified []verifiedResult
		var verifyErr error
		for i := range appUpdates {
			u := &appUpdates[i]
			pkgDir := nodePackageDirFromPkgPath(u.PkgPath)
			if pkgDir == "" {
				pkgDir = filepath.Join(pkgPath, "node_modules", u.Name)
			}
			observed, readErr := nm.readInstalledNodePackageVersion(ctx, &candidate, pkgDir, u.Name)
			if readErr != nil || observed != u.FixedVersion {
				reason := fmt.Sprintf("expected %s@%s at %s, observed %q (err=%v)", u.Name, u.FixedVersion, pkgDir, observed, readErr)
				nm.recordOutcome(u, observed, unversioned.TargetStatusFailed, reason)
				if verifyErr == nil {
					verifyErr = fmt.Errorf("tooling Node.js verification failed: %s", reason)
				}
			} else {
				verified = append(verified, verifiedResult{update: u, observed: observed})
			}
		}
		if verifyErr != nil {
			for _, v := range verified {
				nm.recordOutcome(v.update, "", unversioned.TargetStatusFailed, "rolled back due to batch verification failure")
			}
			if !ignoreErrors {
				return currentState, verifyErr
			}
			log.Warnf("Tooling Node.js verification failed in %s (ignored; discarding unverified candidate): %v", pkgPath, verifyErr)
			continue
		}
		for _, v := range verified {
			nm.recordOutcome(v.update, v.observed, unversioned.TargetStatusVerified, "")
		}
		if len(verified) > 0 {
			state = candidate
		}
	}

	return &state, nil
}

// upgradeGlobalPackages patches globally installed npm packages (like eslint, pnpm) that have vulnerable dependencies.
// This handles packages in the global node_modules directory (e.g., /usr/local/lib/node_modules/).
//
// Strategy: Replace vulnerable packages by downloading fixed-version tarballs from the npm registry
// and extracting them directly into node_modules, avoiding npm install which re-resolves the
// dependency tree and can introduce new vulnerabilities.
func (nm *nodejsManager) upgradeGlobalPackages(
	ctx context.Context,
	currentState *llb.State,
	metadata *unversioned.Metadata,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, error) {
	state := *currentState

	// Check if npm itself has vulnerabilities - if so, replace the specific vulnerable
	// packages within npm's node_modules via direct tarball download, instead of
	// upgrading npm entirely (which re-resolves npm's dependency tree and can
	// introduce new vulnerabilities).
	if hasNpmVulnerabilities(updates) {
		log.Info("Detected vulnerabilities in npm dependencies. Replacing vulnerable packages within npm...")

		// Filter out npm-internal vulnerable packages for tarball replacement
		var npmUpdates unversioned.LangUpdatePackages
		var nonNpmUpdates unversioned.LangUpdatePackages
		for _, u := range updates {
			if strings.Contains(u.PkgPath, "/node_modules/npm/") {
				npmUpdates = append(npmUpdates, u)
			} else {
				nonNpmUpdates = append(nonNpmUpdates, u)
			}
		}

		// Replace vulnerable packages within npm's node_modules using strict
		// evaluation and positive per-target outcomes so silent download/missing
		// failures never produce fixed VEX claims.
		for i := range npmUpdates {
			u := &npmUpdates[i]
			if u.FixedVersion == "" {
				continue
			}

			pkgDir := nodePackageDirFromPkgPath(u.PkgPath)
			if pkgDir == "" {
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, fmt.Sprintf("invalid npm internal PkgPath %q", u.PkgPath))
				if !ignoreErrors {
					return currentState, fmt.Errorf("invalid npm internal package path %q for %s", u.PkgPath, u.Name)
				}
				continue
			}
			replaceArgs := buildScopedNodeReplaceArgs(pkgDir, u.Name, u.InstalledVersion, u.FixedVersion)
			log.Infof("Replacing %s@%s within npm's node_modules at %s", u.Name, u.FixedVersion, pkgDir)
			candidate := state.Run(
				llb.Args(replaceArgs),
				llb.WithProxy(utils.GetProxy()),
			).Root()
			if evalErr := nm.evaluateState(ctx, &candidate); evalErr != nil {
				nm.recordOutcome(u, "", unversioned.TargetStatusFailed, evalErr.Error())
				if !ignoreErrors {
					return currentState, fmt.Errorf("failed to replace npm dependency %s@%s at %s: %w", u.Name, u.FixedVersion, pkgDir, evalErr)
				}
				log.Warnf("Failed to replace npm dependency %s@%s at %s (ignored; keeping prior state): %v", u.Name, u.FixedVersion, pkgDir, evalErr)
				continue
			}
			state = candidate
			nm.recordOutcome(u, u.FixedVersion, unversioned.TargetStatusVerified, "")
		}

		updates = nonNpmUpdates

		// If no more updates after filtering npm, we're done
		if len(updates) == 0 {
			log.Info("All vulnerabilities were in npm dependencies, which have been addressed by upgrading npm")
			return &state, nil
		}
	}

	// Detect global node_modules packages
	globalPkgPaths, err := nm.detectGlobalNodeModules(ctx, &state)
	if err != nil || len(globalPkgPaths) == 0 {
		log.Debug("No global Node.js packages detected, skipping global patching")
		for i := range updates {
			nm.recordOutcome(&updates[i], "", unversioned.TargetStatusSkipped, "no global node_modules packages detected")
		}
		return &state, nil
	}

	log.Infof("Detected %d globally installed Node.js package(s): %v", len(globalPkgPaths), globalPkgPaths)

	var filteredGlobalPkgPaths []string
	for _, pkgPath := range globalPkgPaths {
		pkgName := filepath.Base(pkgPath)
		if pkgName == "npm" || pkgName == "corepack" {
			log.Infof("Skipping patching of core Node.js infrastructure package: %s", pkgName)
			continue
		}
		filteredGlobalPkgPaths = append(filteredGlobalPkgPaths, pkgPath)
	}
	if len(filteredGlobalPkgPaths) == 0 {
		log.Debug("No user-installed global packages to patch.")
		for i := range updates {
			nm.recordOutcome(&updates[i], "", unversioned.TargetStatusSkipped, "no user-installed global packages detected")
		}
		return &state, nil
	}

	// Get unique updates
	nodeComparer := VersionComparer{isValidNodeVersion, isLessThanNodeVersion}
	uniqueUpdates, err := GetUniqueLatestUpdates(updates, nodeComparer, ignoreErrors)
	if err != nil && !ignoreErrors {
		return nil, fmt.Errorf("failed to get unique updates for global packages: %w", err)
	}
	if len(uniqueUpdates) == 0 {
		log.Info("No valid Node.js package updates to apply to global packages")
		return &state, nil
	}

	// For each globally installed package, apply ONLY updates belonging to that
	// global package (by PkgPath prefix, or verified version match when PkgPath
	// is empty) using the same strict scoped replacement + BuildKit evaluation
	// so one CLI's patch never downgrades another CLI's dependency or wipes its
	// nested node_modules.
	for _, pkgPath := range filteredGlobalPkgPaths {
		pkgName := filepath.Base(pkgPath)
		var scopedGlobalUpdates unversioned.LangUpdatePackages
		for i := range uniqueUpdates {
			u := &uniqueUpdates[i]
			if u.FixedVersion == "" {
				continue
			}
			if u.PkgPath != "" {
				pkgDir := nodePackageDirFromPkgPath(u.PkgPath)
				if pkgDir == "" {
					nm.recordOutcome(u, "", unversioned.TargetStatusFailed, fmt.Sprintf("invalid global Node.js PkgPath %q", u.PkgPath))
					if !ignoreErrors {
						return currentState, fmt.Errorf("invalid global Node.js package path %q for %s", u.PkgPath, u.Name)
					}
					continue
				}
				if !nodePkgDirOwnedByApp(pkgDir, pkgPath) {
					continue
				}
			}
			scopedGlobalUpdates = append(scopedGlobalUpdates, *u)
		}
		if len(scopedGlobalUpdates) == 0 {
			continue
		}

		log.Infof("Updating %d vulnerable dependency(ies) in global package: %s at %s", len(scopedGlobalUpdates), pkgName, pkgPath)
		nextState, installErr := nm.installNodePackages(ctx, &state, pkgPath, scopedGlobalUpdates, ignoreErrors)
		if installErr != nil {
			if !ignoreErrors {
				return currentState, fmt.Errorf("failed to patch global package %s: %w", pkgName, installErr)
			}
			log.Warnf("Failed to patch global package %s (ignored; keeping prior state): %v", pkgName, installErr)
			continue
		}
		state = nextState
	}

	return &state, nil
}

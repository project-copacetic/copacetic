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
	nodeModulesSegment    = "/node_modules/"
	npmCheckFile          = "/copa-npm-check"
	defaultToolingNodeTag = "lts-alpine" // Latest Active LTS (automatically tracks current LTS version)
	toolingNodeTemplate   = "docker.io/library/node:%s"
	npmVersionLatest      = "latest" // Fallback npm version when Node.js version is unknown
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

// getNpmTarballURL returns the tarball URL of a package version on the public npm
// registry (https://registry.npmjs.org). Custom registries (.npmrc,
// NPM_CONFIG_REGISTRY) are not used. Scoped packages like "@babel/core" use URL
// encoding: @babel%2Fcore.
func getNpmTarballURL(name, version string) string {
	encodedName := name
	if strings.HasPrefix(name, "@") {
		encodedName = strings.Replace(name, "/", "%2F", 1)
	}
	return fmt.Sprintf("https://registry.npmjs.org/%s/-/%s-%s.tgz", encodedName, getPackageBaseName(name), version)
}

// nodeDownloadScript returns a shell snippet that uses Node.js to download a URL to a file.
// This is used instead of wget/curl which may not be available in all images.
// Uses the same '\”...'\” quoting pattern as the rest of the codebase for single quotes
// inside sh -c '...' commands. Returns non-zero exit code on download failure.
// NODE_USE_ENV_PROXY=1 makes Node.js (>= 22.21 / >= 24.5) honor the HTTP_PROXY,
// HTTPS_PROXY and NO_PROXY variables that llb.WithProxy sets on the RUN; older
// Node.js versions ignore it.
func nodeDownloadScript(url, destFile string) string {
	return fmt.Sprintf(
		`NODE_USE_ENV_PROXY=1 node -e "var h=require('\''https'\''),f=require('\''fs'\'');`+
			`function dl(u){h.get(u,function(r){`+
			`if(r.statusCode>300&&r.statusCode<400){dl(r.headers.location)}`+
			`else if(r.statusCode!==200){console.error('\''HTTP '\''+r.statusCode+'\'' for '\''+u);process.exit(1)}`+
			`else{r.pipe(f.createWriteStream('\''%s'\'')).on('\''finish'\'',function(){process.exit(0)})}`+
			`}).on('\''error'\'',function(e){console.error(e);process.exit(1)})}`+
			`dl('\''%s'\'')"`,
		destFile, url,
	)
}

// safeTarExtractScript returns a shell snippet that validates and extracts an npm tarball safely.
// It rejects absolute paths, path traversal entries, and symlink/hardlink members before extraction.
func safeTarExtractScript(tarballFile, targetDir string) string {
	return fmt.Sprintf(
		`tar -tzf %s | while IFS= read -r entry; do `+
			`entry="${entry#./}"; `+
			`[ -z "$entry" ] && continue; `+
			`case "$entry" in /*|..|../*|*/..|*/../*) echo "ERROR: unsafe tar entry: $entry" >&2; exit 1;; esac; `+
			`done && `+
			`if tar -tzvf %s | awk '\''substr($1,1,1) ~ /[lh]/ { exit 1 }'\''; then :; else echo "ERROR: tarball contains symlink/hardlink entries" >&2; exit 1; fi && `+
			`tar xzf %s --no-same-owner --no-same-permissions --strip-components=1 -C %s`,
		tarballFile,
		tarballFile,
		tarballFile,
		targetDir,
	)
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

// validNodeUpdates returns the updates whose package name and fixed version are valid,
// and the names of the others. Without ignoreErrors, the first invalid update is an
// error. A fixed version must be a single version: validateNodeVersion also accepts
// Trivy's comma-separated lists, which cannot be installed as such.
func validNodeUpdates(updates unversioned.LangUpdatePackages, ignoreErrors bool) (unversioned.LangUpdatePackages, []string, error) {
	var valid unversioned.LangUpdatePackages
	var invalid []string
	for _, u := range updates {
		if err := validateNodePackageName(u.Name); err != nil {
			log.Errorf("Invalid package name %s: %v", u.Name, err)
			if !ignoreErrors {
				return nil, nil, fmt.Errorf("package name validation failed for %s: %w", u.Name, err)
			}
			invalid = append(invalid, u.Name)
			continue
		}
		if u.FixedVersion != "" {
			err := validateNodeVersion(u.FixedVersion)
			if err == nil && strings.ContainsAny(u.FixedVersion, ", \t\r\n") {
				err = fmt.Errorf("not a single version: %q", u.FixedVersion)
			}
			if err != nil {
				log.Errorf("Invalid version %s for package %s: %v", u.FixedVersion, u.Name, err)
				if !ignoreErrors {
					return nil, nil, fmt.Errorf("version validation failed for %s: %w", u.Name, err)
				}
				invalid = append(invalid, u.Name)
				continue
			}
		}
		valid = append(valid, u)
	}
	return valid, utils.DeduplicateStringSlice(invalid), nil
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

// appDependencies separates dependency updates from the application's own
// package.json. Copa can replace packages in node_modules, not the application
// itself. Keep root manifests out of the installer even in mixed reports.
func (r *npmReport) appDependencies(updates unversioned.LangUpdatePackages) unversioned.LangUpdatePackages {
	var deps unversioned.LangUpdatePackages
	for _, u := range updates {
		pkgPath := "/" + u.PkgPath
		root, rel, inside := strings.Cut(pkgPath, nodeModulesSegment)
		switch {
		case inside && globalNodePrefix(root) && !strings.Contains(rel, nodeModulesSegment) && strings.HasSuffix(rel, "/package.json"):
			r.appRoots = append(r.appRoots, u.Name)
		case inside:
			// Preserve the existing handling of nested dependencies.
			deps = append(deps, u)
		case strings.HasSuffix(pkgPath, "/package.json"):
			r.appRoots = append(r.appRoots, u.Name)
		default:
			r.unplaced = append(r.unplaced, u.Name)
		}
	}
	r.appRoots = utils.DeduplicateStringSlice(r.appRoots)
	r.unplaced = utils.DeduplicateStringSlice(r.unplaced)
	return deps
}

// Application roots are unsupported, but do not prevent dependency patching.
// Missing or unusable paths are report errors unless explicitly ignored.
func (r *npmReport) unpatchedApps(ignoreErrors bool) ([]string, error) {
	if len(r.appRoots) > 0 {
		log.Warnf("Node.js application roots cannot be replaced as dependencies, left unpatched: %v", r.appRoots)
	}
	names := utils.DeduplicateStringSlice(slices.Concat(r.appRoots, r.unplaced))
	if len(r.unplaced) > 0 {
		err := fmt.Errorf("%d Node.js package(s) have no usable pkgPath in the report, left unpatched: %v",
			len(r.unplaced), r.unplaced)
		if !ignoreErrors {
			return names, err
		}
		log.Warn(err)
	}
	return names, nil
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

	errPkgsReported = append(errPkgsReported, invalidUpdateNames(nodeUpdates, nodeComparer)...)
	if len(updatesToAttempt) == 0 {
		log.Warn("No Node.js update packages were specified to apply.")
		return currentState, errPkgsReported, nil
	}
	// Validate all package names and versions first. Invalid updates are dropped (and
	// reported as not patched) under ignore-errors, never passed on: the names and
	// versions end up in shell commands and in the replace steps' item lists.
	updatesToAttempt, invalidPkgs, err := validNodeUpdates(updatesToAttempt, ignoreErrors)
	if err != nil {
		for _, u := range nodeUpdates {
			errPkgsReported = append(errPkgsReported, u.Name)
		}
		return currentState, utils.DeduplicateStringSlice(errPkgsReported), fmt.Errorf("nodejs package upgrade operation failed: %w", err)
	}
	errPkgsReported = append(errPkgsReported, invalidPkgs...)
	if len(updatesToAttempt) == 0 {
		log.Warn("No valid Node.js update packages to apply.")
		return currentState, errPkgsReported, nil
	}
	log.Debugf("Attempting to update latest unique npm packages: %v", updatesToAttempt)

	// Perform the upgrade. The replace steps record in report the packages they left at
	// their installed version because the fixed version would break the dependency
	// tree; failing to read that record back means that the upgrade itself failed.
	report := newNpmReport()
	updatedImageState, upgradeErr := nm.upgradePackages(ctx, currentState, &manifest.Metadata, updatesToAttempt, ignoreErrors, report)
	var skipped, failedDownloads []string
	if upgradeErr == nil {
		skipped, upgradeErr = nm.readSkippedPackages(ctx, report)
	}
	if upgradeErr == nil {
		// Packages whose tarball could not be downloaded: the replace steps skip them and
		// record them, so that they are reported as not patched instead of silently left
		// vulnerable.
		failedDownloads, upgradeErr = nm.readDownloadFailures(ctx, report)
	}
	if upgradeErr != nil {
		nm.targetOutcomes = nil
		log.Errorf("Failed to upgrade Node.js packages: %v", upgradeErr)
		if !ignoreErrors {
			for _, u := range updatesToAttempt {
				errPkgsReported = append(errPkgsReported, u.Name)
			}
			return currentState, errPkgsReported, fmt.Errorf("nodejs package upgrade operation failed: %w", upgradeErr)
		}
		log.Warnf("Node.js package upgrade operation failed but errors are ignored.")
		for _, u := range updatesToAttempt {
			errPkgsReported = append(errPkgsReported, u.Name)
		}
		return currentState, errPkgsReported, nil
	}

	// A parent can bring the fixed version of a package whose own update was left out.
	fixed := func(name string) bool { return nm.verifiedEverywhere(updatesToAttempt, name) }
	skipped, failedDownloads = slices.DeleteFunc(skipped, fixed), slices.DeleteFunc(failedDownloads, fixed)

	if len(failedDownloads) > 0 {
		errPkgsReported = append(errPkgsReported, failedDownloads...)
		if !ignoreErrors {
			return currentState, errPkgsReported, fmt.Errorf(
				"failed to download %d Node.js package(s), left unpatched: %v", len(failedDownloads), failedDownloads)
		}
		log.Warnf("Failed to download %d Node.js package(s), reported as not patched (ignore-errors): %v",
			len(failedDownloads), failedDownloads)
	}

	unpatched, err := report.unpatchedApps(ignoreErrors)
	errPkgsReported = append(errPkgsReported, unpatched...)
	if err != nil {
		return currentState, utils.DeduplicateStringSlice(errPkgsReported), err
	}

	// Report packages left at their installed version as not patched instead of
	// counting them as fixed. This does not fail the run (see reportSkippedPackages).
	errPkgsReported = utils.DeduplicateStringSlice(append(errPkgsReported, reportSkippedPackages(skipped)...))

	for _, outcome := range nm.targetOutcomes {
		if outcome.Status != unversioned.TargetStatusVerified && !slices.Contains(errPkgsReported, outcome.Name) {
			errPkgsReported = append(errPkgsReported, outcome.Name)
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
	report *npmReport,
) (*llb.State, error) {
	hasNpm, _ := nm.detectNpm(ctx, currentState)
	tooling := ""
	if !hasNpm {
		tooling = fmt.Sprintf(toolingNodeTemplate, selectToolingNodeVersion(metadata.NodeVersion))
	}
	groups := make(map[string]unversioned.LangUpdatePackages)
	var roots []string
	for _, u := range report.appDependencies(updates) {
		root, _, err := npmTarget(&u)
		if err != nil {
			nm.recordOutcome(&u, "", unversioned.TargetStatusFailed, err.Error())
			if !ignoreErrors {
				return nil, err
			}
			continue
		}
		if _, exists := groups[root]; !exists {
			roots = append(roots, root)
		}
		groups[root] = append(groups[root], u)
	}
	slices.Sort(roots)
	state := *currentState
	for _, root := range roots {
		batch := groups[root]
		before := report.snapshot()
		next, err := nm.patchNodeTree(ctx, &state, root, tooling, batch, report)
		if err != nil {
			report.restore(&before)
			if !ignoreErrors {
				return nil, fmt.Errorf("patching npm tree %s: %w", root, err)
			}
			log.Warnf("Rolling back npm tree %s: %v", root, err)
			for i := range batch {
				nm.recordOutcome(&batch[i], "", unversioned.TargetStatusFailed, err.Error())
			}
			continue
		}
		state = next
	}
	return &state, nil
}

// verifiedEverywhere reports whether every update of the named package is verified.
func (nm *nodejsManager) verifiedEverywhere(updates unversioned.LangUpdatePackages, name string) bool {
	return !slices.ContainsFunc(updates, func(u unversioned.UpdatePackage) bool {
		return u.Name == name && !slices.ContainsFunc(nm.targetOutcomes, func(o unversioned.TargetOutcome) bool {
			return o.Name == name && o.PkgPath == u.PkgPath && o.InstalledVersion == u.InstalledVersion && o.Status == unversioned.TargetStatusVerified
		})
	})
}

// Only conventional system prefixes imply global ownership. Applications
// can have their own lib/node_modules tree.
func globalNodePrefix(root string) bool {
	switch filepath.Clean(root) {
	case "/usr/lib", "/usr/local/lib", "/usr/share":
		return true
	}
	return false
}

// npmTarget binds one report row to the installed copy under its owning root.
// Paths go in the items file, never into generated shell source.
func npmTarget(u *unversioned.UpdatePackage) (string, npmReplaceItem, error) {
	dir := nodePackageDirFromPkgPath(u.PkgPath)
	root, rel, ok := strings.Cut(dir, nodeModulesSegment)
	if !ok || strings.ContainsAny(rel, " \t\r\n:*?[]\\") || !strings.HasSuffix(dir, nodeModulesSegment+u.Name) ||
		u.InstalledVersion == "" || strings.ContainsAny(u.InstalledVersion, " \t\r\n:") {
		return "", npmReplaceItem{}, fmt.Errorf("invalid npm target %q for %s@%s", u.PkgPath, u.Name, u.InstalledVersion)
	}
	if root == "" {
		root = "/"
	}
	// Group dependencies of global packages (including npm) under their
	// package root, so the tree check sees the owning package.json.
	if globalNodePrefix(root) && strings.Contains(rel, nodeModulesSegment) {
		owner, nested, _ := strings.Cut(rel, nodeModulesSegment)
		root = filepath.Join(root, "node_modules", owner)
		rel = nested
	}
	item := npmReplaceItem{Name: u.Name, Version: u.FixedVersion, Select: "path:" + u.InstalledVersion + ":node_modules/" + rel}
	return root, item, nil
}

// patchNodeTree stages and checks all changes together. A tooling image gets
// an isolated copy of the tree. Only verified target directories go back.
func (nm *nodejsManager) patchNodeTree(ctx context.Context, current *llb.State, root, tooling string, batch unversioned.LangUpdatePackages, report *npmReport) (llb.State, error) {
	state := *current
	items := make([]npmReplaceItem, 0, len(batch))
	for _, u := range batch {
		_, item, err := npmTarget(&u)
		if err != nil {
			return state, err
		}
		items = append(items, item)
	}
	work, workRoot := state, root
	if tooling != "" {
		workRoot = "/copa-app"
		work = llb.Image(tooling).File(llb.Copy(state, filepath.Join(root, "node_modules"), workRoot+"/node_modules", &llb.CopyInfo{CreateDestPath: true, CopyDirContentsOnly: true}))
		if _, err := buildkit.ExtractFileFromState(ctx, nm.config.Client, &state, filepath.Join(root, "package.json")); err == nil {
			work = work.File(llb.Copy(state, filepath.Join(root, "package.json"), workRoot+"/package.json"))
		}
	}
	staged := report.run(&work, workRoot, items)
	if err := nm.evaluateState(ctx, &staged); err != nil {
		return state, err
	}
	droppedDirs, err := nm.readDroppedDirs(ctx, report)
	if err != nil {
		return state, err
	}
	dropped := func(u *unversioned.UpdatePackage) bool {
		rel := strings.TrimPrefix(strings.TrimPrefix(nodePackageDirFromPkgPath(u.PkgPath), root), "/")
		return slices.ContainsFunc(droppedDirs, func(dir string) bool { return strings.HasPrefix(rel, dir+"/") })
	}
	candidate := staged
	if tooling != "" {
		candidate = state
		for i := range batch {
			u := &batch[i]
			if dropped(u) {
				// Copying the parent replaces this directory.
				continue
			}
			dir := nodePackageDirFromPkgPath(u.PkgPath)
			src := filepath.Join(workRoot, strings.TrimPrefix(dir, root))
			observed, err := nm.readInstalledNodePackageVersion(ctx, &staged, src, u.Name)
			if err != nil {
				return state, err
			}
			if observed != u.FixedVersion {
				continue
			}
			candidate = candidate.File(llb.Rm(dir).Copy(staged, src, dir, &llb.CopyInfo{CreateDestPath: true, CopyDirContentsOnly: true}))
		}
	}
	observed := make([]string, len(batch))
	for i := range batch {
		u := &batch[i]
		dir := nodePackageDirFromPkgPath(u.PkgPath)
		if dropped(u) {
			// The parent's new version may bundle another version, or none at all.
			exists, err := common.StateFileExists(ctx, nm.config.Client, &candidate, nm.config.Platform, filepath.Join(dir, "package.json"))
			if err != nil {
				return state, err
			}
			if !exists {
				continue
			}
		}
		version, err := nm.readInstalledNodePackageVersion(ctx, &candidate, dir, u.Name)
		if err != nil {
			return state, err
		}
		if dropped(u) {
			if isValidNodeVersion(version) && isLessThanNodeVersion(version, u.InstalledVersion) {
				return state, fmt.Errorf("the new version of a parent package lowers %s from %s to %s at %s", u.Name, u.InstalledVersion, version, u.PkgPath)
			}
			observed[i] = version
			continue
		}
		if version != u.FixedVersion && version != u.InstalledVersion {
			return state, fmt.Errorf("unexpected version %s at %s", version, u.PkgPath)
		}
		observed[i] = version
	}
	for i := range batch {
		u := &batch[i]
		switch {
		case observed[i] == u.FixedVersion:
			nm.recordOutcome(u, observed[i], unversioned.TargetStatusVerified, "")
		case dropped(u) && observed[i] == "":
			nm.recordOutcome(u, "", unversioned.TargetStatusSkipped, "removed along with its replaced parent package")
		case dropped(u) && isValidNodeVersion(observed[i]) && !isLessThanNodeVersion(observed[i], u.FixedVersion):
			nm.recordOutcome(u, observed[i], unversioned.TargetStatusVerified, "")
		case dropped(u):
			nm.recordOutcome(u, observed[i], unversioned.TargetStatusSkipped, "the replaced parent package bundles a version without the fix")
		default:
			nm.recordOutcome(u, observed[i], unversioned.TargetStatusSkipped, "installed version unchanged")
		}
	}
	return candidate, nil
}

// shellQuote wraps s in single quotes and escapes embedded single quotes so it can be
// safely passed as a shell argument.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// nodePackageDirFromPkgPath resolves the exact package directory from a Trivy
// PkgPath (e.g. "app/node_modules/a/node_modules/minimatch/package.json" ->
// "/app/node_modules/a/node_modules/minimatch"). Returns "" when pkgPath does
// not point to a concrete, normalized package directory under node_modules
// (rejecting path traversal segments that escape node_modules).
func nodePackageDirFromPkgPath(pkgPath string) string {
	if pkgPath == "" || strings.Contains("/"+pkgPath+"/", "/../") || strings.Contains(pkgPath, "\x00") {
		return ""
	}
	p := pkgPath
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimSuffix(p, "/package.json")
	cleaned := filepath.Clean(p)
	// Verify containment AFTER cleaning so "../" traversal cannot escape node_modules.
	if !strings.Contains(cleaned, nodeModulesSegment) || strings.HasSuffix(cleaned, "/node_modules") {
		return ""
	}
	return cleaned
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

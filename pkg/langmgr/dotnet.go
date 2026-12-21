package langmgr

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Masterminds/semver"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

type dotnetManager struct {
	config            *buildkit.Config
	workingFolder     string
	targetOutcomes    []unversioned.TargetOutcome
	libraryPatchLevel string
	excludedByDeps    map[string]map[string]bool
}

func (dnm *dotnetManager) LastTargetOutcomes() []unversioned.TargetOutcome {
	out := make([]unversioned.TargetOutcome, len(dnm.targetOutcomes))
	copy(out, dnm.targetOutcomes)
	return out
}

func (dnm *dotnetManager) HandledPackageTypes() []string {
	return []string{utils.DotNetPackages}
}

func (dnm *dotnetManager) recordOutcome(u *unversioned.UpdatePackage, observed string, status unversioned.TargetOutcomeStatus, reason string) {
	dnm.targetOutcomes = append(dnm.targetOutcomes, unversioned.TargetOutcome{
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

// validDotnetPackageNamePattern defines the regex pattern for valid NuGet package names.
// Based on NuGet package naming conventions: https://learn.microsoft.com/en-us/nuget/create-packages/package-authoring-best-practices
var validDotnetPackageNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// validNuGetVersionPattern defines the regex pattern for valid NuGet versions.
// NuGet supports SemVer 2.0 plus a 4th "Revision" segment for System.Version compatibility.
// Format: Major.Minor.Patch[.Revision][-prerelease][+buildmetadata]
// See: https://learn.microsoft.com/en-us/nuget/concepts/package-versioning
var validNuGetVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(\.\d+)?(-[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*)?(\+[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*)?$`)

// validateDotnetPackageName validates that a package name is safe for use in XML and shell commands.
func validateDotnetPackageName(name string) error {
	if name == "" {
		return fmt.Errorf("package name cannot be empty")
	}
	if len(name) > 128 {
		return fmt.Errorf("package name too long (max 128 characters): %s", name)
	}
	if !validDotnetPackageNamePattern.MatchString(name) {
		return fmt.Errorf("invalid .NET package name format: %s", name)
	}
	// Check for XML-unsafe characters and shell injection attempts
	if strings.ContainsAny(name, "<>&\"'`;|$(){}[]\\") {
		return fmt.Errorf("package name contains unsafe characters: %s", name)
	}
	return nil
}

// validateDotnetVersion validates that a version string is safe for use in XML and shell commands.
// It checks format validity, length limits, and unsafe characters.
func validateDotnetVersion(version string) error {
	if version == "" {
		return fmt.Errorf("version cannot be empty")
	}
	if len(version) > 64 {
		return fmt.Errorf("version too long (max 64 characters): %s", version)
	}
	// Check if it's a valid NuGet version (supports 3 or 4 part versions with optional prerelease/metadata)
	if !isValidDotnetVersion(version) {
		return fmt.Errorf("invalid .NET version format: %s", version)
	}
	// Check for XML-unsafe characters and shell injection attempts
	if strings.ContainsAny(version, "<>&\"'`;|$(){}[]\\") {
		return fmt.Errorf("version contains unsafe characters: %s", version)
	}
	return nil
}

// escapeXMLAttribute escapes a string for safe use in an XML attribute value.
func escapeXMLAttribute(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return replacer.Replace(s)
}

// buildPatchCsproj renders the minimal csproj used to download patched
// NuGet packages inside the SDK container.
//
// NU1605 is suppressed because Trivy reports a minimum fixed version per
// package, but different fixed packages can have transitive dependencies on
// each other with higher minimum versions (e.g. NuGet.Packaging 7.3.1 depends
// transitively on Newtonsoft.Json >= 13.0.3 while Trivy also pins
// Newtonsoft.Json to 13.0.1 as its direct fix). Without NoWarn NuGet flags
// that as a "downgrade" and dotnet restore fails with NU1605.
// Letting NuGet's highest-wins resolution pick the transitive minimum is
// strictly safer than the Trivy-suggested fix - the resolved version is
// always >= the Trivy fix, never below a known good version.
func buildPatchCsproj(targetFramework, packageRefs string) string {
	return fmt.Sprintf(`<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>%s</TargetFramework>
    <OutputType>Library</OutputType>
    <NoWarn>NU1605</NoWarn>
  </PropertyGroup>
  <ItemGroup>
%s  </ItemGroup>
</Project>
`, targetFramework, packageRefs)
}

// isValidDotnetVersion checks if a version string is a valid NuGet version.
// NuGet supports Major.Minor.Patch[.Revision][-prerelease][+buildmetadata].
func isValidDotnetVersion(v string) bool {
	if v == "" {
		return false
	}
	return validNuGetVersionPattern.MatchString(v)
}

// Compare NuGet release identities without changing the pins written to the
// project. A zero revision is optional, build metadata is not part of identity,
// and prerelease labels are case-insensitive but still distinguish releases.
func nugetVersionKey(v string) string {
	if !isValidDotnetVersion(v) {
		return v
	}
	release, _, _ := strings.Cut(v, "+")
	core, pre, _ := strings.Cut(release, "-")
	parts := strings.Split(core, ".")
	for i, part := range parts {
		parts[i] = strings.TrimLeft(part, "0")
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	key := strings.Join(parts, ".")
	if pre != "" {
		key += "-" + strings.ToLower(pre)
	}
	return key
}

// isLessThanDotnetVersion compares two NuGet version strings.
// It returns true if v1 is less than v2.
// For 4-part versions (Major.Minor.Patch.Revision), falls back to semver comparison
// of the first 3 parts if semver parsing fails.
func isLessThanDotnetVersion(v1, v2 string) bool {
	// Try standard semver comparison first
	ver1, err1 := semver.NewVersion(v1)
	ver2, err2 := semver.NewVersion(v2)
	if err1 == nil && err2 == nil {
		return ver1.LessThan(ver2)
	}

	// For 4-part NuGet versions, parse manually and compare
	parts1 := parseNuGetVersionParts(v1)
	parts2 := parseNuGetVersionParts(v2)
	if parts1 == nil || parts2 == nil {
		log.Warnf("Error parsing .NET version for comparison: '%s' vs '%s'", v1, v2)
		return false
	}

	// Compare each numeric part
	for i := 0; i < 4; i++ {
		if parts1[i] < parts2[i] {
			return true
		}
		if parts1[i] > parts2[i] {
			return false
		}
	}
	return false // versions are equal
}

// parseNuGetVersionParts extracts the numeric parts from a NuGet version string.
// Returns [Major, Minor, Patch, Revision] or nil if parsing fails.
func parseNuGetVersionParts(v string) []int {
	// Strip prerelease and build metadata
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}

	parts := strings.Split(v, ".")
	if len(parts) < 3 || len(parts) > 4 {
		return nil
	}

	result := make([]int, 4)
	for i, p := range parts {
		var num int
		if _, err := fmt.Sscanf(p, "%d", &num); err != nil {
			return nil
		}
		result[i] = num
	}
	return result
}

func (dnm *dotnetManager) InstallUpdates(
	ctx context.Context,
	imageState *llb.State,
	manifest *unversioned.UpdateManifest,
	ignoreErrors bool,
) (*llb.State, []string, error) {
	dnm.targetOutcomes = nil
	var errPkgsReported []string // Packages that will be reported as problematic

	// Filter for .NET packages only
	var dotnetUpdates unversioned.LangUpdatePackages
	for i := range manifest.LangUpdates {
		pkg := &manifest.LangUpdates[i]
		if pkg.Type == "dotnet-core" {
			dotnetUpdates = append(dotnetUpdates, *pkg)
		}
	}

	if len(dotnetUpdates) == 0 {
		log.Debug("No .NET packages found in language updates.")
		return imageState, []string{}, nil
	}

	log.Debugf("Found %d .NET packages to process: %v", len(dotnetUpdates), dotnetUpdates)

	dotnetComparer := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	updatesToAttempt, err := GetUniqueLatestUpdates(dotnetUpdates, dotnetComparer, ignoreErrors)
	if err != nil {
		// Collect error packages when GetUniqueLatestUpdates fails
		for i := range dotnetUpdates {
			errPkgsReported = append(errPkgsReported, dotnetUpdates[i].Name)
		}
		return imageState, errPkgsReported, fmt.Errorf("failed to determine unique latest .NET updates: %w", err)
	}

	if len(updatesToAttempt) == 0 {
		log.Warn("No .NET update packages were specified to apply.")
		return imageState, []string{}, nil
	}
	dnm.libraryPatchLevel = manifest.LibraryPatchLevel
	dnm.excludedByDeps = collectExcludedDotnetNamesByDepsPath(dotnetUpdates)
	warnRegistryReleases(ctx, utils.DotNetPackages, updatesToAttempt)
	log.Debugf("Attempting to update latest unique .NET packages: %v", updatesToAttempt)

	// Perform the upgrade.
	updatedImageState, resultsBytes, upgradeErr := dnm.upgradePackages(ctx, imageState, updatesToAttempt, ignoreErrors)
	if upgradeErr != nil {
		log.Errorf("Failed to upgrade .NET packages: %v. Cannot proceed to validation.", upgradeErr)
		if !ignoreErrors {
			for i := range updatesToAttempt {
				errPkgsReported = append(errPkgsReported, updatesToAttempt[i].Name)
			}
			return imageState, errPkgsReported, fmt.Errorf(".NET package upgrade operation failed: %w", upgradeErr)
		}
		log.Warnf(".NET package upgrade operation failed but errors are ignored. Original image state will be used.")
		for i := range updatesToAttempt {
			errPkgsReported = append(errPkgsReported, updatesToAttempt[i].Name)
		}
		return imageState, errPkgsReported, nil
	}

	// Runtime patching skips standard validation - DLL replacement success is the verification
	// The resultsBytes contains the list of patched DLLs for logging purposes
	resultsString := string(resultsBytes)
	if len(resultsBytes) > 0 && len(resultsBytes) < 500 {
		log.Debugf("Patch results: %s", resultsString)
	}

	log.Info("Runtime patching completed - DLL replacement verified")

	for i := range dnm.targetOutcomes {
		if dnm.targetOutcomes[i].Status != unversioned.TargetStatusVerified {
			errPkgsReported = append(errPkgsReported, dnm.targetOutcomes[i].Name)
		}
	}
	errPkgsReported = utils.DeduplicateStringSlice(errPkgsReported)

	if len(errPkgsReported) > 0 {
		log.Infof(".NET packages reported as problematic: %v", errPkgsReported)
	} else {
		log.Info("All .NET packages successfully patched.")
	}

	return updatedImageState, errPkgsReported, nil
}

// isDotnetSystemToolPath reports whether a *.deps.json path belongs to
// pre-installed .NET SDK/runtime/PowerShell system tooling rather than a user
// application. System SDK tools (e.g. MSBuild.deps.json, dotnet.deps.json)
// have tightly coupled internal NuGet.* assemblies and must not be patched via
// app-level DLL replacement.
func isDotnetSystemToolPath(p string) bool {
	return strings.HasPrefix(p, "/usr/share/") ||
		strings.HasPrefix(p, "/usr/local/share/") ||
		strings.HasPrefix(p, "/root/.nuget/") ||
		strings.HasPrefix(p, "/tmp/")
}

const dotnetFindDepsScript = `set -eu
TARGET_DEPS="$1"
if [ -n "$TARGET_DEPS" ]; then
	if [ ! -f "$TARGET_DEPS" ]; then
		echo "ERROR: reported deps.json not found at $TARGET_DEPS" >&2
		exit 1
	fi
	printf '%s\n' "$TARGET_DEPS" > /tmp/deps_file
else
	find / -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -type f -name "*.deps.json" -print > /tmp/copa-manifests
	grep -v "^/usr/share/" /tmp/copa-manifests | \
		grep -v "^/usr/local/share/" | \
		grep -v "^/root/.nuget" | \
		grep -v "^/tmp/" > /tmp/deps_file
    if [ "$(wc -l < /tmp/deps_file)" -ne 1 ]; then
        echo "ERROR: pathless .NET update requires exactly one application manifest" >&2
        exit 1
    fi
fi
if [ -s /tmp/deps_file ]; then
	DEPS_FILE=$(cat /tmp/deps_file)
	echo "Found deps.json: $DEPS_FILE"
	echo "$DEPS_FILE" > /tmp/deps_file_path
	dirname "$DEPS_FILE" > /tmp/app_dir
	FRAMEWORK=$(grep -o "Microsoft.NETCore.App/[0-9.]*" "$DEPS_FILE" | head -1 | cut -d "/" -f2 || echo "8.0")
	echo "$FRAMEWORK" > /tmp/framework_version
else
	echo "ERROR: no .NET application manifest found" >&2
	exit 1
fi`

// ClassifyDotnetPkgPath distinguishes unpatchable SDK manifests from invalid
// targets, which must not fall back to automatic manifest discovery.
func ClassifyDotnetPkgPath(pkgPath string) (string, bool, error) {
	if pkgPath == "" {
		return "", true, nil
	}
	key := "/" + strings.TrimPrefix(pkgPath, "/")
	if !strings.HasSuffix(key, ".deps.json") || path.Clean(key) != key || strings.ContainsAny(key, "\r\n\x00") {
		return "", false, fmt.Errorf("unsupported .NET package path %q: expected a .deps.json manifest", pkgPath)
	}
	return key, !isDotnetSystemToolPath(key), nil
}

// collectExcludedDotnetNamesByDepsPath returns, per normalized *.deps.json path
// (or "" for genuinely pathless rows), the lowercase names of .NET packages
// whose report rows were all skipped/excluded (FixedVersion == "") and
// therefore dropped by GetUniqueLatestUpdates. Explicitly addressed ineligible
// artifacts (single-file/AOT executables or SDK/system tool manifests) are
// ignored so they never leak into the global "" exclusion bucket. A package
// that also has a planned row for the same deps.json is not considered excluded.
func collectExcludedDotnetNamesByDepsPath(rawUpdates unversioned.LangUpdatePackages) map[string]map[string]bool {
	planned := make(map[string]map[string]bool)
	skipped := make(map[string]map[string]bool)
	for i := range rawUpdates {
		u := &rawUpdates[i]
		if u.Name == "" {
			continue
		}
		key, eligible, _ := ClassifyDotnetPkgPath(u.PkgPath)
		if !eligible {
			continue
		}
		lower := strings.ToLower(u.Name)
		if u.FixedVersion != "" {
			if planned[key] == nil {
				planned[key] = make(map[string]bool)
			}
			planned[key][lower] = true
		} else {
			if skipped[key] == nil {
				skipped[key] = make(map[string]bool)
			}
			skipped[key][lower] = true
		}
	}
	excluded := make(map[string]map[string]bool)
	for key, names := range skipped {
		for lower := range names {
			if planned[key][lower] {
				continue
			}
			if excluded[key] == nil {
				excluded[key] = make(map[string]bool)
			}
			excluded[key][lower] = true
		}
	}
	return excluded
}

func (dnm *dotnetManager) upgradePackages(
	ctx context.Context,
	imageState *llb.State,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, []byte, error) {
	if len(updates) == 0 {
		log.Info("No .NET packages to install or upgrade.")
		return imageState, []byte{}, nil
	}

	// Always use runtime patching (DLL replacement) for all .NET images.
	// Partition updates by their reported *.deps.json path (empty PkgPath falls
	// back to filesystem discovery) so multi-app images patch and verify each
	// reported application independently rather than only head -1.
	byDepsPath := make(map[string]unversioned.LangUpdatePackages)
	var depsPaths []string
	for i := range updates {
		u := &updates[i]
		key, eligible, err := ClassifyDotnetPkgPath(u.PkgPath)
		if err != nil {
			dnm.recordOutcome(u, "", unversioned.TargetStatusFailed, err.Error())
			if !ignoreErrors {
				return imageState, nil, err
			}
			log.Warn(err)
			continue
		}
		if !eligible {
			dnm.recordOutcome(u, "", unversioned.TargetStatusSkipped, fmt.Sprintf("skipping .NET SDK/system tool manifest %s (not a user application)", key))
			continue
		}
		if _, seen := byDepsPath[key]; !seen {
			depsPaths = append(depsPaths, key)
		}
		byDepsPath[key] = append(byDepsPath[key], *u)
	}

	workingState := imageState
	var combinedResults []byte
	for _, depsPath := range depsPaths {
		group := byDepsPath[depsPath]
		nextState, resolvedVersions, resBytes, err := dnm.patchRuntimeImage(ctx, workingState, depsPath, group, ignoreErrors)
		if err != nil {
			for i := range group {
				dnm.recordOutcome(&group[i], "", unversioned.TargetStatusFailed, err.Error())
			}
			if !ignoreErrors {
				return imageState, nil, err
			}
			log.Warnf(".NET patching failed for %q (ignored; keeping prior state): %v", depsPath, err)
			continue
		}
		workingState = nextState
		combinedResults = append(combinedResults, resBytes...)
		for i := range group {
			if group[i].FixedVersion != "" {
				observed := resolvedVersions[strings.ToLower(group[i].Name)]
				dnm.recordOutcome(&group[i], observed, unversioned.TargetStatusVerified, "")
			}
		}
	}
	return workingState, combinedResults, nil
}

// patchRuntimeImage patches a .NET image by extracting DLLs from NuGet packages.
// This works for both SDK images and runtime-only images.
//
// Flow:
// 1. Discovery: Find deps.json anywhere in the image (excluding system paths)
// 2. Extract framework version from deps.json to select matching SDK image
// 3. Create temp project with PackageReference for fixed versions
// 4. dotnet publish to get patched DLLs with correct metadata
// 5. Copy DLLs to app directory (only replacing existing ones)
// 6. Update deps.json with correct metadata (sha512, hashPath, etc.) using jq
// 7. Diff from original image to capture only actual changes
// 8. Squash and merge as single layer
//
// ignoreErrors behavior:
//   - When true: Continue patching even if some DLLs fail to download or copy.
//     The operation will succeed if at least some packages were patched.
//   - When false: Fail the entire operation if any package fails to patch.
//
// Note: Currently ignoreErrors only affects error handling at the InstallUpdates level.
// The patchRuntimeImage function uses BuildKit's LLB which executes atomically -
// if any command fails, the entire build fails. To implement per-package error
// handling, we would need to split packages into individual operations.
func (dnm *dotnetManager) patchRuntimeImage(
	ctx context.Context,
	imageState *llb.State,
	targetDepsPath string,
	updates unversioned.LangUpdatePackages,
	ignoreErrors bool,
) (*llb.State, map[string]string, []byte, error) {
	log.Info("[EXPERIMENTAL] Runtime patching enabled - replacing DLLs in-place")
	if ignoreErrors {
		log.Debug("ignoreErrors=true: Will attempt to continue if individual package operations fail")
	}

	// Find deps.json to determine app directory and framework version.
	// When targetDepsPath is provided from the scanner report, target that exact
	// file. Pathless reports must identify exactly one application.
	discoveryState := imageState.Run(
		llb.Args([]string{"sh", "-c", dotnetFindDepsScript, "copa-dotnet-discover", targetDepsPath}),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Extract the detected framework version to use the correct SDK image
	frameworkVersionBytes, err := buildkit.ExtractFileFromState(ctx, dnm.config.Client, &discoveryState, "/tmp/framework_version")
	if err != nil {
		log.Warnf("Could not extract framework version: %v, defaulting to 8.0", err)
		frameworkVersionBytes = []byte("8.0")
	}
	frameworkVersion := strings.TrimSpace(string(frameworkVersionBytes))
	if frameworkVersion == "" {
		frameworkVersion = "8.0"
	}

	depsFile, err := buildkit.ExtractFileFromState(ctx, dnm.config.Client, &discoveryState, "/tmp/deps_file_path")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading .NET application path: %w", err)
	}
	manifestPath := strings.TrimSpace(string(depsFile))
	original, err := buildkit.ExtractFileFromState(ctx, dnm.config.Client, imageState, manifestPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading %s: %w", manifestPath, err)
	}
	installed, err := ParseDotnetDepsInventory(original)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading inventory in %s: %w", manifestPath, err)
	}
	excluded := map[string]bool{}
	for _, key := range []string{"", manifestPath} {
		for name := range dnm.excludedByDeps[key] {
			excluded[name] = true
		}
	}
	cmp := VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}
	plan, err := ExpandLockstepFamilies(utils.DotNetPackages, updates, installed, excluded, cmp, dnm.libraryPatchLevel)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("checking lockstep packages in %s: %w", manifestPath, err)
	}
	updates = plan.ExpandedUpdates
	if len(plan.AddedSiblings) > 0 {
		log.Infof("Aligning .NET dependencies in %s: %v", manifestPath, plan.AddedSiblings)
	}

	// Use the detected framework version to select the appropriate SDK image
	sdkImage := fmt.Sprintf("mcr.microsoft.com/dotnet/sdk:%s", frameworkVersion)
	log.Infof("Using SDK image: %s (detected framework: %s)", sdkImage, frameworkVersion)

	// Build SDK image options - use target platform to ensure native deps match target architecture
	sdkImageOpts := []llb.ImageOption{
		llb.ResolveModePreferLocal,
		llb.WithMetaResolver(dnm.config.Client),
	}
	if dnm.config.Platform != nil {
		sdkImageOpts = append(sdkImageOpts, llb.Platform(*dnm.config.Platform))
		log.Infof("Running SDK container with target platform: %s/%s", dnm.config.Platform.OS, dnm.config.Platform.Architecture)
	}

	// Use the SDK image for patching - runs under target architecture via QEMU if needed
	sdkState := llb.Image(sdkImage, sdkImageOpts...)

	// Create minimal project file for patching - build it as a single complete file
	// Validate and escape all package names and versions before constructing XML
	var packageRefs strings.Builder
	for i := range updates {
		u := &updates[i]
		if u.FixedVersion != "" {
			// Validate package name and version to prevent XML injection
			if err := validateDotnetPackageName(u.Name); err != nil {
				log.Warnf("Skipping invalid package name: %v", err)
				continue
			}
			if err := validateDotnetVersion(u.FixedVersion); err != nil {
				log.Warnf("Skipping invalid version for package %s: %v", u.Name, err)
				continue
			}
			// Escape values for safe XML attribute usage (defense in depth)
			safeName := escapeXMLAttribute(u.Name)
			safeVersion := escapeXMLAttribute(u.FixedVersion)
			fmt.Fprintf(&packageRefs, "    <PackageReference Include=\"%s\" Version=\"%s\" />\n", safeName, safeVersion)
		}
	}

	// Convert framework version (e.g., "8.0.11") to TFM format (e.g., "net8.0")
	// Extract major.minor from the detected version for the TargetFramework
	tfmVersion := frameworkVersion
	parts := strings.Split(frameworkVersion, ".")
	if len(parts) >= 2 {
		tfmVersion = parts[0] + "." + parts[1]
	}
	targetFramework := fmt.Sprintf("net%s", tfmVersion)

	patchCsproj := buildPatchCsproj(targetFramework, packageRefs.String())
	createProjectCmd := fmt.Sprintf(`sh -c 'mkdir -p /patch && cat > /patch/patch.csproj << "EOF"
%sEOF
cat /patch/patch.csproj'`, patchCsproj)

	projectCreated := sdkState.Run(
		llb.Shlex(createProjectCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Restore and publish to extract the fixed DLLs, then install jq for deps.json manipulation
	restoreAndPublishCmd := `sh -c 'cd /patch && dotnet restore && dotnet publish -c Release -o /output && apt-get update -qq && apt-get install -qq -y jq >/dev/null 2>&1'`
	publishedDLLs := projectCreated.Run(
		llb.Shlex(restoreAndPublishCmd),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Copy ONLY DLLs that belong to the planned updates (derived from the
	// generated patch.deps.json runtime assets for each planned package ID so
	// packages whose assembly name differs from their NuGet ID — e.g.,
	// SSH.NET -> Renci.SshNet.dll — are still copied, while unrelated shared
	// DLLs in $APP_DIR are never overwritten or downgraded).
	var plannedPkgNames []string
	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}
		if err := validateDotnetPackageName(u.Name); err != nil {
			continue
		}
		plannedPkgNames = append(plannedPkgNames, u.Name)
	}
	copyDLLsScript := buildDotnetCopyDLLsScript(plannedPkgNames)

	// Extract the exact list of runtime DLL basenames for the planned packages
	// using jq inside the SDK container (which has patch.deps.json and jq).
	extractAssetsScript := buildDotnetExtractPlannedAssetsScript(plannedPkgNames)
	publishedWithAssets := publishedDLLs.Run(
		llb.Args([]string{"sh", "-c", extractAssetsScript}),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Run all patching operations on the image state
	// The discovery state has /tmp files we need for the patching process
	// We'll run everything on discoveryState, then diff from original imageState
	// to capture only the actual changes (DLLs + deps.json), not temp files

	patchedState := discoveryState.Run(
		llb.AddMount("/output", publishedWithAssets, llb.SourcePath("/output"), llb.Readonly),
		llb.Shlex(copyDLLsScript),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Now run deps.json update in SDK container with jq, then copy result back to runtime image
	// The SDK container has jq installed and has the generated patch.deps.json with correct metadata
	updateDepsJsonScript := dnm.buildUpdateDepsJsonScript(updates)
	log.Debugf("deps.json update script length: %d characters", len(updateDepsJsonScript))
	log.Debugf("Number of updates to apply to deps.json: %d", len(updates))
	for i := range updates {
		u := &updates[i]
		log.Debugf("Update for deps.json: %s %s -> %s", u.Name, u.InstalledVersion, u.FixedVersion)
	}

	// Run the jq update in the SDK container, mounting the runtime image's /tmp to access original.deps.json
	sdkWithDepsUpdate := publishedDLLs.Run(
		llb.AddMount("/runtime-tmp", patchedState, llb.SourcePath("/tmp")),
		llb.Args([]string{"sh", "-c", updateDepsJsonScript}),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Copy the updated deps.json back to the runtime image. Use set -eu so a
	// missing staged file or failed cp/write aborts loudly instead of silently
	// leaving the original manifest in place.
	copyUpdatedDepsScript := `set -eu
DEPS_FILE=$(cat /tmp/deps_file_path)
if [ -z "$DEPS_FILE" ] || [ ! -f "/updated-deps/updated.deps.json" ]; then
	echo "ERROR: updated.deps.json missing or deps file path unknown" >&2
	exit 1
fi
cp -f /updated-deps/updated.deps.json "$DEPS_FILE"
cmp -s /updated-deps/updated.deps.json "$DEPS_FILE"
echo "Updated and verified deps.json at $DEPS_FILE"`
	depsUpdatedState := patchedState.Run(
		llb.AddMount("/updated-deps", sdkWithDepsUpdate, llb.SourcePath("/output"), llb.Readonly),
		llb.Args([]string{"sh", "-c", copyUpdatedDepsScript}),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	// Clean up temporary files from /tmp that were created during patching
	// The llb.Diff captures NEW files too, so we must remove temp files
	// to prevent them from appearing in the final patched image
	cleanupScript := `sh -c '
rm -f /tmp/original.deps.json
rm -f /tmp/deps_file_path
rm -f /tmp/deps_file
rm -f /tmp/app_dir
rm -f /tmp/framework_version
'`
	cleanedState := depsUpdatedState.Run(
		llb.Shlex(cleanupScript),
		llb.WithProxy(utils.GetProxy()),
	).Root()

	log.Info("Runtime patching completed")

	// Get the diff from the ORIGINAL image state to the cleaned patched state
	// This captures ONLY the actual changes: updated DLLs and deps.json
	patchDiff := llb.Diff(*imageState, cleanedState)

	// Squash the patch diff into a single layer using llb.Copy
	// This ensures we don't add multiple intermediate layers to the final image
	squashedPatch := llb.Scratch().File(llb.Copy(patchDiff, "/", "/"))

	// Merge the squashed patch into the original image
	finalState := llb.Merge([]llb.State{*imageState, squashedPatch})

	// Evaluate the final state now so any verification failure (e.g., missing
	// planned DLL or native-only package) surfaces inside InstallUpdates where
	// --ignore-errors can discard the failed candidate and preserve prior work.
	resolvedVersions := make(map[string]string)
	if dnm.config != nil && dnm.config.Client != nil {
		var marshalOpts []llb.ConstraintsOpt
		if dnm.config.Platform != nil {
			marshalOpts = append(marshalOpts, llb.Platform(*dnm.config.Platform))
		}
		def, marshalErr := finalState.Marshal(ctx, marshalOpts...)
		if marshalErr != nil {
			return nil, nil, nil, fmt.Errorf("failed to marshal patched .NET state: %w", marshalErr)
		}
		if _, solveErr := dnm.config.Client.Solve(ctx, gwclient.SolveRequest{
			Definition: def.ToPB(),
			Evaluate:   true,
		}); solveErr != nil {
			return nil, nil, nil, fmt.Errorf(".NET runtime patch verification failed: %w", solveErr)
		}
		resolvedBytes, readErr := buildkit.ExtractFileFromState(ctx, dnm.config.Client, &sdkWithDepsUpdate, "/output/.copa-resolved-versions")
		if readErr != nil {
			return nil, nil, nil, fmt.Errorf("reading verified .NET versions: %w", readErr)
		}
		resolvedVersions = parseDotnetResolvedVersions(resolvedBytes)
	}
	if err := validateResolvedDotnetVersions(plan, installed, resolvedVersions, dnm.libraryPatchLevel); err != nil {
		return nil, nil, nil, err
	}

	return &finalState, resolvedVersions, []byte("Runtime patching completed"), nil
}

// Require positive evidence for every update before promoting the batch.
func validateResolvedDotnetVersions(plan *LockstepPlanResult, installed, observed map[string]string, patchLevel string) error {
	original := make(map[string]string, len(installed))
	for name, v := range installed {
		original[strings.ToLower(name)] = nugetVersionKey(v)
	}
	resolved := slices.Clone(plan.ExpandedUpdates)
	for i := range resolved {
		u := &resolved[i]
		if u.FixedVersion == "" {
			continue
		}
		name := strings.ToLower(u.Name)
		v := observed[name]
		got := nugetVersionKey(v)
		old := original[name]
		if old == "" {
			old = nugetVersionKey(u.InstalledVersion)
		}
		if validateDotnetVersion(v) != nil || isLessThanDotnetVersion(got, nugetVersionKey(u.FixedVersion)) || got == old || (old != "" && isLessThanDotnetVersion(got, old)) {
			return fmt.Errorf("cannot verify .NET package %s: observed %q, need at least %s", u.Name, v, u.FixedVersion)
		}
		// A plugin may supply a pin without a policy, but automatically added
		// siblings are still constrained by the default patch level.
		level := patchLevel
		if level == "" && slices.Contains(plan.AddedSiblings, u.Name) {
			level = utils.PatchTypePatch
		}
		if level != "" && (old == "" || report.SelectOptimalVersionForAdvisories(old, []string{got}, level) == "") {
			return fmt.Errorf("resolved .NET package %s: %s -> %s violates library patch level %s", u.Name, old, got, level)
		}
		for j := range curatedLockstepFamilies {
			if curatedLockstepFamilies[j].matches(utils.DotNetPackages, u.Name) && versionMajorLine(got) != versionMajorLine(u.FixedVersion) {
				return fmt.Errorf("resolved .NET package %s moved off planned lockstep line %s to %s", u.Name, u.FixedVersion, v)
			}
		}
		u.FixedVersion = got
	}
	// NuGet may resolve above the requested minimum. Recheck the actual
	// versions, including siblings that needed no change at planning time.
	check, err := ExpandLockstepFamilies(utils.DotNetPackages, resolved, installed, plan.excludedNames, VersionComparer{isValidDotnetVersion, isLessThanDotnetVersion}, patchLevel)
	if err != nil {
		return fmt.Errorf("checking resolved .NET lockstep versions: %w", err)
	}
	if len(check.AddedSiblings) > 0 {
		return fmt.Errorf("resolved .NET versions leave unaligned siblings: %v", check.AddedSiblings)
	}
	return nil
}

// parseDotnetResolvedVersions parses lines of "PackageName/ResolvedVersion"
// written from the updated deps.json into a lowercase-name -> version map.
func parseDotnetResolvedVersions(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if name, ver, ok := strings.Cut(line, "/"); ok && name != "" && ver != "" {
			out[strings.ToLower(name)] = ver
		}
	}
	return out
}

// buildDotnetExtractPlannedAssetsScript runs in the SDK container to derive the
// exact runtime DLL and native asset paths belonging to each planned NuGet
// package from /output/patch.deps.json (handling packages whose DLL name
// differs from their NuGet ID, such as SSH.NET -> Renci.SshNet.dll).
// Each line in /output/.copa-planned-dlls is formatted as "<pkgName>\t<dllBasename>".
// Native assets (under runtimes/) are written to /output/.copa-planned-native-assets.
func buildDotnetExtractPlannedAssetsScript(plannedPkgNames []string) string {
	var pkgList strings.Builder
	for i, name := range plannedPkgNames {
		if i > 0 {
			pkgList.WriteByte(' ')
		}
		pkgList.WriteString(name)
	}
	return fmt.Sprintf(`set -eu
GEN_TARGET_KEY=$(jq -r '.runtimeTarget.name // (.targets | keys[0])' /output/patch.deps.json)
: > /output/.copa-planned-dlls
: > /output/.copa-planned-native-assets
for pkg in %s; do
	RESOLVED_KEY=$(jq -r --arg name "$pkg" --arg targetKey "$GEN_TARGET_KEY" \
		'.targets[$targetKey] | keys[] | select(ascii_downcase | startswith(($name | ascii_downcase) + "/"))' \
		/output/patch.deps.json | head -1)
	if [ -z "$RESOLVED_KEY" ] || [ "$RESOLVED_KEY" = "null" ]; then
		echo "ERROR: planned package $pkg not found in generated patch.deps.json" >&2
		exit 1
	fi
	PKG_DLL_COUNT=0
	for asset in $(jq -r --arg key "$RESOLVED_KEY" --arg targetKey "$GEN_TARGET_KEY" '.targets[$targetKey][$key].runtime // {} | keys[]' /output/patch.deps.json); do
		if [ -n "$asset" ]; then
			printf '%%s\t%%s\n' "$pkg" "$(basename "$asset")" >> /output/.copa-planned-dlls
			PKG_DLL_COUNT=$((PKG_DLL_COUNT+1))
		fi
	done
	jq -r --arg key "$RESOLVED_KEY" --arg targetKey "$GEN_TARGET_KEY" '
		.targets[$targetKey][$key] |
		((.native // {} | keys[]) | "any\t" + .),
		((.runtimeTargets // {} | to_entries[]) |
			((.value.rid // "any") + "\t" + .key))
	' /output/patch.deps.json >> /output/.copa-planned-native-assets
	if [ "$PKG_DLL_COUNT" -eq 0 ]; then
		echo "ERROR: no runtime DLL assets resolved for planned package $pkg" >&2
		exit 1
	fi
done
sort -u /output/.copa-planned-dlls -o /output/.copa-planned-dlls
sort -u /output/.copa-planned-native-assets -o /output/.copa-planned-native-assets`, pkgList.String())
}

// buildDotnetCopyDLLsScript builds the shell command that copies only the DLLs
// and native assets resolved for planned packages into $APP_DIR, preventing
// unrelated shared DLLs or runtimes/ files from being silently overwritten or
// downgraded, and verifying that EVERY planned package had at least one DLL
// replaced before deps.json metadata is updated.
func buildDotnetCopyDLLsScript(plannedPkgNames []string) string {
	var pkgList strings.Builder
	for i, name := range plannedPkgNames {
		if i > 0 {
			pkgList.WriteByte(' ')
		}
		pkgList.WriteString(name)
	}
	return fmt.Sprintf(`sh -c '
set -eu
APP_DIR=$(cat /tmp/app_dir 2>/dev/null || echo "/app")
DEPS_FILE=$(cat /tmp/deps_file_path 2>/dev/null)
echo "Copying planned patched DLLs to $APP_DIR"

if [ ! -s /output/.copa-planned-dlls ]; then
	echo "ERROR: missing /output/.copa-planned-dlls allowlist" >&2
	exit 1
fi

: > /tmp/copa-copied-pkgs
COPIED=0
cd /output
while IFS="$(printf "\t")" read -r pkg dll; do
	[ -z "$dll" ] && continue
	if [ -f "$dll" ] && [ "$dll" != "patch.dll" ]; then
		TARGET="$APP_DIR/$dll"
		if [ -f "$TARGET" ]; then
			echo "Replacing planned DLL $dll ($pkg) in $APP_DIR"
			cp -f "$dll" "$TARGET"
			printf "%%s\n" "$pkg" >> /tmp/copa-copied-pkgs
			COPIED=$((COPIED+1))
		else
			echo "ERROR: planned DLL $dll ($pkg) is absent from $APP_DIR; refusing partial assembly replacement" >&2
			exit 1
		fi
	fi
done < /output/.copa-planned-dlls

for pkg in %s; do
	if ! grep -Fxq "$pkg" /tmp/copa-copied-pkgs; then
		echo "ERROR: planned package $pkg had no matching DLL replaced in $APP_DIR" >&2
		exit 1
	fi
done
rm -f /tmp/copa-copied-pkgs

# Existing runtime assets must be refreshed. For a new path, reject a
# partial upgrade if the target runtime can select it.
if [ -s /output/.copa-planned-native-assets ]; then
	RID=""
	while IFS="$(printf "\t")" read -r assetRID nat; do
		case "$nat" in ""|/*|../*|*/../*|*/..) echo "Invalid runtime asset path" >&2; exit 1 ;; esac
		case "$nat" in */_._) continue ;; esac
		if [ -f "/output/$nat" ] && [ -f "$APP_DIR/$nat" ]; then
			cp -f "/output/$nat" "$APP_DIR/$nat"
			continue
		fi
		if [ -z "$RID" ]; then
			RID=$(dotnet --info | sed -n "s/^[[:space:]]*RID:[[:space:]]*//p" | head -1)
			[ -n "$RID" ] || { echo "Unable to determine .NET runtime identifier" >&2; exit 1; }
		fi
		arch=${RID##*-}
		case "$assetRID" in
			"$RID"|any|linux|unix|"linux-$arch"|"unix-$arch") ;;
			*) continue ;;
		esac
		echo "Required runtime asset $nat is missing for $RID" >&2
		exit 1
	done < /output/.copa-planned-native-assets
fi

# Copy the original deps.json to /tmp for SDK container to update
if [ -n "$DEPS_FILE" ] && [ -f "$DEPS_FILE" ]; then
	cp "$DEPS_FILE" /tmp/original.deps.json
	echo "Copied original deps.json for metadata update"
fi

echo "DLL patching complete ($COPIED DLL(s) replaced)"
'`, pkgList.String())
}

// buildUpdateDepsJsonScript creates a shell script to update deps.json with patched package versions.
// This script runs in the SDK container which has jq installed.
// It reads /runtime-tmp/original.deps.json (from the runtime image) and outputs to /output/updated.deps.json.
func (dnm *dotnetManager) buildUpdateDepsJsonScript(updates unversioned.LangUpdatePackages) string {
	if len(updates) == 0 {
		return `echo "No updates to apply to deps.json"`
	}

	safeUpdates := make(unversioned.LangUpdatePackages, 0, len(updates))
	for i := range updates {
		update := &updates[i]
		if update.InstalledVersion == "" || update.FixedVersion == "" {
			continue
		}
		if err := validateDotnetPackageName(update.Name); err != nil {
			log.Warnf("Skipping deps.json update for invalid package name %q: %v", update.Name, err)
			continue
		}
		if err := validateDotnetVersion(update.InstalledVersion); err != nil {
			log.Warnf("Skipping deps.json update for package %q due to invalid installed version %q: %v", update.Name, update.InstalledVersion, err)
			continue
		}
		if err := validateDotnetVersion(update.FixedVersion); err != nil {
			log.Warnf("Skipping deps.json update for package %q due to invalid fixed version %q: %v", update.Name, update.FixedVersion, err)
			continue
		}
		safeUpdates = append(safeUpdates, *update)
	}
	if len(safeUpdates) == 0 {
		return `echo "No valid updates to apply to deps.json"`
	}

	var script strings.Builder
	script.WriteString(`
set -eu
: > /tmp/copa-resolved-keys
: > /output/.copa-resolved-versions
ORIGINAL_DEPS="/runtime-tmp/original.deps.json"
UPDATED_DEPS="/output/updated.deps.json"

if [ ! -f "$ORIGINAL_DEPS" ]; then
	echo "ERROR: original.deps.json not found at $ORIGINAL_DEPS" >&2
	exit 1
fi

echo "Updating deps.json metadata in SDK container"

# Copy original to output as starting point
cp "$ORIGINAL_DEPS" "$UPDATED_DEPS"

# Get the active target framework key from runtimeTarget.name (falling back to keys[0])
ORIG_TARGET_KEY=$(jq -r '.runtimeTarget.name // (.targets | keys[0])' "$UPDATED_DEPS" 2>/dev/null)
# Get the target framework key from the generated deps.json
GEN_TARGET_KEY=$(jq -r '.runtimeTarget.name // (.targets | keys[0])' /output/patch.deps.json 2>/dev/null)

if [ -z "$ORIG_TARGET_KEY" ] || [ "$ORIG_TARGET_KEY" = "null" ] || [ -z "$GEN_TARGET_KEY" ] || [ "$GEN_TARGET_KEY" = "null" ]; then
	echo "ERROR: unable to determine target framework key in deps.json" >&2
	exit 1
fi

echo "Original target framework: $ORIG_TARGET_KEY"
echo "Generated target framework: $GEN_TARGET_KEY"
`)

	// Build jq commands to merge package entries from generated deps.json
	for i := range safeUpdates {
		update := &safeUpdates[i]
		packageName := update.Name
		oldVersion := update.InstalledVersion
		trivyPin := update.FixedVersion

		// Resolve the actual package key from the generated deps.json rather than
		// assuming it is "Name/TrivyPin". NU1605 is suppressed in the generated
		// patch.csproj (see buildPatchCsproj), so NuGet's highest-wins resolution
		// can legitimately produce a higher version than Trivy requested when a
		// transitive dependency requires it. Looking up by "Name/TrivyPin"
		// in that case returns empty and the deps.json merge is skipped, leaving
		// stale hashPath/sha512 referencing the old version while the DLL on
		// disk has been upgraded - an inconsistent manifest.
		fmt.Fprintf(&script, `
# Update %s (Trivy requested >= %s, actual resolved version looked up from generated deps.json)
echo "Updating %s: %s -> (resolve from generated deps.json, Trivy pin %s)"

# Find the actual resolved package key in the generated deps.json. NU1605 is
# suppressed during restore so NuGet may have resolved to a version newer than
# the Trivy pin if a transitive dep required it.
RESOLVED_KEY=$(jq -r --arg name "%s" --arg targetKey "$GEN_TARGET_KEY" '.targets[$targetKey] | keys[] | select(startswith($name + "/"))' /output/patch.deps.json 2>/dev/null | head -1)
RESOLVED_LIB_KEY=$(jq -r --arg name "%s" '.libraries | keys[] | select(startswith($name + "/"))' /output/patch.deps.json 2>/dev/null | head -1)

if [ -n "$RESOLVED_KEY" ] && [ "$RESOLVED_KEY" != "null" ] && [ -n "$RESOLVED_LIB_KEY" ] && [ "$RESOLVED_LIB_KEY" != "null" ]; then
	RESOLVED_VERSION="${RESOLVED_KEY#%s/}"
	echo "  Resolved version: $RESOLVED_VERSION"
	[ "$RESOLVED_KEY" = "$RESOLVED_LIB_KEY" ] || exit 1
	NEW_TARGET=$(jq -ce --arg key "$RESOLVED_KEY" --arg targetKey "$GEN_TARGET_KEY" '.targets[$targetKey][$key]' /output/patch.deps.json 2>/dev/null)
	NEW_LIBRARY=$(jq -ce --arg key "$RESOLVED_LIB_KEY" '.libraries[$key]' /output/patch.deps.json 2>/dev/null)
	echo "  Extracted package metadata from generated deps.json"

	# Update targets section: remove old package entry, add resolved one with correct metadata
	jq --argjson newTarget "$NEW_TARGET" \
	   --arg targetKey "$ORIG_TARGET_KEY" \
	   --arg oldKey "%s/%s" \
	   --arg newKey "$RESOLVED_KEY" '
		.targets[$targetKey] |= (
			del(.[$oldKey]) |
			. + {($newKey): $newTarget}
		)
	' "$UPDATED_DEPS" > "${UPDATED_DEPS}.tmp" || exit 1
	mv "${UPDATED_DEPS}.tmp" "$UPDATED_DEPS" || exit 1

	# Update libraries section: remove old entry, add resolved one with correct sha512, hashPath, etc.
	jq --argjson newLib "$NEW_LIBRARY" \
	   --arg oldKey "%s/%s" \
	   --arg newKey "$RESOLVED_LIB_KEY" '
		.libraries |= (
			del(.[$oldKey]) |
			. + {($newKey): $newLib}
		)
	' "$UPDATED_DEPS" > "${UPDATED_DEPS}.tmp" || exit 1
	mv "${UPDATED_DEPS}.tmp" "$UPDATED_DEPS" || exit 1

	# Update dependency version references throughout all targets
	jq --arg name "%s" --arg ver "$RESOLVED_VERSION" '
		(.targets[][] | select(.dependencies != null) | .dependencies) |= with_entries(if .key == $name then .value = $ver else . end)
	' "$UPDATED_DEPS" > "${UPDATED_DEPS}.tmp" || exit 1
	mv "${UPDATED_DEPS}.tmp" "$UPDATED_DEPS" || exit 1

	printf '%%s\n' "$RESOLVED_KEY" >> /tmp/copa-resolved-keys
	echo "  Updated %s to $RESOLVED_VERSION with correct metadata (sha512, hashPath, assemblyVersion, fileVersion)"
else
	echo "  ERROR: Could not find %s in generated deps.json (Trivy pin was %s)" >&2
	exit 1
fi
`,
			packageName, trivyPin, // comment
			packageName, oldVersion, trivyPin, // echo
			packageName,             // RESOLVED_KEY --arg name
			packageName,             // RESOLVED_LIB_KEY --arg name
			packageName,             // RESOLVED_VERSION prefix strip
			packageName, oldVersion, // --arg oldKey (targets)
			packageName, oldVersion, // --arg oldKey (libraries)
			packageName,           // --arg name (dependencies update)
			packageName,           // success echo
			packageName, trivyPin, // error echo
		)
	}

	// Verify dependency version satisfaction ONCE after ALL packages in the
	// batch (including lockstep siblings) have been merged into $UPDATED_DEPS.
	script.WriteString(`
echo "deps.json update complete"

# Verify that every dependency declared by all updated packages exists in the
# active target at an equal or newer version (checked after all merges so
# lockstep siblings updated in the same batch satisfy each other).
if [ -s /tmp/copa-resolved-keys ]; then
	while IFS= read -r RESOLVED_KEY; do
		[ -z "$RESOLVED_KEY" ] && continue
		# Read back the exact active target and library keys only after all writes.
		jq -e --arg target "$ORIG_TARGET_KEY" --arg key "$RESOLVED_KEY" '
			(.targets[$target][$key] | type == "object") and
			(.libraries[$key] | type == "object") and
			([$key | split("/")[0] | ascii_downcase] as $pkg |
			 [.targets[$target] | keys[] | select((split("/")[0] | ascii_downcase) == $pkg[0])] == [$key])
		' "$UPDATED_DEPS" >/dev/null || exit 1
		printf '%s\n' "$RESOLVED_KEY" >> /output/.copa-resolved-versions
		MISSING_DEPS=$(jq -r --arg targetKey "$ORIG_TARGET_KEY" --arg newKey "$RESOLVED_KEY" '
			def strip_meta: split("+")[0];
			def verparts: strip_meta | split("-")[0] | split(".") | map(tonumber? // 0);
			def prerelease: strip_meta | if contains("-") then (split("-")[1:] | join("-")) else "" end;
			def cmp_num($a; $b):
				($a | verparts) as $pa | ($b | verparts) as $pb |
				([($pa | length), ($pb | length)] | max) as $n |
				(reduce range(0; $n) as $i (0;
					if . != 0 then .
					else (($pa[$i] // 0) - ($pb[$i] // 0))
					end
				));
			def ver_lt($a; $b):
				cmp_num($a; $b) as $c |
				if $c != 0 then $c < 0
				else
					($a | prerelease) as $pra | ($b | prerelease) as $prb |
					if $pra == $prb then false
					elif $pra == "" then false
					elif $prb == "" then true
					else ($pra | ascii_downcase) < ($prb | ascii_downcase)
					end
				end;
			(.targets[$targetKey][$newKey].dependencies // {} | to_entries[]) as $dep |
			([.targets[$targetKey] | keys[] | select(ascii_downcase | startswith(($dep.key | ascii_downcase) + "/")) | split("/")[1]] | .[0]) as $instVer |
			select($instVer == null or ver_lt($instVer; $dep.value)) |
			"\($dep.key) (need \($dep.value), have \($instVer // "none"))"
		' "$UPDATED_DEPS") || exit 1
		if [ -n "$MISSING_DEPS" ]; then
			echo "ERROR: updated package $RESOLVED_KEY has unsatisfied runtime dependency(ies) in app: $MISSING_DEPS" >&2
			exit 1
		fi
	done < /tmp/copa-resolved-keys
	rm -f /tmp/copa-resolved-keys
fi

[ -s /output/.copa-resolved-versions ] || exit 1
`)
	return script.String()
}

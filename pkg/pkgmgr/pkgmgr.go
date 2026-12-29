package pkgmgr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/go-multierror"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/frontend/gateway/client"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

const (
	copaPrefix       = "copa-"
	inputPath        = "/" + copaPrefix + "input"
	resultsPath      = "/" + copaPrefix + "out"
	downloadPath     = "/" + copaPrefix + "downloads"
	unpackPath       = "/" + copaPrefix + "unpacked"
	resultManifest   = "results.manifest"
	imageCachePrefix = "ghcr.io/project-copacetic/copacetic"

	// Shells used to run package manager and Chisel scripts in tooling images.
	shellPath = "/bin/sh"
	bashName  = "bash"

	ChiselReleaseAnnotation        = "sh.copa.chisel.release"
	ChiselVersionAnnotation        = "sh.copa.chisel.version"
	NativeChiselTargetedPatchError = "targeted patching of native Chisel manifests is not supported; omit --report to run a comprehensive Chisel update"
	NativeChiselManifestPath       = "/var/lib/chisel/manifest.wall"
)

type PackageManager interface {
	InstallUpdates(context.Context, *unversioned.UpdateManifest, bool) (*llb.State, []string, error)
	GetPackageType() string
}

// PackageManagerOptions contains optional settings used when constructing a
// package manager.
type PackageManagerOptions struct {
	ChiselRelease string
}

// PackageManagerMetadata is an optional interface implemented by package
// managers that produce OCI annotations while installing updates. Callers must
// continue to support package managers that do not implement this interface.
type PackageManagerMetadata interface {
	Annotations() map[string]string
}

// GetPackageManagerAnnotations returns a defensive copy of annotations exposed
// by manager. Package managers that do not implement PackageManagerMetadata
// simply return no annotations.
func GetPackageManagerAnnotations(manager PackageManager) map[string]string {
	metadata, ok := manager.(PackageManagerMetadata)
	if !ok {
		return nil
	}

	annotations := metadata.Annotations()
	if len(annotations) == 0 {
		return nil
	}

	result := make(map[string]string, len(annotations))
	for key, value := range annotations {
		result[key] = value
	}
	return result
}

func GetPackageManager(osType string, osVersion string, config *buildkit.Config, workingFolder string) (PackageManager, error) {
	return GetPackageManagerWithOptions(osType, osVersion, config, workingFolder, PackageManagerOptions{})
}

// GetPackageManagerWithOptions constructs a package manager with optional
// manager-specific settings while preserving the original constructor for
// existing callers.
func GetPackageManagerWithOptions(osType string, osVersion string, config *buildkit.Config, workingFolder string, managerOptions PackageManagerOptions) (PackageManager, error) {
	canonicalOSType := utils.CanonicalOSType(osType)
	switch canonicalOSType {
	case utils.OSTypeAlpine:
		return &apkManager{
			config:        config,
			workingFolder: workingFolder,
		}, nil
	case utils.OSTypeDebian, utils.OSTypeUbuntu:
		return &dpkgManager{
			config:        config,
			workingFolder: workingFolder,
			osVersion:     osVersion,
			osType:        canonicalOSType,
			chiselRelease: managerOptions.ChiselRelease,
		}, nil
	case utils.OSTypeCBLMariner, utils.OSTypeAzureLinux, utils.OSTypeCentOS, utils.OSTypeOracle, utils.OSTypeRedHat,
		utils.OSTypeRocky, utils.OSTypeFedora, utils.OSTypeAmazon, utils.OSTypeAlma, utils.OSTypeAlmaLinux:
		return &rpmManager{
			config:        config,
			workingFolder: workingFolder,
			osType:        canonicalOSType,
			osVersion:     osVersion,
		}, nil
	case utils.OSTypeSLES, utils.OSTypeOpenSUSELeap, utils.OSTypeOpenSUSETW:
		return &rpmManager{
			config:        config,
			workingFolder: workingFolder,
			osType:        canonicalOSType,
			osVersion:     osVersion,
		}, nil
	case utils.OSTypeArchLinux:
		return &pacmanManager{
			config:        config,
			workingFolder: workingFolder,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported osType %s specified", osType)
	}
}

// Utility functions for package manager implementations to share

// validOSPackageNamePattern matches valid OS package names across dpkg, rpm, apk, and pacman.
// Allows alphanumeric characters plus . + - : ~ _ (common in Debian epochs, RPM release tags, etc.).
const validOSPackageNamePattern = `^[a-zA-Z0-9][a-zA-Z0-9.+\-:~_]*$`

func isValidOSPackageName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i > 0 {
			switch c {
			case '.', '+', '-', ':', '~', '_':
				continue
			}
		}
		return false
	}
	return true
}

// ValidateOSPackageNames validates that all package names in the update list are safe
// for interpolation into shell commands. Returns an error if any name is invalid.
func ValidateOSPackageNames(updates unversioned.UpdatePackages) error {
	for _, u := range updates {
		if u.Name == "" {
			return fmt.Errorf("empty package name found in update list")
		}
		if len(u.Name) > 256 {
			return fmt.Errorf("package name too long (max 256 characters): %s", u.Name)
		}
		if !isValidOSPackageName(u.Name) {
			return fmt.Errorf("invalid OS package name %q: must match %s", u.Name, validOSPackageNamePattern)
		}
	}
	return nil
}

func splitManifestLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

type VersionComparer struct {
	IsValid  func(string) bool
	LessThan func(string, string) bool
}

// AppliedPackages returns the packages that manager last installed at the requested
// version. They can include packages that InstallUpdates also returns as errored,
// because another finding of the same package asked for an invalid version.
func AppliedPackages(manager PackageManager) []string {
	if recorder, ok := manager.(interface{ appliedPackages() []string }); ok {
		return recorder.appliedPackages()
	}
	return nil
}

// appliedRecord is embedded in package managers for AppliedPackages.
type appliedRecord struct{ names []string }

func (r *appliedRecord) appliedPackages() []string { return r.names }

// record notes the updates whose validation did not report them in errored.
func (r *appliedRecord) record(updates unversioned.UpdatePackages, errored []string) {
	r.names = nil
	for i := range updates {
		if !slices.Contains(errored, updates[i].Name) {
			r.names = append(r.names, updates[i].Name)
		}
	}
}

// rejectedUpdateNames returns the names of packages with any requested update
// whose fixed version cmp rejects, such as ones skipped under
// --ignore-errors. What was installed for such a package was not checked
// against that update, so it is reported as errored rather than as fixed,
// even when another update for the same package was applied. A finding without a
// fixed version requests nothing, so it rejects nothing.
func rejectedUpdateNames(requested unversioned.UpdatePackages, cmp VersionComparer) []string {
	var rejected []string
	seen := map[string]bool{}
	for _, update := range requested {
		if update.FixedVersion != "" && !cmp.IsValid(update.FixedVersion) && !seen[update.Name] {
			seen[update.Name] = true
			rejected = append(rejected, update.Name)
		}
	}
	return rejected
}

// suppliedImageState returns the image as it was supplied: the previously
// patched image when re-patching, otherwise the original. A run that applies
// no update returns it, so a re-patch never drops earlier updates.
func suppliedImageState(config *buildkit.Config) *llb.State {
	state := config.ImageState
	if config.PatchedConfigData != nil {
		state = config.PatchedImageState
	}
	return &state
}

// repatchMerge returns the original with the previous patch and the new one,
// the changes from before to after, applied as merged diffs, which keep the
// files they delete deleted. Copying them into scratch to squash them would
// drop those deletions; the caller squashes the whole re-patch into one layer
// instead.
func repatchMerge(config *buildkit.Config, before, after *llb.State) *llb.State {
	prevPatchDiff := llb.Diff(config.ImageState, config.PatchedImageState)
	newPatchDiff := llb.Diff(*before, *after)
	merged := llb.Merge([]llb.State{config.ImageState, prevPatchDiff, newPatchDiff})
	return &merged
}

// GetUniqueLatestUpdates returns the highest fixed version of each package.
// Findings without a fixed version are left out, since a report can list them next
// to findings of the same package that do have one.
func GetUniqueLatestUpdates(updates unversioned.UpdatePackages, cmp VersionComparer, ignoreErrors bool) (unversioned.UpdatePackages, error) {
	if len(updates) == 0 {
		// Return an empty slice (not nil) to indicate no OS updates.
		// This allows library-only patching flows to proceed without raising an error.
		return unversioned.UpdatePackages{}, nil
	}

	dict := make(map[string]string, len(updates))
	// The installed version a scanner reported is kept, so validation can tell
	// a package that was installed but is missing after the patch from one
	// whose presence was never known.
	installed := make(map[string]string, len(updates))
	var allErrors *multierror.Error
	for _, u := range updates {
		if u.FixedVersion == "" {
			continue
		}
		if cmp.IsValid(u.FixedVersion) {
			ver, ok := dict[u.Name]
			if !ok {
				dict[u.Name] = u.FixedVersion
			} else if cmp.LessThan(ver, u.FixedVersion) {
				dict[u.Name] = u.FixedVersion
			}
			if installed[u.Name] == "" {
				installed[u.Name] = u.InstalledVersion
			}
		} else {
			err := fmt.Errorf("invalid version %s found for package %s", u.FixedVersion, u.Name)
			log.Error(err)
			allErrors = multierror.Append(allErrors, err)
			continue
		}
	}
	if allErrors != nil && !ignoreErrors {
		return nil, allErrors.ErrorOrNil()
	}

	out := make(unversioned.UpdatePackages, 0, len(dict))
	for k, v := range dict {
		out = append(out, unversioned.UpdatePackage{Name: k, InstalledVersion: installed[k], FixedVersion: v})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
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

func GetValidatedUpdatesMap(updates unversioned.UpdatePackages, cmp VersionComparer, reader PackageInfoReader, stagingPath string) (UpdateMap, error) {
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

// tryImage attempts to create an llb.Image reference and call c.Solve() on it
// to confirm it exists. If it doesn't, it will return an error so we can fallback.
func tryImage(ctx context.Context, imageRef string, c client.Client, platform *ocispecs.Platform) (llb.State, error) {
	imageOpts := []llb.ImageOption{
		llb.ResolveModeDefault,
		llb.WithCustomName(fmt.Sprintf("Resolving image %s", imageRef)),
	}
	if platform != nil {
		imageOpts = append(imageOpts, llb.Platform(*platform))
	}
	st := llb.Image(
		imageRef,
		imageOpts...,
	)
	def, err := st.Marshal(ctx)
	if err != nil {
		return llb.State{}, err
	}

	// Evaluate the solve to see if BuildKit can actually resolve it
	_, err = c.Solve(ctx, client.SolveRequest{
		Definition: def.ToPB(),
		Evaluate:   true,
	})
	if err != nil {
		return llb.State{}, fmt.Errorf("failed to resolve %s: %w", imageRef, err)
	}
	return st, nil
}

// isMarkerMissingErr returns true only when a marker-file extraction failed
// during ReadFile (not during c.Solve). This guarantees the error text we
// inspect came from the file-read phase only and cannot contain shell command
// text from the preceding graph, so a path/basename match reliably identifies
// a missing marker rather than an unrelated "not found" in a command string.
func isMarkerMissingErr(err *buildkit.ReadFileErr, markerPath string) bool {
	if err == nil || !err.ReadFailed || markerPath == "" {
		return false
	}

	errString := strings.ToLower(err.Error())
	if !strings.Contains(errString, "no such file or directory") && !strings.Contains(errString, "not found") {
		return false
	}

	markerPath = strings.ToLower(markerPath)
	markerBase := strings.ToLower(filepath.Base(markerPath))

	return strings.Contains(errString, markerPath) || strings.Contains(errString, markerBase)
}

// requireUpdatesMarker returns ErrNoUpdatesFound only when state was built and
// does not contain marker, the file an update step writes when it finds
// updates. A step that failed returns its own error.
func requireUpdatesMarker(ctx context.Context, c client.Client, state *llb.State, marker string) error {
	_, err := buildkit.TryExtractFileFromState(ctx, c, state, marker)
	switch {
	case err == nil:
		return nil
	case isMarkerMissingErr(err, marker):
		return types.ErrNoUpdatesFound
	default:
		return err
	}
}

// ignoredFailureLog is where an update-all step records the output of a
// package manager that failed under --ignore-errors.
const ignoredFailureLog = "copa-ignored-failure.log"

// upgradeAll runs cmd, which upgrades every installed package, on before. A
// failure fails the build or, under ignoreErrors, is logged as a warning.
func upgradeAll(ctx context.Context, c client.Client, before *llb.State, cmd string, ignoreErrors bool) (llb.State, error) {
	opts := []llb.RunOption{
		llb.WithProxy(utils.GetProxy()),
		// A cached upgrade would miss updates published since.
		llb.IgnoreCache,
		llb.WithCustomName("Upgrading all packages"),
	}
	if !ignoreErrors {
		return before.Run(append(opts, buildkit.Sh(cmd))...).Root(), nil
	}

	// The log goes to a mount, so it never becomes part of the image.
	script := fmt.Sprintf(`status=0
output=$({ %s; } 2>&1) || status=$?
echo "$output"
if [ "$status" -ne 0 ]; then printf 'exit status %%s\n%%s\n' "$status" "$output" > %s; fi`,
		cmd, filepath.Join(resultsPath, ignoredFailureLog))
	run := before.Run(append(opts, buildkit.Sh(script))...)
	logs := run.AddMount(resultsPath, llb.Scratch())
	if err := warnIgnoredFailure(ctx, c, &logs, ignoredFailureLog); err != nil {
		return llb.State{}, err
	}
	return run.Root(), nil
}

// warnIgnoredFailure logs the package manager output that an update-all step
// recorded at path when --ignore-errors let its failure pass.
func warnIgnoredFailure(ctx context.Context, c client.Client, state *llb.State, path string) error {
	output, err := buildkit.TryExtractFileFromState(ctx, c, state, path)
	if err != nil {
		if isMarkerMissingErr(err, path) {
			return nil
		}
		return err
	}
	const maxLogged = 4096
	if len(output) > maxLogged {
		output = output[len(output)-maxLogged:]
	}
	log.Warnf("Updating packages failed and the error was ignored; the image may still contain outdated packages:\n%s", output)
	return nil
}

// absentPackage classifies a requested update that is missing from the
// post-patch results manifest. Two absences are not errors: a package the
// scanner never saw installed may simply have been removed during the
// upgrade, and a package already at or above the requested version needs no
// new archive, so the upgrade leaves it untouched. Any other absence means
// copa was asked to patch an installed package and cannot show that it did.
//
// withhold reports that the result gives no evidence the package was fixed,
// so it is listed as errored and no fixed statement is made for it, which
// also applies to a package that may have been removed. err additionally
// fails the patch unless errors are ignored.
func absentPackage(name, installedVersion, fixedVersion string, cmp VersionComparer) (withhold bool, err error) {
	if installedVersion == "" {
		log.Warnf("Package %s is not installed, may have been uninstalled during upgrade; it is not reported as fixed", name)
		return true, nil
	}

	if cmp.IsValid(installedVersion) && !cmp.LessThan(installedVersion, fixedVersion) {
		log.Infof("Validated unchanged package %s version %s meets requested version %s", name, installedVersion, fixedVersion)
		return false, nil
	}

	err = fmt.Errorf("installed package %s was not present in the patch result", name)
	log.Error(err)
	return true, err
}

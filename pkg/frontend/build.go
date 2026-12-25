package frontend

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/containerd/platforms"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/util/bklog"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"

	copabuildkit "github.com/project-copacetic/copacetic/pkg/buildkit"
	copachisel "github.com/project-copacetic/copacetic/pkg/chisel"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/langmgr"
	"github.com/project-copacetic/copacetic/pkg/pkgmgr"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const (
	jsonExt = ".json"
)

// resultMetadataClient decorates the next Solve result with image config and
// package-manager annotations, then restores the original frontend client. The
// frontend currently builds a state first and solves it in its caller, so this
// keeps metadata coupled to that immediately following solve without changing
// the public buildPatchedImage signature.
type resultMetadataClient struct {
	gwclient.Client
	owner    *Frontend
	metadata map[string][]byte
}

//nolint:gocritic // The gateway Client interface requires SolveRequest by value.
func (c *resultMetadataClient) Solve(ctx context.Context, request gwclient.SolveRequest) (*gwclient.Result, error) {
	defer func() {
		if c.owner != nil && c.owner.client == c {
			c.owner.client = c.Client
		}
	}()

	result, err := c.Client.Solve(ctx, request)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errors.New("frontend solve returned a nil result")
	}
	for key, value := range c.metadata {
		result.AddMeta(key, append([]byte(nil), value...))
	}
	return result, nil
}

func copyFrontendResultMetadata(destination, source *gwclient.Result) {
	if destination == nil || source == nil {
		return
	}
	for key, value := range source.Metadata {
		destination.AddMeta(key, append([]byte(nil), value...))
	}
}

func rejectTargetedNativeChiselState(ctx context.Context, client gwclient.Client, state *llb.State, platform *ocispecs.Platform) error {
	manifestExists, err := common.StateFileExists(ctx, client, state, platform, pkgmgr.NativeChiselManifestPath)
	if err != nil {
		return errors.Wrap(err, "failed to inspect target image for native Chisel metadata")
	}
	if manifestExists {
		return errors.New(pkgmgr.NativeChiselTargetedPatchError)
	}
	return nil
}

// frontendResultAnnotations combines annotations produced by a successful
// package-manager run with Chisel provenance already recorded on the supplied
// image config. The supplied values are fallback-only: preserving an existing
// provenance assertion on an idempotent export does not claim that a skipped or
// ignored update remediated anything new.
func frontendResultAnnotations(configData []byte, managerAnnotations map[string]string) (map[string]string, error) {
	chiselProvenanceAnnotationKeys := [...]string{
		pkgmgr.ChiselReleaseAnnotation,
		pkgmgr.ChiselVersionAnnotation,
	}
	annotations := make(map[string]string, len(managerAnnotations)+len(chiselProvenanceAnnotationKeys))
	for key, value := range managerAnnotations {
		annotations[key] = value
	}

	needsSuppliedProvenance := false
	for _, key := range chiselProvenanceAnnotationKeys {
		if annotations[key] == "" {
			needsSuppliedProvenance = true
			break
		}
	}
	if needsSuppliedProvenance {
		var image ocispecs.Image
		if err := json.Unmarshal(configData, &image); err != nil {
			return nil, fmt.Errorf("parse supplied image config for Chisel provenance: %w", err)
		}
		for _, key := range chiselProvenanceAnnotationKeys {
			if annotations[key] != "" {
				continue
			}
			if value := image.Config.Labels[key]; value != "" {
				annotations[key] = value
			}
		}
	}

	if len(annotations) == 0 {
		return nil, nil
	}
	return annotations, nil
}

func frontendResultMetadata(configData, patchedConfigData []byte, platform *ocispecs.Platform, managerAnnotations map[string]string, lineage *types.SourceLineage) (map[string][]byte, error) {
	baseConfig := configData
	if patchedConfigData != nil {
		merged, err := common.MergeImageRuntimeConfig(configData, patchedConfigData)
		if err != nil {
			return nil, err
		}
		configData = merged
	}

	// Replace the entire origin tuple after merging runtime config and manager
	// annotations so a missing optional name or an unverified origin cannot
	// retain stale values from the supplied image.
	configLabels := maps.Clone(managerAnnotations)
	for _, key := range []string{types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest} {
		delete(configLabels, key)
	}
	if configLabels == nil {
		configLabels = make(map[string]string)
	}
	maps.Copy(configLabels, lineage.Annotations())
	var err error
	configData, err = copabuildkit.RemoveImageConfigLabels(configData,
		types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest)
	if err != nil {
		return nil, err
	}
	resultAnnotations, err := frontendResultAnnotations(configData, configLabels)
	if err != nil {
		return nil, err
	}
	// Manager output and the validated origin are written into the config. Existing
	// Chisel labels are already present and are merely mirrored back to the
	// manifest metadata on no-op exports.
	configData, err = common.AddImageConfigLabels(configData, configLabels)
	if err != nil {
		return nil, err
	}
	// Record the layers the patch is built on so a re-patch can find them in
	// the output itself.
	configData, err = copabuildkit.WithOriginalChainID(configData, baseConfig)
	if err != nil {
		return nil, err
	}

	return exportMetadata(configData, platform, resultAnnotations), nil
}

// exportMetadata is the exporter metadata for an image config and its
// manifest annotations.
func exportMetadata(configData []byte, platform *ocispecs.Platform, annotations map[string]string) map[string][]byte {
	configKey := exptypes.ExporterImageConfigKey
	if platform != nil {
		configKey += "/" + platforms.Format(*platform)
	}
	metadata := map[string][]byte{
		configKey: configData,
	}
	for key, value := range annotations {
		metadata[exptypes.AnnotationManifestKey(platform, key)] = []byte(value)
	}
	return metadata
}

// ensureTempDir makes sure the directory returned by os.TempDir() exists
// before callers invoke os.MkdirTemp("", ...). Minimal frontend images must
// provide a writable temp base directory for report extraction.
func ensureTempDir() error {
	return os.MkdirAll(os.TempDir(), 0o1777)
}

// explicitNativeChiselOSInfo returns the Ubuntu OS metadata needed to select
// the DPKG manager when a native Chisel image has no /etc/os-release. It only
// bypasses normal OS detection when both an explicit release override and a
// native Chisel manifest are present.
func explicitNativeChiselOSInfo(
	ctx context.Context,
	client gwclient.Client,
	state *llb.State,
	platform *ocispecs.Platform,
	override string,
) (*common.OSInfo, error) {
	if override == "" {
		return nil, nil
	}

	manifestExists, err := common.StateFileExists(ctx, client, state, platform, pkgmgr.NativeChiselManifestPath)
	if err != nil {
		return nil, errors.Wrap(err, "failed to inspect target image for native Chisel metadata")
	}
	if !manifestExists {
		return nil, nil
	}

	release, err := copachisel.ParseRelease(override)
	if err != nil {
		return nil, errors.Wrap(err, "invalid Chisel release override")
	}

	version := ""
	if release.Kind == copachisel.ReleaseNamed {
		version = strings.TrimPrefix(release.Location, "ubuntu-")
	}
	return &common.OSInfo{Type: utils.OSTypeUbuntu, Version: version}, nil
}

// BuildPatchedImage builds a patched image using the Copa patching logic.
// This reuses the same components as the CLI to ensure consistency.
func (f *Frontend) buildPatchedImage(ctx context.Context, opts *types.Options, platform *ocispecs.Platform) (llb.State, error) {
	var inspectionState *llb.State
	if opts.Report != "" || opts.ChiselRelease != "" {
		imageOptions := []llb.ImageOption{
			llb.ResolveModePreferLocal,
			llb.WithMetaResolver(f.client),
		}
		if platform != nil {
			imageOptions = append(imageOptions, llb.Platform(*platform))
		}
		state := llb.Image(opts.Image, imageOptions...)
		inspectionState = &state
	}

	// Native Chisel manifests cannot be patched from a scanner report. Perform
	// this check before OS/package-manager setup so community images without
	// /etc/os-release return the targeted-patching error instead of an OS
	// detection error. This preflight is intentionally outside ignore-errors.
	if opts.Report != "" {
		if err := rejectTargetedNativeChiselState(ctx, f.client, inspectionState, platform); err != nil {
			return llb.State{}, err
		}
	}

	// Parse the vulnerability report if provided
	var um *unversioned.UpdateManifest
	if opts.Report != "" {
		bklog.G(ctx).WithField("component", "copa-frontend").
			WithField("reportPath", opts.Report).
			Info("About to parse vulnerability report")

		var err error
		um, err = report.TryParseScanReport(opts.Report, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
		if err != nil {
			return llb.State{}, errors.Wrapf(err, "failed to parse vulnerability report from path: %s", opts.Report)
		}
		if common.ReportExaminedNothing(um, opts.PkgTypes) {
			if !opts.IgnoreError {
				return llb.State{}, errors.New(common.NoOSResults)
			}
			warnUser(ctx, f.client, "check report", "The image is not patched: "+common.NoOSResults)
		}
	}

	var osInfo *common.OSInfo
	if opts.ChiselRelease != "" {
		var err error
		osInfo, err = explicitNativeChiselOSInfo(ctx, f.client, inspectionState, platform, opts.ChiselRelease)
		if err != nil {
			return llb.State{}, err
		}
	}

	var config *copabuildkit.Config
	var pm pkgmgr.PackageManager
	var err error
	if um != nil && !unversioned.HasFixes(um.OSUpdates) {
		// Like the CLI, library updates need no OS package manager, so the image
		// may have no /etc/os-release.
		config, err = copabuildkit.InitializeBuildkitConfig(ctx, f.client, opts.Image, platform)
	} else {
		// Create package manager instance. A nil osInfo preserves normal target OS
		// detection for non-native images and native images without an override.
		config, pm, err = common.SetupBuildkitConfigAndManagerWithOptions(ctx, f.client, opts.Image, platform, "", osInfo, pkgmgr.PackageManagerOptions{
			ChiselRelease: opts.ChiselRelease,
		})
	}
	if err != nil {
		return llb.State{}, errors.Wrap(err, "failed to set up buildkit config and package manager")
	}
	if err := verifySuppliedPlatform(ctx, f.client, config, platform, opts.Image); err != nil {
		return llb.State{}, err
	}

	if um != nil {
		targetPlatform := platform
		if targetPlatform == nil && strings.TrimSpace(um.Metadata.Config.Arch) != "" {
			resolvedPlatform, err := currentFrontendImageState(config).GetPlatform(ctx)
			if err != nil {
				return llb.State{}, errors.Wrap(err, "failed to resolve target platform for report validation")
			}
			targetPlatform = resolvedPlatform
		}
		if err := validateFrontendReportPlatform(um, targetPlatform); err != nil {
			return llb.State{}, err
		}
	}

	patchedState, updatesInstalled, err := installFrontendUpdates(ctx, config, pm, um, opts.ToolchainPatchLevel, opts.Image, opts.IgnoreError)
	if err != nil {
		return llb.State{}, err
	}

	var managerAnnotations map[string]string
	if updatesInstalled {
		managerAnnotations = pkgmgr.GetPackageManagerAnnotations(pm)
	}
	metadata, err := frontendResultMetadata(config.ConfigData, config.PatchedConfigData, platform, managerAnnotations, config.SourceLineage)
	if err != nil {
		return llb.State{}, errors.Wrap(err, "failed to prepare frontend image metadata")
	}
	f.client = &resultMetadataClient{
		Client:   f.client,
		owner:    f,
		metadata: metadata,
	}

	return patchedState, nil
}

// keepSuppliedImage returns the image as supplied for platform, including any
// earlier patch, and exports its config as it was, with the Chisel provenance
// it records mirrored to the manifest as on any export. Nothing is patched, so
// no origin the image records is looked up and no patch metadata is added.
// The image must be for platform: a single-platform image resolves whatever
// platform is requested.
func (f *Frontend) keepSuppliedImage(ctx context.Context, opts *types.Options, platform *ocispecs.Platform) (llb.State, error) {
	config, err := copabuildkit.ReadSuppliedImage(ctx, f.client, opts.Image, platform)
	if err != nil {
		return llb.State{}, errors.Wrap(err, "failed to read image to keep as supplied")
	}
	if err := verifySuppliedPlatform(ctx, f.client, config, platform, opts.Image); err != nil {
		return llb.State{}, err
	}
	annotations, err := frontendResultAnnotations(config.ConfigData, nil)
	if err != nil {
		return llb.State{}, errors.Wrap(err, "failed to prepare frontend image metadata")
	}
	f.client = &resultMetadataClient{
		Client:   f.client,
		owner:    f,
		metadata: exportMetadata(config.ConfigData, platform, annotations),
	}
	return config.ImageState, nil
}

// readFrontendImageRoot reads an image's index through the gateway. Tests
// replace it.
var readFrontendImageRoot = copabuildkit.ReadImageRootWithClient

// verifySuppliedPlatform checks that the supplied image is for platform. A
// single-platform image resolves whatever platform is requested, and so can
// an index through BuildKit's compatible-platform matching, and the result
// would otherwise be exported under the requested platform.
func verifySuppliedPlatform(ctx context.Context, client gwclient.Client, config *copabuildkit.Config, platform *ocispecs.Platform, image string) error {
	if platform == nil {
		return nil
	}
	supplied := config.ConfigData
	if config.PatchedConfigData != nil {
		supplied = config.PatchedConfigData
	}
	var declared ocispecs.Platform
	if err := json.Unmarshal(supplied, &declared); err != nil {
		return errors.Wrap(err, "failed to parse image config")
	}
	if declared.OS == "" || declared.Architecture == "" {
		return nil
	}
	want, got := platforms.Normalize(*platform), platforms.Normalize(declared)
	mismatch := errors.Errorf("image %s has no %s image; it is %s", image, platforms.Format(want), platforms.Format(got))
	if want.OS != got.OS || want.Architecture != got.Architecture {
		return mismatch
	}
	// byConfig is the verdict when the normalized variants decide.
	var byConfig error
	if want.Variant != got.Variant {
		byConfig = mismatch
	}
	if declared.Variant != "" || want.Variant == "" {
		return byConfig
	}
	// The config omits the variant requested, so its normalized default
	// cannot tell a v6 image matched for a v7 request from a v7 image. A
	// manifest descriptor for exactly that platform in the image's index can;
	// a nested index is matched again by BuildKit, so it cannot. A single
	// manifest is the image whatever the platform, and keeps the default.
	unverifiable := func(reason string) error {
		return errors.Errorf("cannot verify that image %s is %s: its config names no variant and %s", image, platforms.Format(want), reason)
	}
	if config.SuppliedImage == "" {
		return unverifiable("it has no digest")
	}
	index, err := readFrontendImageRoot(ctx, client, config.SuppliedImage, platform)
	switch {
	case errors.Is(err, copabuildkit.ErrImageRootUnavailable):
		return unverifiable("this BuildKit cannot read its manifest")
	case err != nil:
		return errors.Wrapf(err, "failed to verify the platform of image %s", image)
	case index == nil:
		return byConfig
	}
	descriptor, err := (&copabuildkit.ImageSource{Index: index}).PlatformDescriptor(platform)
	switch {
	case err != nil || descriptor.Platform == nil || platforms.Normalize(*descriptor.Platform).Variant != want.Variant:
		return mismatch
	case !v1types.MediaType(descriptor.MediaType).IsImage():
		return unverifiable("its index names a nested index for that platform")
	}
	return nil
}

func currentFrontendImageState(config *copabuildkit.Config) llb.State {
	if config.PatchedConfigData != nil {
		return config.PatchedImageState
	}
	return config.ImageState
}

func validateFrontendReportPlatforms(reportPath string, targetPlatforms []string) error {
	if reportPath == "" || len(targetPlatforms) <= 1 {
		return nil
	}
	reportInfo, err := os.Stat(reportPath)
	if err != nil {
		return fmt.Errorf("stat vulnerability report %q: %w", reportPath, err)
	}
	if reportInfo.IsDir() {
		return nil
	}
	return fmt.Errorf(
		"a single report file can target only one platform; got %d: %s",
		len(targetPlatforms),
		strings.Join(targetPlatforms, ", "),
	)
}

func validateFrontendReportPlatform(updates *unversioned.UpdateManifest, targetPlatform *ocispecs.Platform) error {
	if updates == nil {
		return nil
	}
	if os := updates.ForeignOS(); os != "" {
		return fmt.Errorf("the scan report describes a %s image, and only Linux images can be patched", os)
	}
	reportArchitecture := strings.TrimSpace(updates.Metadata.Config.Arch)
	if reportArchitecture == "" {
		return nil
	}
	if targetPlatform == nil {
		return errors.New("cannot validate scan report platform without a target platform")
	}

	target := platforms.Normalize(*targetPlatform)
	if target.OS == "" {
		target.OS = osLinux
	}
	reportPlatform := platforms.Normalize(ocispecs.Platform{
		OS:           target.OS,
		Architecture: reportArchitecture,
		Variant:      strings.TrimSpace(updates.Metadata.Config.Variant),
	})
	if reportPlatform.Architecture != target.Architecture || reportPlatform.Variant != target.Variant {
		return fmt.Errorf(
			"scan report platform %s does not match target platform %s; generate the report for the selected platform or choose a matching platform option",
			platforms.Format(reportPlatform),
			platforms.Format(target),
		)
	}
	return nil
}

// installFrontendUpdates applies OS updates, then library updates, and reports
// whether the OS package manager produced a new state. Empty scanner reports
// retain their existing fast path, while the no-update sentinel is a successful
// idempotent result that returns the image the caller actually supplied (which
// may itself be a previously patched image).
func installFrontendUpdates(
	ctx context.Context,
	config *copabuildkit.Config,
	pm pkgmgr.PackageManager,
	manifest *unversioned.UpdateManifest,
	toolchainPatchLevel, image string,
	ignoreErrors bool,
) (llb.State, bool, error) {
	if manifest != nil && !manifest.HasFixes() {
		bklog.G(ctx).WithField("component", "copa-frontend").Info("No packages to update, returning current image")
		return currentFrontendImageState(config), false, nil
	}

	state := currentFrontendImageState(config)
	osUpdated := false
	installed := &common.InstallResult{}
	// Like the CLI, a report with only library updates skips the OS package manager.
	if manifest == nil || unversioned.HasFixes(manifest.OSUpdates) {
		patchedState, errPkgs, err := pm.InstallUpdates(ctx, manifest, ignoreErrors)
		switch {
		case errors.Is(err, types.ErrNoUpdatesFound):
			bklog.G(ctx).WithField("component", "copa-frontend").Info("No package updates found, returning current image")
		case err != nil && ignoreErrors:
			bklog.G(ctx).WithError(err).WithField("component", "copa-frontend").Warn("Failed to install updates (ignored)")
		case err != nil:
			return llb.State{}, false, errors.Wrap(err, "failed to install package updates")
		default:
			// Managers return the image unchanged when every update was
			// rejected and errors are ignored.
			osUpdated = patchedState.Output() != state.Output()
			state = *patchedState
		}
		installed.OSErrored, installed.OSApplied = errPkgs, pkgmgr.AppliedPackages(pm)
		if err != nil && manifest != nil && !errors.Is(err, types.ErrNoUpdatesFound) {
			// A failed installation need not say which packages it concerns.
			installed.OSApplied = nil
			for i := range manifest.OSUpdates {
				installed.OSErrored = append(installed.OSErrored, manifest.OSUpdates[i].Name)
			}
		}
	}

	// Library updates go on top of the OS updates, in the same order as pkg/patch/core.go. The empty
	// working folder and Go VCS URL are the CLI's defaults; the frontend has no options for them.
	for _, manager := range langmgr.GetLanguageManagers(config, "", manifest, toolchainPatchLevel, "", image) {
		newState, errPkgs, err := manager.InstallUpdates(ctx, &state, manifest, ignoreErrors)
		outcomes, handledTypes := langmgr.TargetOutcomesFromManager(manager)
		installed.LangErrored = append(installed.LangErrored, errPkgs...)
		installed.Outcomes = append(installed.Outcomes, outcomes...)
		installed.OutcomePackageTypes = append(installed.OutcomePackageTypes, handledTypes...)
		if len(outcomes) > 0 {
			var verified, failed, skipped int
			for _, o := range outcomes {
				switch o.Status {
				case unversioned.TargetStatusVerified:
					verified++
				case unversioned.TargetStatusFailed:
					failed++
				case unversioned.TargetStatusSkipped:
					skipped++
				}
			}
			bklog.G(ctx).WithField("component", "copa-frontend").
				WithField("verified", verified).
				WithField("failed", failed).
				WithField("skipped", skipped).
				Info("Recorded language manager target outcomes")
		}
		if err != nil {
			if !ignoreErrors {
				return llb.State{}, false, errors.Wrap(err, "failed to install library updates")
			}
			bklog.G(ctx).WithError(err).WithField("component", "copa-frontend").
				WithField("failedPackages", errPkgs).
				Warn("Failed to install library updates (ignored); discarding candidate state")
			// Discard the failed manager's candidate state and continue from the last verified state.
			continue
		}
		if len(errPkgs) > 0 {
			bklog.G(ctx).WithField("component", "copa-frontend").
				WithField("failedPackages", errPkgs).
				Warn("Some library packages could not be verified")
		}
		if newState != nil {
			state = *newState
		}
	}

	if err := installed.CheckApplied(manifest); err != nil {
		if !ignoreErrors {
			return llb.State{}, false, err
		}
		warnUser(ctx, config.Client, "check result", "The image is not patched: "+err.Error())
		return currentFrontendImageState(config), false, nil
	}

	// A re-patch keeps the original's layers and one layer with every patch.
	squashed, err := copabuildkit.SafeSquashRepatch(ctx, config.Client, config, &state)
	if err != nil {
		return llb.State{}, false, err
	}
	return squashed, osUpdated, nil
}

// extractReportFromContext extracts a report file or directory from the BuildKit context.
// It automatically detects whether the report path is a file or directory and extracts accordingly.
// Returns the path to the extracted temp file/directory.
//
// To avoid gRPC message size limits (16MB), this function reads files in chunks when needed.
func extractReportFromContext(ctx context.Context, client gwclient.Client, reportPath string) (string, error) {
	if reportPath == "" {
		return "", nil
	}

	bklog.G(ctx).WithField("component", "copa-frontend").
		WithField("reportPath", reportPath).
		Info("Extracting report from context")

	// Create the local state to access the report context
	localState := llb.Local("report",
		llb.SharedKeyHint("local"),
		llb.WithCustomName("Loading vulnerability report"),
		llb.FollowPaths([]string{"."}),
	)

	def, err := localState.Marshal(ctx)
	if err != nil {
		return "", errors.Wrap(err, "failed to marshal local state")
	}

	res, err := client.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB()})
	if err != nil {
		return "", errors.Wrap(err, "failed to solve local state")
	}

	ref, err := res.SingleRef()
	if err != nil {
		return "", errors.Wrap(err, "failed to get single ref for local state")
	}

	// Check if this is a file or directory
	stat, statErr := ref.StatFile(ctx, gwclient.StatRequest{Path: reportPath})
	if statErr != nil {
		return "", errors.Wrapf(statErr, "failed to stat report path: %s", reportPath)
	}

	// Handle directory case
	if stat.IsDir() {
		return extractReportDirectory(ctx, ref, reportPath)
	}

	// Handle single file case - read in chunks if needed to avoid gRPC limits
	return extractReportFile(ctx, ref, reportPath, stat.Size)
}

// extractReportFile extracts a single report file, reading in chunks if it's larger than 8MB.
func extractReportFile(ctx context.Context, ref gwclient.Reference, reportPath string, fileSize int64) (string, error) {
	const chunkSize = 8 * 1024 * 1024 // 8MB chunks to stay well under 16MB gRPC limit

	if err := ensureTempDir(); err != nil {
		return "", errors.Wrap(err, "failed to ensure temp dir exists")
	}

	tmpDir, err := os.MkdirTemp("", "copa-frontend-report-")
	if err != nil {
		return "", errors.Wrap(err, "failed to create temp dir for report file")
	}

	filename := filepath.Base(reportPath)
	if filename == "" || filename == "." || filename == "/" {
		filename = "report" + jsonExt
	}
	tmpFile := filepath.Join(tmpDir, filename)

	// If file is small enough, read in one go
	if fileSize < chunkSize {
		data, err := ref.ReadFile(ctx, gwclient.ReadRequest{Filename: reportPath})
		if err != nil {
			os.RemoveAll(tmpDir)
			return "", errors.Wrapf(err, "failed to read report file: %s", reportPath)
		}

		if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
			os.RemoveAll(tmpDir)
			return "", errors.Wrap(err, "failed to write report to temp file")
		}

		bklog.G(ctx).WithField("component", "copa-frontend").
			WithField("tempFile", tmpFile).
			WithField("size", fileSize).
			Debug("Extracted report file from context")

		return tmpFile, nil
	}

	// File is large - read in chunks
	bklog.G(ctx).WithField("component", "copa-frontend").
		WithField("size", fileSize).
		Info("Reading large report file in chunks")

	f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.RemoveAll(tmpDir)
		return "", errors.Wrap(err, "failed to create temp file")
	}
	defer f.Close()

	var offset int64
	for offset < fileSize {
		length := chunkSize
		if offset+int64(length) > fileSize {
			length = int(fileSize - offset)
		}

		chunk, err := ref.ReadFile(ctx, gwclient.ReadRequest{
			Filename: reportPath,
			Range: &gwclient.FileRange{
				Offset: int(offset),
				Length: length,
			},
		})
		if err != nil {
			os.RemoveAll(tmpDir)
			return "", errors.Wrapf(err, "failed to read chunk at offset %d", offset)
		}

		if _, err := f.Write(chunk); err != nil {
			os.RemoveAll(tmpDir)
			return "", errors.Wrap(err, "failed to write chunk to temp file")
		}

		offset += int64(len(chunk))
	}

	bklog.G(ctx).WithField("component", "copa-frontend").
		WithField("tempFile", tmpFile).
		WithField("size", fileSize).
		WithField("chunks", (fileSize+chunkSize-1)/chunkSize).
		Debug("Extracted large report file in chunks")

	return tmpFile, nil
}

// extractReportDirectory extracts all JSON files from a report directory.
func extractReportDirectory(ctx context.Context, ref gwclient.Reference, reportPath string) (string, error) {
	entries, err := ref.ReadDir(ctx, gwclient.ReadDirRequest{
		Path:           reportPath,
		IncludePattern: "*" + jsonExt,
	})
	if err != nil {
		return "", errors.Wrapf(err, "failed to read report directory: %s", reportPath)
	}

	if len(entries) == 0 {
		return "", errors.Errorf("no JSON files found in report directory: %s", reportPath)
	}

	if err := ensureTempDir(); err != nil {
		return "", errors.Wrap(err, "failed to ensure temp dir exists")
	}

	tmpDir, err := os.MkdirTemp("", "copa-frontend-reports-")
	if err != nil {
		return "", errors.Wrap(err, "failed to create temp dir for report directory")
	}

	// Extract each JSON file
	for _, entry := range entries {
		if strings.HasSuffix(entry.GetPath(), jsonExt) {
			entryPath := filepath.Join(reportPath, filepath.Base(entry.GetPath()))

			// Read file (with chunking support for large files)
			// A report that is present but cannot be read must not look absent,
			// which would keep its platform unpatched.
			extractedFile, err := extractReportFile(ctx, ref, entryPath, entry.Size)
			if err != nil {
				os.RemoveAll(tmpDir)
				return "", errors.Wrapf(err, "failed to extract report file %s from directory", entryPath)
			}

			// Move to the reports directory
			destPath := filepath.Join(tmpDir, filepath.Base(entry.GetPath()))
			if err := os.Rename(extractedFile, destPath); err != nil {
				// If rename fails, try copy
				data, readErr := os.ReadFile(extractedFile)
				if readErr == nil {
					readErr = os.WriteFile(destPath, data, 0o600)
				}
				os.RemoveAll(filepath.Dir(extractedFile))
				if readErr != nil {
					os.RemoveAll(tmpDir)
					return "", errors.Wrapf(readErr, "failed to store report file %s", entryPath)
				}
			}
		}
	}

	bklog.G(ctx).WithField("component", "copa-frontend").
		WithField("tempDir", tmpDir).
		WithField("fileCount", len(entries)).
		Debug("Extracted report directory from context")

	return tmpDir, nil
}

const (
	chiselReleaseContextName       = "chisel-release"
	chiselReleaseExtractionDirName = "release"
	maxFrontendReleaseBytes        = 64 << 20
	maxFrontendReleaseFiles        = 10000
)

// extractChiselReleaseFromContext copies a local Chisel release directory from
// the dedicated BuildKit context into the frontend's temporary filesystem.
func extractChiselReleaseFromContext(ctx context.Context, client gwclient.Client, releasePath string) (string, error) {
	if releasePath == "" || filepath.IsAbs(releasePath) {
		return "", fmt.Errorf("local Chisel release path must be relative to the %q BuildKit context", chiselReleaseContextName)
	}
	cleaned := filepath.ToSlash(filepath.Clean(releasePath))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("local Chisel release path %q escapes its BuildKit context", releasePath)
	}

	localState := llb.Local(chiselReleaseContextName,
		llb.SharedKeyHint(chiselReleaseContextName),
		llb.WithCustomName("Loading local Chisel release"),
		llb.FollowPaths([]string{"."}),
	)
	definition, err := localState.Marshal(ctx)
	if err != nil {
		return "", errors.Wrap(err, "failed to marshal Chisel release context")
	}
	result, err := client.Solve(ctx, gwclient.SolveRequest{Definition: definition.ToPB()})
	if err != nil {
		return "", errors.Wrap(err, "failed to solve Chisel release context")
	}
	reference, err := result.SingleRef()
	if err != nil {
		return "", errors.Wrap(err, "failed to get Chisel release context reference")
	}
	stat, err := reference.StatFile(ctx, gwclient.StatRequest{Path: cleaned})
	if err != nil {
		return "", errors.Wrapf(err, "failed to stat Chisel release directory %s", releasePath)
	}
	if !stat.IsDir() {
		return "", fmt.Errorf("local Chisel release path %q is not a directory", releasePath)
	}

	if err := ensureTempDir(); err != nil {
		return "", errors.Wrap(err, "failed to ensure temp dir exists")
	}
	tempDir, err := os.MkdirTemp("", "copa-frontend-chisel-release-")
	if err != nil {
		return "", errors.Wrap(err, "failed to create Chisel release temp directory")
	}
	releaseDir := filepath.Join(tempDir, chiselReleaseExtractionDirName)
	if err := os.Mkdir(releaseDir, 0o700); err != nil {
		os.RemoveAll(tempDir)
		return "", errors.Wrap(err, "failed to create extracted Chisel release directory")
	}
	fileCount := 0
	var totalBytes int64
	if err := extractFrontendContextDirectory(ctx, reference, cleaned, releaseDir, &fileCount, &totalBytes); err != nil {
		os.RemoveAll(tempDir)
		return "", err
	}
	return releaseDir, nil
}

func extractFrontendContextDirectory(ctx context.Context, reference gwclient.Reference, sourcePath, destinationPath string, fileCount *int, totalBytes *int64) error {
	if err := extractFrontendContextDirectoryWithinRoot(ctx, reference, sourcePath, destinationPath, destinationPath, fileCount, totalBytes); err != nil {
		return err
	}
	return validateExtractedChiselReleaseSymlinks(destinationPath)
}

func validateExtractedChiselReleaseSymlinks(rootPath string) error {
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return errors.Wrap(err, "failed to open extracted Chisel release root")
	}
	defer root.Close()

	return fs.WalkDir(root.FS(), ".", func(relative string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relative == "." || entry.Type()&os.ModeSymlink == 0 {
			return nil
		}
		// os.Root resolves the complete symlink chain and rejects traversal out
		// of the extracted directory, including escapes hidden behind another
		// in-tree symlink. Dangling links and cycles are rejected as well.
		if _, err := root.Stat(filepath.FromSlash(relative)); err != nil {
			return fmt.Errorf("local Chisel release symlink %q does not resolve safely within the release directory: %w", relative, err)
		}
		return nil
	})
}

func extractFrontendContextDirectoryWithinRoot(
	ctx context.Context,
	reference gwclient.Reference,
	sourcePath,
	destinationPath,
	destinationRoot string,
	fileCount *int,
	totalBytes *int64,
) error {
	entries, err := reference.ReadDir(ctx, gwclient.ReadDirRequest{Path: sourcePath})
	if err != nil {
		return errors.Wrapf(err, "failed to read Chisel release directory %s", sourcePath)
	}
	for _, entry := range entries {
		name := filepath.Base(entry.GetPath())
		if name == "." || name == ".." || name == "" {
			return fmt.Errorf("invalid entry %q in Chisel release context", entry.GetPath())
		}
		if name == ".git" {
			continue
		}
		*fileCount++
		if *fileCount > maxFrontendReleaseFiles {
			return fmt.Errorf("local Chisel release contains more than %d entries", maxFrontendReleaseFiles)
		}
		sourceEntry := filepath.Join(sourcePath, name)
		destinationEntry := filepath.Join(destinationPath, name)
		mode := os.FileMode(entry.Mode)
		switch {
		case mode.IsDir():
			if err := os.Mkdir(destinationEntry, mode.Perm()); err != nil {
				return errors.Wrapf(err, "failed to create local Chisel release directory %s", name)
			}
			if err := extractFrontendContextDirectoryWithinRoot(ctx, reference, sourceEntry, destinationEntry, destinationRoot, fileCount, totalBytes); err != nil {
				return err
			}
		case mode.IsRegular():
			if entry.Size < 0 || entry.Size > maxFrontendReleaseBytes || *totalBytes+entry.Size > maxFrontendReleaseBytes {
				return fmt.Errorf("local Chisel release exceeds the %d MiB size limit", maxFrontendReleaseBytes>>20)
			}
			remainingBytes := maxFrontendReleaseBytes - *totalBytes
			data, err := copabuildkit.ReadFileWithLimit(ctx, reference, sourceEntry, remainingBytes)
			if err != nil {
				return errors.Wrapf(err, "failed to read local Chisel release file %s", sourceEntry)
			}
			*totalBytes += int64(len(data))
			if err := os.WriteFile(destinationEntry, data, mode.Perm()); err != nil {
				return errors.Wrapf(err, "failed to write local Chisel release file %s", name)
			}
		case mode&os.ModeSymlink != 0:
			target := entry.Linkname
			if target == "" {
				return fmt.Errorf("local Chisel release symlink %q has an empty target", sourceEntry)
			}
			if path.IsAbs(target) {
				return fmt.Errorf("local Chisel release symlink %q has an absolute target", sourceEntry)
			}
			resolvedTarget := filepath.Clean(filepath.Join(filepath.Dir(destinationEntry), filepath.FromSlash(path.Clean(target))))
			relativeTarget, err := filepath.Rel(destinationRoot, resolvedTarget)
			if err != nil || relativeTarget == ".." || strings.HasPrefix(relativeTarget, ".."+string(filepath.Separator)) || filepath.IsAbs(relativeTarget) {
				return fmt.Errorf("local Chisel release symlink %q escapes the release directory", sourceEntry)
			}
			if err := os.Symlink(target, destinationEntry); err != nil {
				return errors.Wrapf(err, "failed to create local Chisel release symlink %s", name)
			}
		default:
			return fmt.Errorf("local Chisel release contains unsupported non-regular entry %q", sourceEntry)
		}
	}
	return nil
}

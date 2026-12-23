package patch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/imageloader"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
	"github.com/project-copacetic/copacetic/pkg/pkgmgr"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/project-copacetic/copacetic/pkg/vex"
)

const (
	copaProduct = "copa"
	defaultTag  = "latest"
	LINUX       = "linux"
)

var (
	errNativeChiselTargetedPatch = errors.New(pkgmgr.NativeChiselTargetedPatchError)
	localSourceIndex             = utils.LocalImageIndex
	localStoreKeepsManifests     = utils.LocalImageStoreKeepsManifests
)

type buildkitBuildClient interface {
	Build(context.Context, client.SolveOpt, string, gwclient.BuildFunc, chan *client.SolveStatus) (*client.SolveResponse, error)
}

// removeIfNotDebug removes working folder unless debug mode is enabled.
func removeIfNotDebug(workingFolder string) {
	if log.GetLevel() >= log.DebugLevel {
		// Keep the intermediate outputs for outputs solved to working folder if debugging
		log.Warnf("--debug specified, working folder at %s needs to be manually cleaned up", workingFolder)
	} else {
		os.RemoveAll(workingFolder)
	}
}

// patchSingleArchImage patches a single architecture image.
// If sharedProgressCh is non-nil, progress is forwarded to it with platform prefix instead of displaying locally.
func patchSingleArchImage(
	ctx context.Context,
	opts *types.Options,
	//nolint:gocritic
	targetPlatform types.PatchPlatform,
	multiPlatform bool,
	sharedProgressCh chan<- *client.SolveStatus,
) (*types.PatchResult, error) {
	return patchSingleArchImageWithUpdates(ctx, opts, targetPlatform, multiPlatform, sharedProgressCh, nil)
}

func patchSingleArchImageWithSource(
	ctx context.Context,
	opts *types.Options,
	//nolint:gocritic
	targetPlatform types.PatchPlatform,
	multiPlatform bool,
	sharedProgressCh chan<- *client.SolveStatus,
	sourceImage string,
	sourceDescriptor *ispec.Descriptor,
) (*types.PatchResult, error) {
	annotations, err := captureSourceAnnotations(ctx, opts.Image, sourceImage, sourceDescriptor, &targetPlatform.Platform)
	if err != nil {
		return nil, err
	}
	return patchSingleArchImageWithSourceAndUpdates(ctx, opts, targetPlatform, multiPlatform, sharedProgressCh, nil, sourceImage, "", annotations, "")
}

func patchSingleArchImageWithUpdates(
	ctx context.Context,
	opts *types.Options,
	//nolint:gocritic
	targetPlatform types.PatchPlatform,
	multiPlatform bool,
	sharedProgressCh chan<- *client.SolveStatus,
	updates *unversioned.UpdateManifest,
) (*types.PatchResult, error) {
	return patchSingleArchImageWithSourceAndUpdates(ctx, opts, targetPlatform, multiPlatform, sharedProgressCh, updates, "", "", nil, "")
}

func patchSingleArchImageWithSourceAndUpdates(
	ctx context.Context,
	opts *types.Options,
	//nolint:gocritic
	targetPlatform types.PatchPlatform,
	multiPlatform bool,
	sharedProgressCh chan<- *client.SolveStatus,
	updates *unversioned.UpdateManifest,
	sourceImage string,
	baseImageLocator string,
	sourceAnnotations map[string]string,
	capturedRoot digest.Digest,
) (*types.PatchResult, error) {
	// Extract options
	image := opts.Image
	reportFile := opts.Report
	workingFolder := opts.WorkingFolder
	format := opts.Format
	output := opts.Output
	loader := opts.Loader
	ignoreError := opts.IgnoreError
	push := opts.Push
	bkOpts := buildkit.Opts{
		Addr:       opts.BkAddr,
		CACertPath: opts.BkCACertPath,
		CertPath:   opts.BkCertPath,
		KeyPath:    opts.BkKeyPath,
	}
	toolchainPatchLevel := opts.ToolchainPatchLevel
	goVCSURL := opts.GoVCSURL
	chiselRelease := opts.ChiselRelease

	if reportFile == "" && output != "" {
		log.Warn("No vulnerability report was provided, so no VEX output will be generated.")
	}

	// Resolve the source and final patched names. OCI layout input may have
	// no usable source name, in which case imageName is nil and --tag names
	// the output.
	imageName, patchImage, patchedTag, err := resolvePatchNames(opts)
	if err != nil {
		return nil, err
	}
	if opts.OCISource != nil && sourceImage != "" {
		return nil, errors.New("OCI layout input cannot be read through a captured registry or daemon source")
	}

	// Use the captured child for every source lookup, including no-update
	// exits, while retaining the supplied locator for output naming.
	sourceRef := imageName
	sourceLookup := image
	var capturedDigest digest.Digest
	if sourceImage != "" {
		sourceRef, err = reference.ParseNormalizedNamed(sourceImage)
		if err != nil {
			return nil, fmt.Errorf("failed to parse immutable platform source %q: %w", sourceImage, err)
		}
		digested, ok := sourceRef.(reference.Digested)
		if !ok || digested.Digest().Validate() != nil {
			return nil, fmt.Errorf("captured platform source %q is not an immutable digest reference", sourceImage)
		}
		capturedDigest = digested.Digest()
		sourceLookup = sourceRef.String()
	}

	// Content reads use the captured digest, but BaseImage keeps the locator the
	// user supplied, which older Copa versions resolve to re-patch.
	if baseImageLocator == "" && imageName != nil {
		baseImageLocator = imageName.String()
	}

	if multiPlatform {
		patchedTag = archTag(patchedTag, targetPlatform.Architecture, targetPlatform.Variant)
	}
	patchedImageName := fmt.Sprintf("%s:%s", patchImage, patchedTag)

	// Setup working folder
	workingFolder, cleanup, err := setupWorkingFolder(workingFolder)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	updates, err = preparePatchUpdates(opts, &targetPlatform, updates)
	if err != nil {
		return nil, err
	}

	if reportExaminedNothing(updates, opts.PkgTypes) {
		return nil, fmt.Errorf("%w: the scan report has no OS information, and only OS packages are selected; "+
			"use --pkg-types library to patch application dependencies", errNothingExamined)
	}

	reportHasNoUpdates := updates != nil && !updates.HasFixes()
	if reportHasNoUpdates && len(updates.OSUpdates)+len(updates.LangUpdates) > 0 {
		log.Warn("None of the reported vulnerabilities has a fix that the patch level allows, so there is nothing to install.")
	}

	// Create the BuildKit client after report parsing to preserve parse-error
	// behavior, then run a shell-less native Chisel preflight before handling an
	// otherwise empty report.
	bkClient, err := bkNewClient(ctx, bkOpts)
	if err != nil {
		if reportFile != "" && reportHasNoUpdates {
			log.Debugf("Unable to create a BuildKit client to preflight an empty report for native Chisel metadata: %v", err)
			res, err := createOriginalImageResult(ctx, imageName, &targetPlatform, sourceLookup, opts.OCISource)
			if err != nil {
				return nil, err
			}
			res.Summary = updates.CombinedSummary()
			return res, types.ErrNoUpdatesFound
		}
		return nil, err
	}
	defer bkClient.Close()

	// Resolve image reference
	ref := ""
	if sourceRef != nil {
		ref = resolveImageReference(sourceRef)
	}
	if reportFile != "" && reportHasNoUpdates {
		if err := rejectTargetedNativeChiselPatch(ctx, bkClient, ref, &targetPlatform.Platform, opts.OCISource); err != nil {
			// Preserve the historical ErrNoUpdatesFound result for non-native
			// empty reports when BuildKit is unavailable to perform the preflight.
			// A positively identified native image always returns the exact
			// targeted-patching error.
			if errors.Is(err, errNativeChiselTargetedPatch) {
				return nil, err
			}
			log.Debugf("Unable to preflight an empty report for native Chisel metadata: %v", err)
		}
	}

	// Keep the existing empty-report behavior for non-native images. Native
	// images have already returned the targeted-patching error above.
	if reportHasNoUpdates {
		res, err := createOriginalImageResult(ctx, imageName, &targetPlatform, sourceLookup, opts.OCISource)
		if err != nil {
			return nil, err
		}
		res.Summary = updates.CombinedSummary()
		return res, types.ErrNoUpdatesFound
	}

	// Validate against the selected BuildKit workers instead of the Copa host.
	// Remote and multi-node builders may support the target natively or through
	// worker-side emulation even when the client machine does not.
	if err := validateBuildkitPlatformSupport(ctx, bkClient, targetPlatform); err != nil {
		return nil, err
	}

	// Determine the loader type
	finalLoaderType := determineLoaderType(loader, bkOpts.Addr)
	if opts.OCISource != nil {
		finalLoaderType = ""
	}

	// Check media type for OCI vs Docker export
	shouldExportOCI := opts.OCISource != nil || shouldExportAsOCI(ctx, ref, finalLoaderType)

	// Resolve image reference for BuildKit operations
	// For multi-platform images with local manifests, use platform-specific reference
	buildkitImageRef := sourceRef
	expectedSourceDigest := capturedDigest
	requireBaseManifest := multiPlatform && opts.OCISource == nil
	if !multiPlatform && sourceImage == "" && opts.OCISource == nil {
		var captureErr error
		var capturedDescriptor *ispec.Descriptor
		buildkitImageRef, expectedSourceDigest, requireBaseManifest, capturedRoot, capturedDescriptor, captureErr = captureSinglePlatformSource(
			ctx,
			image,
			imageName,
			&targetPlatform.Platform,
		)
		var lookupErr *sourceLookupError
		var indexErr *indexLookupError
		if (errors.As(captureErr, &lookupErr) || errors.As(captureErr, &indexErr)) && ctx.Err() == nil {
			// Registry access can belong to a remote builder's network/session.
			// Do not replace a captured local source or ignore validation errors.
			_, gatewayErr := bkClient.Build(ctx, authenticatedSolveOpt(), copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
				var source *buildkit.ImageSource
				var err error
				if indexErr != nil {
					// The host captured the current image successfully. Retry only
					// recovery/metadata access, without following its mutable tag.
					source = indexErr.source
				} else {
					source, err = buildkit.ResolveImageSourceWithClient(ctx, c, image, &targetPlatform.Platform)
					if err != nil {
						return nil, err
					}
				}
				buildkitImageRef, expectedSourceDigest, requireBaseManifest, capturedRoot, capturedDescriptor, err = singlePlatformSnapshotWithAccess(
					ctx, source, imageName, &targetPlatform.Platform, gatewaySourceAccess(c, &targetPlatform.Platform),
				)
				if err == nil {
					sourceAnnotations = maps.Clone(capturedDescriptor.Annotations)
				}
				return gwclient.NewResult(), err
			}, nil)
			if gatewayErr != nil {
				captureErr = errors.Join(captureErr, gatewayErr)
			} else {
				captureErr = nil
			}
		} else if captureErr == nil && expectedSourceDigest != "" {
			sourceAnnotations, captureErr = captureSourceAnnotations(ctx, image, buildkitImageRef.String(), capturedDescriptor, &targetPlatform.Platform)
		}
		if captureErr != nil {
			return nil, fmt.Errorf("capture source manifest identity for %s: %w", image, captureErr)
		} else if expectedSourceDigest.Validate() == nil {
			log.Debugf("Captured platform source digest %s for lineage validation; preserving BuildKit source reference %s", expectedSourceDigest, buildkitImageRef)
		}
	}
	if capturedRoot != "" && expectedSourceDigest != "" {
		if _, local, _ := localPlatformDescriptor(ctx, image, &targetPlatform.Platform); local {
			if err := primeLocalSource(ctx, bkClient, image, capturedRoot, expectedSourceDigest, &targetPlatform.Platform); err != nil {
				return nil, fmt.Errorf("prepare captured local source for %s: %w", image, err)
			}
		}
	}
	if sourceImage == "" && multiPlatform && opts.OCISource == nil {
		platformImageRef, err := buildkit.GetPlatformImageReferenceWithContext(ctx, image, &targetPlatform.Platform)
		if err == nil {
			// Successfully resolved platform-specific reference for local manifest
			log.Debugf("Using platform-specific image reference for BuildKit: %s", platformImageRef)
			buildkitImageRefNamed, err := reference.ParseNormalizedNamed(platformImageRef)
			if err == nil {
				buildkitImageRef = buildkitImageRefNamed
				baseImageLocator = buildkitImageRef.String()
			}
		} else {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			log.Debugf("Could not resolve platform-specific reference, using original: %v", err)
		}
	}

	// Create pipes for Docker export
	pipeR, pipeW := io.Pipe()

	// If the patched image is published or loaded using the same tag as the source
	// image, that mutable tag may later resolve to the newly published manifest
	// instead of the original one. Fetching the annotations here preserves the
	// pre-patch manifest-level values before any same-tag push/load can change what
	// a lookup by tag returns. The captured map is also forwarded into the BuildKit
	// exporter via createBuildConfig so single-platform pushes preserve the
	// annotations on the pushed manifest itself, not just on the in-memory
	// PatchResult descriptor used by the multi-arch manifest list assembly.
	var originalAnnotations map[string]string
	if sourceImage != "" || expectedSourceDigest != "" {
		// The source snapshot captured these before any worker/export.
		originalAnnotations = maps.Clone(sourceAnnotations)
	} else {
		if opts.OCISource != nil {
			originalAnnotations, err = opts.OCISource.PlatformAnnotations(ctx, &targetPlatform.Platform)
		} else {
			originalAnnotations, err = utils.GetPlatformManifestAnnotations(ctx, sourceLookup, &targetPlatform.Platform)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// A layout source was validated when it was opened, and this read is
			// local, so a failure means the input changed or is broken. Patching on
			// would publish the image without its manifest annotations.
			if opts.OCISource != nil {
				return nil, fmt.Errorf("read OCI layout manifest annotations for platform %s: %w", platforms.Format(targetPlatform.Platform), err)
			}
			log.Warnf("Failed to get original manifest level annotations for platform %s: %v", platforms.Format(targetPlatform.Platform), err)
			originalAnnotations = map[string]string{}
		}
	}

	// Create build configuration
	buildConfig, err := createBuildConfig(
		patchedImageName,
		shouldExportOCI,
		push,
		pipeW,
		originalAnnotations,
		patchedTag,
		opts.Compression,
		opts.ForceCompression,
	)
	if err != nil {
		return nil, err
	}
	if opts.OCISource != nil {
		prepareOCISourceSolve(&buildConfig.SolveOpt, opts.OCISource)
	} else {
		// The build reads the input by digest; keep a policy's decision for the
		// requested image applicable to that pinned reference.
		buildConfig.SolveOpt.SourcePolicy, err = authorizePinnedInput(ctx, buildConfig.SolveOpt.SourcePolicy, image, buildkitImageRef.String())
		if err != nil {
			return nil, err
		}
	}

	// Create channels for build coordination.
	// Buffer the channel to prevent backpressure from the progress display
	// blocking BuildKit. The progrock TUI processes events slower than
	// PlainMode due to rendering overhead; without a buffer, builds that
	// generate heavy output (e.g. .NET patching) can stall indefinitely.
	buildChannel := make(chan *client.SolveStatus, 128)
	eg, buildCtx := errgroup.WithContext(ctx)

	sourceImageName := ""
	if imageName != nil {
		sourceImageName = resolveImageReference(imageName)
	}

	// Start the main build process and capture preserved states
	var patchResult *Result
	var patchVEX *types.PlatformVEX
	var patchBuildErr error
	eg.Go(func() error {
		defer pipeW.Close()
		result, vexData, err := executePatchBuild(buildCtx, bkClient, buildConfig, buildkitImageRef, &targetPlatform, opts.OCISource,
			workingFolder, updates, ignoreError, reportFile, format, output, patchedImageName, buildChannel, opts.ExitOnEOL, toolchainPatchLevel, goVCSURL, chiselRelease,
			sourceImageName, baseImageLocator, expectedSourceDigest, requireBaseManifest, originalAnnotations)
		patchBuildErr = err
		if err != nil {
			return err
		}
		patchResult = result
		patchVEX = vexData
		log.Debugf("BuildKit build completed for %s", patchedImageName)
		return nil
	})

	// Display progress - either forward to shared channel or display locally
	if sharedProgressCh != nil {
		// Forward progress to shared channel with platform prefix
		// Show host→target when using QEMU emulation
		hostPlatform := platforms.Normalize(platforms.DefaultSpec())
		platformPrefix := tui.FormatEmulationPrefix(hostPlatform.Architecture, targetPlatform.Architecture, targetPlatform.Variant)
		eg.Go(func() error {
			common.ForwardProgressWithPrefix(buildCtx, buildChannel, sharedProgressCh, platformPrefix)
			return nil
		})
	} else {
		// Display progress locally (single-arch mode)
		common.DisplayProgress(buildCtx, eg, buildChannel, opts.Progress)
	}

	// Handle image loading if not pushing
	if !push && opts.OCISource == nil {
		eg.Go(func() error {
			return loadImageToRuntime(buildCtx, pipeR, patchedImageName, finalLoaderType)
		})
	} else {
		go func() {
			pipeR.Close()
		}()
	}

	// Wait for completion
	waitErr := eg.Wait()
	if err := selectPatchWaitError(waitErr, patchBuildErr); err != nil {
		if errors.Is(err, types.ErrNoUpdatesFound) {
			res, err := createOriginalImageResult(ctx, imageName, &targetPlatform, sourceLookup, opts.OCISource)
			if err != nil {
				return nil, err
			}
			if updates != nil {
				res.Summary = updates.CombinedSummary()
			}
			return res, types.ErrNoUpdatesFound
		}
		return nil, err
	}

	// Get patched descriptor and add annotations, including preserved states
	result, err := createPatchResultWithStates(ctx, imageName, patchedImageName, &targetPlatform, originalAnnotations, finalLoaderType, push, patchResult, opts.OCISource, patchVEX)
	if err != nil {
		return nil, err
	}
	if updates != nil {
		var validated *unversioned.UpdateManifest
		if patchResult != nil {
			validated = patchResult.ValidatedUpdates
		}
		result.Summary = updates.CombinedSummaryAfterPatch(validated)
	}
	return result, nil
}

// Parse and filter once before deciding whether a platform can export. Callers
// can pass the same manifest into its worker so preflight and patching agree.
func preparePatchUpdates(opts *types.Options, targetPlatform *types.PatchPlatform, updates *unversioned.UpdateManifest) (*unversioned.UpdateManifest, error) {
	if opts.Report == "" {
		return updates, nil
	}
	if updates == nil {
		var err error
		updates, err = report.TryParseScanReport(opts.Report, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
		if err != nil {
			return nil, err
		}
	}
	if err := validateReportPlatform(updates, targetPlatform); err != nil {
		return nil, err
	}
	pkgTypesList, err := parsePkgTypes(opts.PkgTypes)
	if err != nil {
		return nil, fmt.Errorf("invalid package types: %w", err)
	}
	if updates != nil {
		if !shouldIncludeOSUpdates(pkgTypesList) {
			updates.OSUpdates = []unversioned.UpdatePackage{}
		}
		if !shouldIncludeLibraryUpdates(pkgTypesList) {
			updates.LangUpdates = []unversioned.UpdatePackage{}
		}
		log.Debugf("Filtered updates to apply: OS=%d, Lang=%d", len(updates.OSUpdates), len(updates.LangUpdates))
	}
	return updates, nil
}

type sourceLookupError struct{ error }

func (err *sourceLookupError) Unwrap() error { return err.error }

func captureSinglePlatformSource(
	ctx context.Context,
	image string,
	buildkitImageRef reference.Named,
	platform *ispec.Platform,
) (reference.Named, digest.Digest, bool, digest.Digest, *ispec.Descriptor, error) {
	source, err := resolveSinglePlatformSource(ctx, image, buildkitImageRef)
	if err != nil {
		return buildkitImageRef, "", true, "", nil, err
	}
	return singlePlatformSnapshot(ctx, source, buildkitImageRef, platform)
}

func singlePlatformSnapshot(
	ctx context.Context, source *buildkit.ImageSource, ref reference.Named, platform *ispec.Platform,
) (reference.Named, digest.Digest, bool, digest.Digest, *ispec.Descriptor, error) {
	return singlePlatformSnapshotWithAccess(ctx, source, ref, platform, sourceAccess{resolve: resolveImageSource, readMetadata: readIndexChildMetadata})
}

func singlePlatformSnapshotWithAccess(
	ctx context.Context, source *buildkit.ImageSource, ref reference.Named, platform *ispec.Platform, access sourceAccess,
) (reference.Named, digest.Digest, bool, digest.Digest, *ispec.Descriptor, error) {
	descriptor := &source.Descriptor
	if source.Index != nil {
		if _, err := captureIndexSourceWithAccess(ctx, source, access); err != nil {
			return ref, "", true, "", nil, err
		}
		var err error
		descriptor, err = source.PlatformDescriptor(platform)
		if err != nil {
			return ref, "", true, "", nil, err
		}
	}
	if err := descriptor.Digest.Validate(); err != nil {
		return ref, "", true, "", nil, fmt.Errorf("captured platform source digest is invalid: %w", err)
	}
	if pinned, immutable := ref.(reference.Digested); immutable && source.Descriptor.Digest != pinned.Digest() {
		return ref, "", true, "", nil, errors.New("captured source does not match immutable image reference")
	}
	child, err := reference.WithDigest(reference.TrimNamed(ref), descriptor.Digest)
	if err != nil {
		return ref, "", true, "", nil, fmt.Errorf("pin source platform manifest: %w", err)
	}
	captured := *descriptor
	captured.Annotations = maps.Clone(descriptor.Annotations)
	return child, descriptor.Digest, true, source.Descriptor.Digest, &captured, nil
}

// Locally built indexes may have no distribution-source association for their
// unnamed children. Resolve the original local name once through BuildKit and
// verify it still identifies the captured source before using the pinned child.
func primeLocalSource(ctx context.Context, bk buildkitBuildClient, image string, root, child digest.Digest, platform *ispec.Platform) error {
	_, err := bk.Build(ctx, authenticatedSolveOpt(), copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
		if err := primeLocalSourceWithClient(ctx, c, image, root, child, platform); err != nil {
			return nil, err
		}
		return gwclient.NewResult(), nil
	}, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	return nil
}

func primeLocalSourceWithClient(ctx context.Context, c gwclient.Client, image string, root, child digest.Digest, platform *ispec.Platform) error {
	_, resolved, _, err := sourceresolver.NewImageMetaResolver(c).ResolveImageConfig(ctx, image, sourceresolver.Opt{
		ImageOpt: &sourceresolver.ResolveImageOpt{Platform: platform, ResolveMode: llb.ResolveModePreferLocal.String()},
	})
	if err != nil {
		return err
	}
	if resolved != root && resolved != child {
		return fmt.Errorf("local source changed after capture")
	}
	return nil
}

// A mutable local tag can expose only the pulled child of an index. Single-
// platform patching needs that child, not unavailable siblings or a remote copy
// of the parent. Recorded index origins still pass captureIndexSource above.
func resolveSinglePlatformSource(ctx context.Context, image string, ref reference.Named) (*buildkit.ImageSource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, immutable := ref.(reference.Digested); !immutable {
		index, top, complete, found, err := localSourceIndex(ctx, image)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if found && err != nil {
			return nil, err
		}
		if found && !complete && index != nil && top != nil {
			if err := top.Digest.Validate(); err != nil {
				return nil, fmt.Errorf("local source index digest is invalid: %w", err)
			}
			return &buildkit.ImageSource{Name: image, Descriptor: *top, Index: index}, nil
		}
	}
	source, err := resolveImageSource(ctx, image)
	if err != nil {
		// A locally present source remains authoritative even when metadata
		// recovery failed; a remote worker must not substitute another image.
		if _, found, _ := localPlatformDescriptor(ctx, image, nil); found {
			return nil, err
		}
		return nil, &sourceLookupError{err}
	}
	return source, nil
}

// selectPatchWaitError preserves the package-manager no-update sentinel when
// the concurrently running image loader reports an error after receiving an
// empty export stream. BuildKit's file-sync session can serialize that sentinel
// through Docker's HTTP request-body error before the gateway build returns,
// leaving patchBuildErr as context cancellation instead of the typed error.
// Origin-integrity failures take precedence; other loader errors remain authoritative.
func selectPatchWaitError(waitErr, patchBuildErr error) error {
	// The loader/progress goroutines can observe cancellation before Build
	// returns the integrity, end-of-life or nothing-applied failure that caused
	// it. Preserve that cause.
	if errors.Is(patchBuildErr, errOriginIntegrity) || errors.Is(patchBuildErr, errEOLOperatingSystem) || errors.Is(patchBuildErr, errNothingApplied) {
		return patchBuildErr
	}
	if errors.Is(waitErr, errOriginIntegrity) {
		return waitErr
	}
	if errors.Is(patchBuildErr, types.ErrNoUpdatesFound) {
		return patchBuildErr
	}
	if errors.Is(waitErr, types.ErrNoUpdatesFound) {
		return waitErr
	}
	if waitErr != nil && strings.Contains(waitErr.Error(), types.ErrNoUpdatesFound.Error()) {
		return types.ErrNoUpdatesFound
	}
	return waitErr
}

// validateBuildkitPlatformSupport checks whether any selected BuildKit worker
// advertises the resolved target platform. Worker platform lists account for
// native architecture and worker-side binfmt/QEMU support.
func validateBuildkitPlatformSupport(ctx context.Context, client *client.Client, targetPlatform types.PatchPlatform) error { //nolint:gocritic
	workers, err := listWorkers(ctx, client)
	if err != nil {
		return fmt.Errorf("list BuildKit workers for platform validation: %w", err)
	}

	target := platforms.Normalize(targetPlatform.Platform)
	for _, worker := range workers {
		if worker == nil {
			continue
		}
		for _, workerPlatform := range worker.Platforms {
			if platforms.Only(platforms.Normalize(workerPlatform)).Match(target) {
				log.Debugf("BuildKit worker %s supports target platform %s", worker.ID, platforms.Format(target))
				return nil
			}
		}
	}

	platform := platforms.Format(target)
	return fmt.Errorf(
		"emulation is not enabled for platform %s on any BuildKit worker; configure a native worker or QEMU/binfmt support",
		platform,
	)
}

// setupWorkingFolder creates and configures the working directory.
func setupWorkingFolder(workingFolder string) (string, func(), error) {
	if workingFolder == "" {
		var err error
		workingFolder, err = utils.MkdirTemp("copa-*")
		if err != nil {
			return "", nil, err
		}
		cleanup := func() { removeIfNotDebug(workingFolder) }
		if err = os.Chmod(workingFolder, 0o744); err != nil {
			cleanup()
			return "", nil, err
		}
		return workingFolder, cleanup, nil
	}

	isNew, err := utils.EnsurePath(workingFolder, 0o744)
	if err != nil {
		log.Errorf("failed to create workingFolder %s", workingFolder)
		return "", nil, err
	}

	cleanup := func() {}
	if isNew {
		cleanup = func() { removeIfNotDebug(workingFolder) }
	}

	return workingFolder, cleanup, nil
}

// resolveImageReference resolves the final image reference string.
func resolveImageReference(imageName reference.Named) string {
	if reference.IsNameOnly(imageName) {
		log.Warnf("Image name has no tag or digest, using latest as tag")
		return fmt.Sprintf("%s:%s", imageName.Name(), defaultTag)
	}
	log.Debugf("Image name has tag or digest, using %s as tag", imageName.String())
	return imageName.String()
}

// determineLoaderType determines the appropriate image loader.
func determineLoaderType(loader, bkAddr string) string {
	finalLoaderType := loader
	if finalLoaderType == "" {
		finalLoaderType = detectLoaderFromBuildkitAddr(bkAddr)
		if finalLoaderType != "" {
			log.Debugf("Auto-detected loader type %q from buildkit address %q", finalLoaderType, bkAddr)
		}
	}
	return finalLoaderType
}

// shouldExportAsOCI determines if the image should be exported as OCI format.
func shouldExportAsOCI(ctx context.Context, ref, loaderType string) bool {
	mt, err := utils.GetMediaTypeWithContext(ctx, ref, loaderType)
	shouldExportOCI := err == nil && strings.Contains(mt, "vnd.oci.image")

	switch {
	case shouldExportOCI:
		log.Debug("resolved media type is OCI")
	case err != nil:
		log.Warnf("unable to determine media type, defaulting to docker, err: %v", err)
	default:
		log.Warnf("resolved media type is Docker")
	}

	return shouldExportOCI
}

// loadImageToRuntime loads the built image into the container runtime.
func loadImageToRuntime(ctx context.Context, pipeR io.ReadCloser, patchedImageName, loaderType string) error {
	imgLoader, err := imageloader.New(ctx, imageloader.Config{Loader: loaderType})
	if err != nil {
		err = fmt.Errorf("failed to create loader: %w", err)
		if pipeReader, ok := pipeR.(*io.PipeReader); ok {
			pipeReader.CloseWithError(err)
		} else {
			pipeR.Close()
		}
		log.Error(err)
		return err
	}

	if err := imgLoader.Load(ctx, pipeR, patchedImageName); err != nil {
		err = fmt.Errorf("failed to load image: %w", err)
		if pipeReader, ok := pipeR.(*io.PipeReader); ok {
			pipeReader.CloseWithError(err)
		} else {
			pipeR.Close()
		}
		log.Error(err)
		return err
	}
	return pipeR.Close()
}

func validateReportPlatform(updates *unversioned.UpdateManifest, targetPlatform *types.PatchPlatform) error {
	if updates == nil {
		return nil
	}

	if os := updates.ForeignOS(); os != "" {
		return fmt.Errorf("the scan report describes a %s image, and only Linux images can be patched; generate the report for the selected platform", os)
	}

	reportArch := strings.TrimSpace(updates.Metadata.Config.Arch)
	if reportArch == "" {
		return nil
	}

	target := targetPlatform.Platform
	if target.OS == "" {
		target.OS = LINUX
	}
	target = platforms.Normalize(target)
	reportPlatform := platforms.Normalize(ispec.Platform{
		OS:           target.OS,
		Architecture: reportArch,
		Variant:      strings.TrimSpace(updates.Metadata.Config.Variant),
	})

	if reportPlatform.Architecture != target.Architecture || reportPlatform.Variant != target.Variant {
		return fmt.Errorf(
			"scan report platform %s does not match target platform %s; generate the report for the selected platform or choose a matching --platform",
			platforms.Format(reportPlatform),
			platforms.Format(target),
		)
	}

	return nil
}

// prepareOCISourceSolve binds the layout store to the patch solve and keeps the
// result inside the BuildKit worker; the OCI layout is exported later from
// PatchedState. The image exporter gets no name: a name would create or replace
// that tag in the worker's image store (Docker's, with the default driver),
// which is a daemon load that OCI layout input does not perform.
func prepareOCISourceSolve(solveOpt *client.SolveOpt, source *ocilayout.Source) {
	source.AddToSolveOpt(solveOpt)
	for i := range solveOpt.Exports {
		solveOpt.Exports[i].Type = client.ExporterImage
		solveOpt.Exports[i].Output = nil
		delete(solveOpt.Exports[i].Attrs, string(exptypes.OptKeyName))
	}
}

func rejectTargetedNativeChiselPatch(ctx context.Context, bkClient buildkitBuildClient, image string, platform *ispec.Platform, source *ocilayout.Source) error {
	var manifestExists bool
	solveOpt := authenticatedSolveOpt()
	if source != nil {
		source.AddToSolveOpt(&solveOpt)
	}
	_, err := bkClient.Build(ctx, solveOpt, copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
		config, err := buildkit.InitializeBuildkitConfigWithSource(ctx, c, image, "", platform, source)
		if err != nil {
			return nil, err
		}

		manifestExists, err = common.StateFileExists(
			ctx,
			c,
			currentSuppliedImageState(config),
			platform,
			pkgmgr.NativeChiselManifestPath,
		)
		if err != nil {
			return nil, err
		}
		return gwclient.NewResult(), nil
	}, nil)
	if err != nil {
		return fmt.Errorf("inspect target image for native Chisel metadata: %w", err)
	}
	if manifestExists {
		return errNativeChiselTargetedPatch
	}
	return nil
}

// createPatchResultWithStates creates the final patch result with descriptor, annotations, preserved BuildKit states,
// and the platform's VEX data (nil when it does not qualify for a VEX statement).
func createPatchResultWithStates(ctx context.Context, imageName reference.Named, patchedImageName string,
	targetPlatform *types.PatchPlatform, originalAnnotations map[string]string, loaderType string, pushed bool, patchResult *Result,
	source *ocilayout.Source, vexData *types.PlatformVEX,
) (*types.PatchResult, error) {
	// Use the appropriate runtime for image descriptor lookup
	runtime := imageloader.Docker
	if loaderType == imageloader.Podman {
		runtime = imageloader.Podman
	}

	// Use the patch context, not the completed BuildKit errgroup context.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if source != nil {
		return createOCISourcePatchResult(ctx, imageName, patchedImageName, targetPlatform, originalAnnotations, patchResult, source, vexData)
	}

	log.Debugf("Getting image descriptor for %s...", patchedImageName)
	var patchedDesc *ispec.Descriptor
	var err error
	if pushed {
		var exported *ispec.Descriptor
		if patchResult != nil {
			exported = patchResult.exported
		}
		patchedDesc, err = pushedDescriptor(ctx, patchedImageName, exported)
	} else {
		patchedDesc, err = utils.GetImageDescriptor(ctx, patchedImageName, runtime)
	}
	if patchedDesc == nil && err == nil && runtime == imageloader.Docker {
		var source *buildkit.ImageSource
		if keeps, storeErr := localStoreKeepsManifests(ctx); storeErr != nil || !keeps {
			// A classic Docker store keeps no manifest for the image just loaded
			// into it, and a same-named registry image is a different object.
			// Leave the digest unknown; the annotations added below still
			// describe the patched platform for OCI layout and index assembly.
			log.Debugf("Local store cannot identify loaded image %s; leaving its digest unset", patchedImageName)
			patchedDesc = &ispec.Descriptor{}
		} else {
			// Older Docker inspection succeeds without exposing a descriptor.
			// Recover the exported image's exact native archive identity, just as
			// source capture does, so index assembly retains a real child digest.
			source, err = resolveImageSource(ctx, patchedImageName)
		}
		if err == nil && source != nil {
			patchedDesc = &source.Descriptor
			if source.Index != nil {
				patchedDesc, err = source.PlatformDescriptor(&targetPlatform.Platform)
			}
		}
	}
	if err != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		prettyPlatform := platforms.Format(targetPlatform.Platform)
		log.Warnf("failed to get patched image descriptor for platform '%s': %v", prettyPlatform, err)
	} else {
		log.Debugf("Got image descriptor for %s", patchedImageName)
	}

	// Add original and package-manager annotations if we have a patched
	// descriptor. originalAnnotations were captured before patching to avoid a
	// mutable-tag race where the same tag is reused for the patched image.
	var managerAnnotations map[string]string
	if patchResult != nil {
		managerAnnotations = patchResult.Annotations
	}
	patchedDesc = augmentPatchedDescriptor(patchedDesc, originalAnnotations, managerAnnotations)
	patchedDesc = attachDescriptorPlatform(patchedDesc, &targetPlatform.Platform)
	if patchedDesc != nil {
		log.Debugf("Added %d original and %d package-manager manifest annotations for platform %s", len(originalAnnotations), len(managerAnnotations), targetPlatform.Platform)
	}

	patchedRef, err := reference.ParseNamed(patchedImageName)
	log.Debugf("Patched image name: %s", patchedImageName)
	if err != nil {
		return nil, fmt.Errorf("failed to parse patched image name %s: %w", patchedImageName, err)
	}

	result := &types.PatchResult{
		OriginalRef: imageName,
		PatchedRef:  patchedRef,
		PatchedDesc: patchedDesc,
		VEX:         vexData,
	}

	// Include preserved BuildKit states if available
	if patchResult != nil {
		result.PatchedState = patchResult.PatchedState
		result.ConfigData = patchResult.ConfigData
	}

	return result, nil
}

// createOCISourcePatchResult describes a platform patched from OCI layout
// input. The patched manifest exists only after the later OCI export, so the
// descriptor identifies the source platform without its digest and size, and
// manifest-body annotations are carried separately for that export.
func createOCISourcePatchResult(ctx context.Context, imageName reference.Named, patchedImageName string,
	targetPlatform *types.PatchPlatform, originalAnnotations map[string]string, patchResult *Result,
	source *ocilayout.Source, vexData *types.PlatformVEX,
) (*types.PatchResult, error) {
	patchedDesc, err := source.PlatformDescriptor(ctx, &targetPlatform.Platform)
	if err != nil {
		return nil, fmt.Errorf("get OCI source descriptor for patched platform: %w", err)
	}
	patchedDesc.Digest = ""
	patchedDesc.Size = 0
	if len(patchedDesc.Annotations) > 0 {
		patchedDesc.Annotations = withoutSourceLineageAnnotations(patchedDesc.Annotations)
	}
	// Source descriptors may omit platform metadata. Associate the patched
	// result with the validated, possibly inferred target.
	patchedDesc = attachDescriptorPlatform(patchedDesc, &targetPlatform.Platform)

	var managerAnnotations map[string]string
	if patchResult != nil {
		managerAnnotations = patchResult.Annotations
	}
	manifestAnnotations := augmentPatchedDescriptor(&ispec.Descriptor{}, originalAnnotations, managerAnnotations).Annotations

	patchedRef, err := reference.ParseNamed(patchedImageName)
	if err != nil {
		return nil, fmt.Errorf("failed to parse patched image name %s: %w", patchedImageName, err)
	}
	result := &types.PatchResult{
		OriginalRef:         imageName,
		PatchedRef:          patchedRef,
		PatchedDesc:         patchedDesc,
		OCISource:           source,
		ManifestAnnotations: manifestAnnotations,
		VEX:                 vexData,
	}
	if patchResult != nil {
		result.PatchedState = patchResult.PatchedState
		result.ConfigData = patchResult.ConfigData
	}
	return result, nil
}

func augmentPatchedDescriptor(descriptor *ispec.Descriptor, originalAnnotations, managerAnnotations map[string]string) *ispec.Descriptor {
	if descriptor == nil {
		return nil
	}

	augmented := *descriptor
	augmented.Annotations = withoutSourceLineageAnnotations(descriptor.Annotations)
	if augmented.Annotations == nil {
		augmented.Annotations = make(map[string]string)
	}
	maps.Copy(augmented.Annotations, withoutSourceLineageAnnotations(originalAnnotations))
	maps.Copy(augmented.Annotations, managerAnnotations)

	now := time.Now().UTC().Format(time.RFC3339)
	augmented.Annotations["org.opencontainers.image.created"] = now
	augmented.Annotations[copaAnnotationKeyPrefix+".image.patched"] = now
	return &augmented
}

func attachDescriptorPlatform(descriptor *ispec.Descriptor, platform *ispec.Platform) *ispec.Descriptor {
	if descriptor == nil || descriptor.Platform != nil || platform == nil {
		return descriptor
	}

	augmented := *descriptor
	target := *platform
	augmented.Platform = &target
	return &augmented
}

func withoutSourceLineageAnnotations(annotations map[string]string) map[string]string {
	clean := maps.Clone(annotations)
	if clean == nil {
		clean = make(map[string]string)
	}
	delete(clean, types.AnnotationPatchOriginKind)
	delete(clean, types.AnnotationPatchOriginName)
	delete(clean, types.AnnotationPatchOriginDigest)
	return clean
}

// executePatchBuild executes the actual patch build process.
func executePatchBuild(
	ctx context.Context,
	bkClient *client.Client,
	buildConfig *BuildConfig,
	imageName reference.Named,
	targetPlatform *types.PatchPlatform,
	source *ocilayout.Source,
	workingFolder string,
	updates *unversioned.UpdateManifest,
	ignoreError bool,
	reportFile, format, output, patchedImageName string,
	buildChannel chan *client.SolveStatus,
	exitOnEOL bool,
	toolchainPatchLevel string,
	goVCSURL string,
	chiselRelease string,
	sourceImageName string,
	baseImageLocator string,
	expectedSourceDigest digest.Digest,
	requireBaseManifest bool,
	sourceAnnotations map[string]string,
) (*Result, *types.PlatformVEX, error) {
	var pkgType string
	var validatedManifest *unversioned.UpdateManifest
	var typedErr error
	var patchResult *Result // Store the patch result with preserved states

	solveResponse, err := bkClient.Build(ctx, buildConfig.SolveOpt, copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
		// Create patch context and options
		patchCtx := &Context{
			Context: ctx,
			Client:  c,
		}

		sourceName := ""
		if imageName != nil {
			sourceName = imageName.String()
		}
		patchOpts := &Options{
			ImageName:            sourceName,
			TargetPlatform:       targetPlatform,
			SourceImageName:      sourceImageName,
			BaseImageLocator:     baseImageLocator,
			ExpectedSourceDigest: expectedSourceDigest,
			RequireBaseManifest:  requireBaseManifest,
			Updates:              updates,
			WorkingFolder:        workingFolder,
			IgnoreError:          ignoreError,
			ReturnState:          false, // Always solve for Docker export
			ExitOnEOL:            exitOnEOL,
			ToolchainPatchLevel:  toolchainPatchLevel,
			GoVCSURL:             goVCSURL,
			ChiselRelease:        chiselRelease,
			OCISource:            source,
		}

		// Execute the core patching logic
		result, err := executePatchCoreWithSourceAnnotations(patchCtx, patchOpts, sourceAnnotations)
		if err != nil {
			if errors.Is(err, errOriginIntegrity) || errors.Is(err, errEOLOperatingSystem) || errors.Is(err, errNothingApplied) {
				typedErr = err
			}
			return nil, err
		}

		// Store the result with preserved states for later use
		patchResult = result

		// Update validation data for VEX document generation
		pkgType = result.PackageType

		validatedManifest = result.ValidatedUpdates

		return result.Result, nil
	}, buildChannel)

	// BuildKit can serialize callback errors and lose Go error identity.
	// Build waits for the callback; retain its typed integrity failure locally
	// so the caller cannot downgrade it to an ignorable platform failure, and
	// its end-of-life and nothing-applied errors so that the user sees that cause.
	if typedErr != nil {
		return nil, nil, typedErr
	}

	// Currently can only validate updates if updating via scanner
	var patchedImageDigest string
	if err == nil && solveResponse != nil {
		patchedImageDigest = solveResponse.ExporterResponse[exptypes.ExporterImageDigestKey]
		if patchResult != nil {
			patchResult.exported = exportedDescriptor(solveResponse.ExporterResponse)
		}
	}
	hasValidatedUpdates := validatedManifest != nil &&
		(len(validatedManifest.OSUpdates) > 0 || len(validatedManifest.LangUpdates) > 0)
	var platformVEX *types.PlatformVEX
	if source != nil {
		// OCI layout input gets its manifest digest from the final export, so
		// the OCI output path names each product and writes the document.
		if patchResult != nil && err == nil && reportFile != "" && hasValidatedUpdates {
			platformVEX = &types.PlatformVEX{Updates: validatedManifest, PkgType: pkgType}
		}
	} else if patchedImageDigest != "" && reportFile != "" && hasValidatedUpdates {
		nameDigestOrTag := common.GetRepoNameWithDigest(patchedImageName, patchedImageDigest)
		platformVEX = &types.PlatformVEX{
			Updates:         validatedManifest,
			PkgType:         pkgType,
			NameDigestOrTag: nameDigestOrTag,
		}
		// Single-platform runs write the document here. Multi-platform runs clear
		// Output on the per-platform options so this write is skipped; one document
		// is written after every platform finishes.
		if output != "" {
			if err := vex.TryOutputVexDocument(validatedManifest, pkgType, nameDigestOrTag, format, output); err != nil {
				return nil, nil, err
			}
		}
	}

	return patchResult, platformVEX, err
}

// exportedDescriptor returns the manifest that BuildKit reports to have exported,
// or nil if it reports none. The size is 0 if BuildKit reports only the digest.
func exportedDescriptor(response map[string]string) *ispec.Descriptor {
	if encoded := response[exptypes.ExporterImageDescriptorKey]; encoded != "" {
		var desc ispec.Descriptor
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil {
			err = json.Unmarshal(data, &desc)
		}
		if err == nil && desc.Digest.Validate() == nil {
			// The caller sets the annotations and the platform.
			return &ispec.Descriptor{MediaType: desc.MediaType, Digest: desc.Digest, Size: desc.Size}
		}
		log.Debugf("Ignoring the exporter's image descriptor %q: %v", encoded, err)
	}
	if dgst := digest.Digest(response[exptypes.ExporterImageDigestKey]); dgst.Validate() == nil {
		return &ispec.Descriptor{Digest: dgst}
	}
	return nil
}

// pushedDescriptor returns the descriptor of the image that BuildKit just pushed.
// A local image of the same name can be an older one, so only the exporter's
// answer and the registry count.
func pushedDescriptor(ctx context.Context, patchedImageName string, exported *ispec.Descriptor) (*ispec.Descriptor, error) {
	if exported == nil {
		return utils.GetRemoteImageDescriptor(ctx, patchedImageName)
	}
	if exported.MediaType != "" && exported.Size > 0 {
		return exported, nil
	}
	named, err := reference.ParseNormalizedNamed(patchedImageName)
	if err != nil {
		return nil, fmt.Errorf("parse pushed image name %q: %w", patchedImageName, err)
	}
	return utils.GetRemoteImageDescriptor(ctx, reference.TrimNamed(named).Name()+"@"+exported.Digest.String())
}

// shouldIncludeOSUpdates returns true if OS updates should be included based on package types.
func shouldIncludeOSUpdates(pkgTypes []string) bool {
	return slices.Contains(pkgTypes, utils.PkgTypeOS)
}

// validatedUpdateManifest returns the updates in the report that the patch
// verified, or nil without a report. The VEX document and the patch summary are
// both made from it.
func validatedUpdateManifest(
	updates *unversioned.UpdateManifest,
	osErrored, langErrored []string,
	outcomes []unversioned.TargetOutcome,
	outcomePackageTypes []string,
) *unversioned.UpdateManifest {
	if updates == nil {
		return nil
	}
	validated := &unversioned.UpdateManifest{
		Metadata:    updates.Metadata,
		OSUpdates:   []unversioned.UpdatePackage{},
		LangUpdates: []unversioned.UpdatePackage{},
	}
	populateValidatedManifest(validated, updates, osErrored, langErrored, outcomes, outcomePackageTypes)
	return validated
}

// pythonNameSeparators are the characters that PEP 503 treats as one separator.
var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)

// supportedLangTypes are the language package types that have a manager.
var supportedLangTypes = map[string]bool{
	utils.PythonPackages: true,
	utils.NodePackages:   true,
	utils.GoModules:      true,
	utils.GoBinary:       true,
	utils.DotNetPackages: true,
}

// vexComponent is what a VEX document can tell apart: it names a package by its
// ecosystem, name and version, and not by the file that contains it.
type vexComponent struct{ ecosystem, name, version string }

// vexComponentOf returns the component of an update, so that every spelling of a
// Python name, and a Go module in a binary and in a go.mod file, count as one.
func vexComponentOf(u *unversioned.UpdatePackage) vexComponent {
	c := vexComponent{u.Type, u.Name, u.InstalledVersion}
	switch u.Type {
	case utils.PythonPackages:
		c.name = strings.ToLower(pythonNameSeparators.ReplaceAllString(u.Name, "-"))
	case utils.GoModules, utils.GoBinary:
		c.ecosystem, c.name = "golang", strings.ToLower(u.Name)
		c.version = strings.TrimPrefix(u.InstalledVersion, "v")
	}
	return c
}

// populateValidatedManifest fills validatedManifest with updates that were
// positively verified and eligible for image-level VEX reporting. OS and language
// package failures are given separately, because a name is unique only within its
// ecosystem.
//
// For language packages:
//   - If structured TargetOutcomes were reported for a (Type, Name, PkgPath) instance,
//     the instance is considered remediated only when Status == TargetStatusVerified
//     and ObservedVersion satisfies the advisory.
//   - If an advisory affects multiple paths of the same logical component
//     (see vexComponentOf) with one VulnerabilityID and ANY path is unpatched,
//     skipped, or failed, the aggregate VEX fixed claim for that component+advisory
//     is suppressed so OpenVEX never overstates remediation.
func populateValidatedManifest(
	validatedManifest *unversioned.UpdateManifest,
	updates *unversioned.UpdateManifest,
	osErrored, langErrored []string,
	outcomes []unversioned.TargetOutcome,
	outcomePackageTypes []string,
) {
	if validatedManifest == nil || updates == nil {
		return
	}

	for _, u := range updates.OSUpdates {
		if u.FixedVersion != "" && !slices.Contains(osErrored, u.Name) {
			validatedManifest.OSUpdates = append(validatedManifest.OSUpdates, u)
		}
	}

	type targetKey struct{ pkgType, name, pkgPath, installed string }
	outcomeByTarget := make(map[targetKey]unversioned.TargetOutcome, len(outcomes))
	reportedTypes := make(map[string]bool, len(outcomePackageTypes))
	for _, t := range outcomePackageTypes {
		reportedTypes[t] = true
	}
	for _, o := range outcomes {
		k := targetKey{o.Type, o.Name, o.PkgPath, o.InstalledVersion}
		// Never let a later verified outcome overwrite a prior failure/skip for
		// the same (type, name, pkgPath, installed) key (e.g. pathless outcomes across two apps).
		if existing, exists := outcomeByTarget[k]; exists && existing.Status != unversioned.TargetStatusVerified {
			continue
		}
		outcomeByTarget[k] = o
		reportedTypes[o.Type] = true
	}

	type vexAggKey struct {
		component vexComponent
		vulnID    string
	}
	blockedAgg := make(map[vexAggKey]bool)

	type candidateRow struct {
		update unversioned.UpdatePackage
		aggKey vexAggKey
		ok     bool
	}
	candidates := make([]candidateRow, 0, len(updates.LangUpdates))

	for i := range updates.LangUpdates {
		u := &updates.LangUpdates[i]
		aggKey := vexAggKey{vexComponentOf(u), u.VulnerabilityID}
		rowOK := false
		outUpdate := *u

		switch {
		case u.FixedVersion == "":
			// Advisory was not satisfied by the selected version (e.g. patch-level cap).
			rowOK = false
		case reportedTypes[u.Type]:
			outcome, hasOutcome := outcomeByTarget[targetKey{u.Type, u.Name, u.PkgPath, u.InstalledVersion}]
			// An outcome without an installed version covers every version at the path.
			if general, ok := outcomeByTarget[targetKey{u.Type, u.Name, u.PkgPath, ""}]; ok &&
				(!hasOutcome || general.Status != unversioned.TargetStatusVerified) {
				outcome, hasOutcome = general, true
			}
			if hasOutcome && outcome.Status == unversioned.TargetStatusVerified {
				observed := outcome.ObservedVersion
				if observed != "" {
					outUpdate.FixedVersion = observed
					if u.AdvisoryFixedVersions == "" || report.AdvisorySatisfied(u.Type, u.AdvisoryFixedVersions, observed) {
						rowOK = true
					}
				}
			}
		case supportedLangTypes[u.Type]:
			// The legacy error list. Unsupported plugin package types have no
			// manager and must never be credited as fixed.
			rowOK = !slices.Contains(langErrored, u.Name)
		default:
			// Unsupported language type: no manager ran, so never claim fixed.
			rowOK = false
		}

		if !rowOK && u.VulnerabilityID != "" {
			blockedAgg[aggKey] = true
		}
		candidates = append(candidates, candidateRow{
			update: outUpdate,
			aggKey: aggKey,
			ok:     rowOK,
		})
	}

	for i := range candidates {
		c := &candidates[i]
		if !c.ok {
			continue
		}
		if c.update.VulnerabilityID != "" && blockedAgg[c.aggKey] {
			continue
		}
		validatedManifest.LangUpdates = append(validatedManifest.LangUpdates, c.update)
	}
}

// shouldIncludeLibraryUpdates returns true if library updates should be included based on package types.
func shouldIncludeLibraryUpdates(pkgTypes []string) bool {
	return slices.Contains(pkgTypes, utils.PkgTypeLibrary)
}

// validateLibraryPkgTypesRequireReport validates that library package types require a scanner report.
func validateLibraryPkgTypesRequireReport(pkgTypes []string, reportProvided bool) error {
	if shouldIncludeLibraryUpdates(pkgTypes) && !reportProvided {
		return fmt.Errorf("library package types require a scanner report file to be provided")
	}
	return nil
}

// Package types supported by copa
// parsePkgTypes parses a comma-separated string of package types and validates them.
func parsePkgTypes(pkgTypesStr string) ([]string, error) {
	if pkgTypesStr == "" {
		return []string{utils.PkgTypeOS}, nil // default to OS
	}

	types := strings.Split(pkgTypesStr, ",")
	validTypes := []string{}

	for _, t := range types {
		t = strings.TrimSpace(t)
		if t == utils.PkgTypeOS || t == utils.PkgTypeLibrary {
			validTypes = append(validTypes, t)
		} else {
			return nil, fmt.Errorf("invalid package type '%s'. Valid types are: %s, %s", t, utils.PkgTypeOS, utils.PkgTypeLibrary)
		}
	}

	if len(validTypes) == 0 {
		return []string{utils.PkgTypeOS}, nil // default to OS
	}

	return validTypes, nil
}

func createOriginalImageResult(ctx context.Context, imageName reference.Named, targetPlatform *types.PatchPlatform, originalImageRef string, source *ocilayout.Source) (*types.PatchResult, error) {
	if source != nil {
		originalDesc, err := source.PlatformDescriptor(ctx, &targetPlatform.Platform)
		if err != nil {
			return nil, fmt.Errorf("get original OCI platform descriptor: %w", err)
		}
		return &types.PatchResult{
			OriginalRef: imageName,
			PatchedRef:  imageName,
			PatchedDesc: originalDesc,
			OCISource:   source,
		}, nil
	}
	originalDesc, err := getPlatformDescriptorFromManifest(ctx, originalImageRef, targetPlatform)
	if err != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		log.Warnf("Could not get original descriptor for up-to-date platform %s/%s: %v", targetPlatform.OS, targetPlatform.Architecture, err)
	}

	return &types.PatchResult{
		OriginalRef: imageName,
		PatchedRef:  imageName,
		PatchedDesc: originalDesc,
	}, nil
}

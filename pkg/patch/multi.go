package patch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/distribution/reference"
	"github.com/moby/buildkit/client"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/project-copacetic/copacetic/pkg/vex"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

var (
	resolveImageSource     = buildkit.ResolveImageSource
	errRecordedIndexOrigin = errors.New("cannot recover recorded patch origin index; restore the original index before re-patching")
)

// patchPlatformImage patches one platform of a multi-platform image from its
// captured source inputs, and preflightPlatformOrigins validates those inputs
// before any platform runs. Tests replace them to feed per-platform results
// through patchMultiPlatformImage.
var (
	patchPlatformImage       = patchSingleArchImageWithSourceAndUpdates
	preflightPlatformOrigins = preflightMultiPlatformOrigins
)

// patchMultiPlatformImage patches a multi-platform image across all discovered platforms.
func patchMultiPlatformImage(
	ctx context.Context,
	opts *types.Options,
	discoveredPlatforms []types.PatchPlatform,
) error {
	image := opts.Image
	reportDir := opts.Report

	var platforms []types.PatchPlatform
	if reportDir != "" {
		// Using report directory - discover platforms from the selected image
		// source, then mark only platforms with reports for patching.
		if opts.OCISource == nil {
			var err error
			platforms, err = buildkit.DiscoverPlatformsWithContext(ctx, image, reportDir, opts.Scanner)
			if err != nil {
				return err
			}
		} else {
			var err error
			platforms, err = discoverPlatformsForOptions(ctx, opts)
			if err != nil {
				return err
			}
			reportPlatforms, err := buildkit.DiscoverPlatformsFromReportStrict(reportDir, opts.Scanner)
			if err != nil {
				return err
			}
			reportFiles := make(map[string]string, len(reportPlatforms))
			for _, platform := range reportPlatforms {
				match, err := resolveOCIReportDirPlatform(platforms, &platform)
				if err != nil {
					return fmt.Errorf("report %s: %w", platform.ReportFile, err)
				}
				if !isSupportedPatchPlatform(&match.Platform) {
					return fmt.Errorf("unsupported scan report platform %q in report %s", buildkit.FormatPlatform(match.Platform), platform.ReportFile)
				}
				key := buildkit.PlatformKey(match.Platform)
				if _, exists := reportFiles[key]; exists {
					return fmt.Errorf("multiple reports target OCI platform %s", buildkit.FormatPlatform(match.Platform))
				}
				reportFiles[key] = platform.ReportFile
			}
			for i := range platforms {
				platforms[i].ReportFile = reportFiles[buildkit.PlatformKey(platforms[i].Platform)]
				platforms[i].ShouldPreserve = platforms[i].ShouldPreserve || platforms[i].ReportFile == ""
			}
		}
		if len(platforms) == 0 {
			return fmt.Errorf("no patchable platforms found for image %s", image)
		}
	} else {
		// No report directory - use discovered platforms and filter
		if len(discoveredPlatforms) == 0 {
			return fmt.Errorf("no platforms provided for image %s", image)
		}

		if len(opts.Platforms) > 0 {
			// Filter platforms based on user specification and validate
			var patchPlatforms []types.PatchPlatform
			if opts.OCISource != nil {
				var err error
				patchPlatforms, err = filterOCIPlatforms(discoveredPlatforms, opts.Platforms)
				if err != nil {
					return err
				}
			} else {
				var err error
				patchPlatforms, err = filterPlatforms(discoveredPlatforms, opts.Platforms)
				if err != nil {
					return err
				}
			}
			if len(patchPlatforms) == 0 {
				return fmt.Errorf("none of the specified platforms %v are available in the image", opts.Platforms)
			}

			// Create a map to track which platforms should be patched
			shouldPatchMap := make(map[string]bool)
			for _, p := range patchPlatforms {
				key := buildkit.PlatformKey(p.Platform)
				shouldPatchMap[key] = true
			}

			// Process all platforms, marking which should be patched vs preserved
			for _, p := range discoveredPlatforms {
				platformCopy := p
				key := buildkit.PlatformKey(p.Platform)
				if shouldPatchMap[key] {
					// Platform should be patched
					platformCopy.ReportFile = ""
					platformCopy.ShouldPreserve = false
				} else {
					// Platform should be preserved
					platformCopy.ShouldPreserve = true
				}
				platforms = append(platforms, platformCopy)
			}
		} else {
			// Patch supported platforms, retaining any source preservation decisions.
			for _, p := range discoveredPlatforms {
				platformCopy := p
				platformCopy.ReportFile = "" // No vulnerability report, just patch with latest packages
				platforms = append(platforms, platformCopy)
			}
			log.Infof("Patching all supported platforms")
		}
	}

	for i := range platforms {
		if !canPatchPlatform(opts, &platforms[i].Platform) {
			platforms[i].ShouldPreserve = true
		}
	}

	return patchPreparedMultiPlatformImage(ctx, opts, platforms)
}

// patchPreparedMultiPlatformImage patches and preserves the already classified
// platforms. Keeping orchestration separate from discovery lets a single scan
// report target one platform in an OCI layout without dropping its siblings.
func patchPreparedMultiPlatformImage(
	ctx context.Context,
	opts *types.Options,
	platforms []types.PatchPlatform,
) error {
	image := opts.Image
	reportDir := opts.Report
	ignoreError := opts.IgnoreError
	log.Debugf("Handling platform specific errors with ignore-errors=%t", ignoreError)

	if err := rejectPatchedOCITargets(ctx, opts.OCISource, platforms); err != nil {
		return err
	}
	ociDirAtomic, err := checkOCIDir(opts)
	if err != nil {
		return err
	}

	// OCI layout input is read only from the layout, so it has no registry or
	// daemon source to capture and records no patch origin.
	var source *multiPlatformSource
	sourceImages := make(map[string]string, len(platforms))
	sourceDescriptors := make(map[string]*ispec.Descriptor, len(platforms))
	var sourceAnnotations map[string]map[string]string
	var capturedRoot digest.Digest
	if opts.OCISource == nil {
		var err error
		source, err = captureMultiPlatformSource(ctx, image)
		if err != nil {
			return fmt.Errorf("capture source index metadata for %s: %w", image, err)
		}
		capturedRoot = source.Current.Descriptor.Digest

		// Pin every selected platform before any platform can publish. A source
		// selection failure cannot fall back to a later mutable-tag lookup.
		for _, p := range platforms {
			key := buildkit.PlatformKey(p.Platform)
			ref, err := platformSourceReference(source.Current, &p.Platform)
			if err != nil {
				return fmt.Errorf("capture source platform %s: %w", buildkit.FormatPlatform(p.Platform), err)
			}
			desc, err := sourcePlatformDescriptor(source.Current, &p.Platform)
			if err != nil {
				return fmt.Errorf("capture source descriptor %s: %w", buildkit.FormatPlatform(p.Platform), err)
			}
			sourceImages[key], sourceDescriptors[key] = ref, desc
		}

		// Capture annotations through the locally named index, or through the
		// immutable remote child, before any platform can publish or move the tag.
		sourceAnnotations, err = captureSelectedSourceAnnotations(ctx, image, source.local, platforms, sourceImages, sourceDescriptors)
		if err != nil {
			return err
		}
	}

	// Preserve report errors and no-update exits, while validating every child
	// that can actually patch before starting any worker or exporter.
	patchInputs := make(map[string]platformPatchInput, len(platforms))
	examined := false
	for i, p := range platforms {
		if p.ShouldPreserve {
			continue
		}
		key := buildkit.PlatformKey(p.Platform)
		patchOpts := *opts
		patchOpts.Report = p.ReportFile
		if reportDir == "" {
			patchOpts.Report = ""
		}
		updates, reportErr := preparePatchUpdates(&patchOpts, &p, nil)
		if reportErr == nil && reportExaminedNothing(updates, opts.PkgTypes) {
			platforms[i].ShouldPreserve = true
			continue
		}
		examined = true
		input := platformPatchInput{updates: updates, reportErr: reportErr}
		if source != nil {
			input.image = sourceImages[key]
			input.locator = multiPlatformBaseImageLocator(image, source.Current, sourceImages[key])
			input.digest = sourceDescriptors[key].Digest
			input.annotations = sourceAnnotations[key]
		}
		patchInputs[key] = input
	}
	if !examined {
		return nothingExaminedError(opts, platforms)
	}
	if source != nil {
		if err := preflightPlatformOrigins(ctx, opts, platforms, patchInputs, capturedRoot); err != nil {
			return err
		}
	}

	// Display styled patching plan before starting
	plan := buildPatchingPlan(opts, platforms)
	fmt.Fprintln(os.Stderr, tui.RenderPatchingPlan(plan))

	// Create a shared progress channel for unified TUI display.
	// Buffered to prevent backpressure from the display blocking BuildKit.
	sharedProgressCh := make(chan *client.SolveStatus, 128)

	// Count how many platforms will be patched (not preserved) to know when to close the channel
	var patchingPlatformCount int32
	for _, p := range platforms {
		if !p.ShouldPreserve {
			patchingPlatformCount++
		}
	}
	var completedCount atomic.Int32
	var closeProgressOnce sync.Once

	sem := make(chan struct{}, runtime.NumCPU())
	g, gctx := errgroup.WithContext(ctx)

	// Start the unified progress display
	displayEg, displayCtx := errgroup.WithContext(ctx)
	common.DisplayProgress(displayCtx, displayEg, sharedProgressCh, opts.Progress)

	var mu sync.Mutex
	patchResults := []types.PatchResult{}
	vexByPlatform := make(map[string]*types.PlatformVEX)

	summaryMap := make(map[string]*types.MultiPlatformSummary)

	// Track if any platforms errored, and patch attempt/success stats (exclude preserved)
	var hasErrors bool
	var patchedAttempts int
	var patched, upToDate int
	var notApplied []string // platforms with fixes of which none could be applied

	for _, p := range platforms {
		// rebind
		p := p //nolint
		platformKey := buildkit.PlatformKey(p.Platform)
		platformLabel := buildkit.FormatPlatform(p.Platform)
		g.Go(func() error {
			select {
			case sem <- struct{}{}:
			case <-gctx.Done():
				return gctx.Err()
			}
			defer func() { <-sem }()

			if p.ShouldPreserve {
				// Every platform of the source must reach the output index, so a
				// platform that cannot be preserved fails the run.
				original, err := originalPlatformResult(gctx, opts, &p, sourceDescriptors[platformKey])
				if err != nil {
					return fmt.Errorf("preserve platform %s: %w", platformLabel, err)
				}
				mu.Lock()
				defer mu.Unlock()
				patchResults = append(patchResults, *original)
				summaryMap[platformKey] = &types.MultiPlatformSummary{
					Platform: platformLabel,
					Status:   "Not Patched",
					Ref:      sourceDisplayName(opts) + " (original reference)",
					Message:  preserveReason(opts, &p),
				}
				return nil
			}

			// When no report directory is provided, patch with empty report file
			reportFile := p.ReportFile
			if reportDir == "" {
				reportFile = ""
			}

			// Clear the shared VEX path so each platform build does not overwrite it.
			patchOpts := platformBuildOptions(opts, reportFile)

			// Count a real patch attempt (not preserved)
			mu.Lock()
			patchedAttempts++
			mu.Unlock()

			input := patchInputs[platformKey]
			var res *types.PatchResult
			err := input.reportErr
			if err == nil {
				res, err = patchPlatformImage(gctx, patchOpts, p, true, sharedProgressCh, input.updates,
					input.image, input.locator, input.annotations, capturedRoot)
				if err == nil && res == nil {
					err = errors.New("patching returned no result")
				}
			}

			// Track completion to know when to close shared channel
			if completedCount.Add(1) == patchingPlatformCount {
				closeProgressOnce.Do(func() { close(sharedProgressCh) })
			}

			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if errors.Is(err, errOriginIntegrity) {
					return fmt.Errorf("platform %s: %w", platformLabel, err)
				}
				if errors.Is(err, types.ErrNoUpdatesFound) {
					if res != nil && source != nil {
						res.PatchedDesc = sourceDescriptors[platformKey]
					}
					patchResults = append(patchResults, *res)
					markPlatformPreserved(platforms, platformKey)
					summaryMap[platformKey] = &types.MultiPlatformSummary{
						Platform: platformLabel,
						Status:   "Up-to-date",
						Ref:      sourceDisplayName(opts) + " (original)",
						Message:  "Already up-to-date",
					}
					upToDate++
					return nil
				}
				if errors.Is(err, common.ErrNothingApplied) {
					// The image index keeps the platform as it was, and says so.
					original, preserveErr := originalPlatformResult(gctx, opts, &p, sourceDescriptors[platformKey])
					if preserveErr != nil {
						return fmt.Errorf("preserve unpatched platform %s: %w", platformLabel, preserveErr)
					}
					patchResults = append(patchResults, *original)
					markPlatformPreserved(platforms, platformKey)
					summaryMap[platformKey] = &types.MultiPlatformSummary{
						Platform: platformLabel,
						Status:   "Not Patched",
						Ref:      sourceDisplayName(opts) + " (original reference)",
						Message:  err.Error(),
					}
					notApplied = append(notApplied, platformLabel+": "+strings.TrimPrefix(err.Error(), common.ErrNothingApplied.Error()+": "))
					return nil
				}

				status, message := "Error", err.Error()
				if ignoreError {
					// A timeout or cancellation is not one platform's failure.
					if ctxErr := gctx.Err(); ctxErr != nil {
						return ctxErr
					}
					original, preserveErr := originalPlatformResult(gctx, opts, &p, sourceDescriptors[platformKey])
					if preserveErr != nil {
						return fmt.Errorf("preserve failed platform %s: %w", platformLabel, preserveErr)
					}
					patchResults = append(patchResults, *original)
					markPlatformPreserved(platforms, platformKey)
					status, message = "Ignored", "Patch failed, original preserved: "+message
				}
				summaryMap[platformKey] = &types.MultiPlatformSummary{
					Platform: platformLabel,
					Status:   status,
					Ref:      "",
					Message:  message,
				}
				hasErrors = true
				// Continue processing other platforms
				return nil
			}

			patchResults = append(patchResults, *res)
			if res.VEX != nil {
				vexByPlatform[platformKey] = res.VEX
			}
			summaryMap[platformKey] = &types.MultiPlatformSummary{
				Platform: platformLabel,
				Status:   "Patched",
				Ref:      res.PatchedRef.String(),
				Message:  "Successfully patched",
			}
			patched++
			return nil
		})
	}

	// Origin-integrity, context and OCI source-preservation failures abort
	// remaining workers even with ignore-errors. Ordinary platform failures
	// were recorded above.
	if err := g.Wait(); err != nil {
		closeProgressOnce.Do(func() { close(sharedProgressCh) })
		_ = displayEg.Wait()
		return err
	}

	// Wait for the progress display to finish
	_ = displayEg.Wait()

	// Render the per-platform summary before any early error returns so users
	// can see which platforms failed and why.
	var summaries []tui.PlatformSummary
	for _, p := range platforms {
		platformKey := buildkit.PlatformKey(p.Platform)
		s := summaryMap[platformKey]
		if s != nil {
			ref := s.Ref
			if ref == "" {
				ref = "-"
			}
			summaries = append(summaries, tui.PlatformSummary{
				Platform: s.Platform,
				Status:   s.Status,
				Ref:      ref,
				Message:  s.Message,
			})
		}
	}
	fmt.Fprintln(os.Stderr, tui.RenderPatchSummary(summaries))

	// With strict error handling, fail if any platform encountered an error.
	if hasErrors && !ignoreError {
		return fmt.Errorf("one or more platform patches failed")
	}

	// As for a single-platform image, there is no patched image to push or load
	// when no platform was patched. A requested layout is still written if every
	// platform is current.
	if patched == 0 {
		slices.Sort(notApplied)
		switch {
		case hasErrors && upToDate == 0 && len(notApplied) == 0:
			return fmt.Errorf("all platform patches failed")
		case hasErrors:
			return fmt.Errorf("no platform was patched: %d of %d failed, and no output was written", patchedAttempts-upToDate-len(notApplied), patchedAttempts)
		case len(notApplied) > 0:
			return fmt.Errorf("%w, and no output was written: %s", common.ErrNothingApplied, strings.Join(notApplied, "; "))
		case upToDate == patchedAttempts && opts.OCIDir == "":
			return types.ErrNoUpdatesFound
		}
	}

	_, resolvedImage, resolvedPatchedTag, err := resolvePatchNames(opts)
	if err != nil {
		return err
	}

	patchedImage, err := reference.ParseNormalizedNamed(resolvedImage)
	if err != nil {
		return fmt.Errorf("failed to parse reference: %w", err)
	}

	patchedImageName, err := reference.WithTag(patchedImage, resolvedPatchedTag)
	if err != nil {
		return fmt.Errorf("failed to parse patched image name: %w", err)
	}

	var originalIndexAnnotations map[string]string
	if source != nil && source.Current != nil && source.Current.Index != nil {
		originalIndexAnnotations = source.Current.Index.Annotations
	}
	indexLineage := commonBaseIndexLineage(ctx, source, patchResults)

	if opts.Push {
		err = createMultiPlatformManifest(ctx, patchedImageName, patchResults, originalIndexAnnotations, indexLineage)
		if err != nil {
			return fmt.Errorf("manifest list creation failed: %w", err)
		}
	}

	if !opts.Push && opts.OCISource == nil {
		// Show push commands only for actually patched images (not preserved originals)
		log.Debugf("Total patch results: %d", len(patchResults))
		patchedOnlyResults := make([]types.PatchResult, 0)
		for _, result := range patchResults {
			// Only include results where the patched ref differs from original ref
			log.Debugf("Checking result: PatchedRef=%s, OriginalRef=%s", result.PatchedRef.String(), result.OriginalRef.String())
			if result.PatchedRef.String() != result.OriginalRef.String() {
				patchedOnlyResults = append(patchedOnlyResults, result)
			}
		}

		if len(patchedOnlyResults) > 0 {
			// Build push commands
			pushCommands := make([]string, len(patchedOnlyResults))
			for i, result := range patchedOnlyResults {
				pushCommands[i] = fmt.Sprintf("docker push %s", result.PatchedRef.String())
			}

			// Include all platforms (both patched and preserved) in the manifest create command
			refs := make([]string, len(patchResults))
			for i, result := range patchResults {
				if result.PatchedRef.String() != result.OriginalRef.String() {
					// Use the patched reference for actually patched platforms
					refs[i] = result.PatchedRef.String()
				} else {
					// Use the original reference with digest for preserved platforms
					original := result.OriginalRef
					if _, pinned := original.(reference.Digested); pinned {
						// The index digest is replaced by the platform's digest.
						original = reference.TrimNamed(original)
					}
					if result.PatchedDesc != nil && result.PatchedDesc.Digest.String() != "" {
						refs[i] = original.String() + "@" + result.PatchedDesc.Digest.String()
					} else {
						refs[i] = result.OriginalRef.String()
					}
				}
			}

			manifestCmd := fmt.Sprintf("docker buildx imagetools create --tag %s %s", patchedImageName.String(), strings.Join(refs, " "))

			// Render styled next steps
			nextSteps := tui.NextSteps{
				SuccessMessage:  "Image loaded successfully",
				PushCommands:    pushCommands,
				ManifestCommand: manifestCmd,
			}
			fmt.Fprintln(os.Stderr, tui.RenderNextSteps(nextSteps))
		}
	}

	// OCI layout input has no final manifest digests until the export below,
	// so writeOCIVEX writes its document after the export instead.
	if opts.OCISource == nil {
		if err := writeMultiPlatformVEX(platforms, vexByPlatform, opts.Format, opts.Output); err != nil {
			return err
		}
	}
	// Create OCI layout if requested and not pushing to registry
	if opts.OCIDir != "" && !opts.Push {
		exportOpts, err := ociExportOptions(ctx, opts, patchedImageName.String())
		if err != nil {
			return err
		}
		if source != nil {
			exportOpts.IndexAnnotations = multiPlatformIndexAnnotations(patchedImageName, originalIndexAnnotations, indexLineage, time.Now().UTC())
			exportOpts.PreservedSourceRef, err = immutableCurrentIndexReference(source)
			if err != nil {
				return fmt.Errorf("failed to identify immutable source for preserved platforms: %w", err)
			}
			// Export re-solves states that read their inputs by digest. Keep
			// the policy decision for the requested image applicable to them,
			// as each platform's patch solve did.
			exportOpts.SourcePolicy, err = authorizePinnedInput(ctx, exportOpts.SourcePolicy, image, slices.Collect(maps.Values(sourceImages))...)
			if err != nil {
				return err
			}
		}
		if opts.OCISource == nil {
			exportOpts.Atomic = ociDirAtomic && !pathExists(opts.OCIDir)
		}
		if err := buildkit.CreateOCILayoutFromResultsWithContext(ctx,
			opts.OCIDir,
			patchResults,
			platforms,
			exportOpts,
		); err != nil {
			log.Warnf("Failed to create OCI layout: %v", err)
			return fmt.Errorf("failed to create OCI layout: %w", err)
		}
	}

	if opts.OCIDir != "" && opts.OCISource != nil {
		return writeOCIVEX(ctx, opts, resultsInPlatformOrder(platforms, patchResults), patchedImageName.String())
	}
	return nil
}

// errNothingExamined means that a run selected no platform to patch, so it
// cannot say whether the image is up to date.
var errNothingExamined = errors.New("no platform was examined or patched")

func nothingExaminedError(opts *types.Options, platforms []types.PatchPlatform) error {
	reasons := make([]string, 0, len(platforms))
	for i := range platforms {
		reasons = append(reasons, fmt.Sprintf("%s (%s)", buildkit.FormatPlatform(platforms[i].Platform), preserveReason(opts, &platforms[i])))
	}
	return fmt.Errorf("%w for %s, and no output was written: %s", errNothingExamined, sourceDisplayName(opts), strings.Join(reasons, ", "))
}

// reportExaminedNothing reports whether a scan report has no information about
// the selected package types: it names no OS, as for a language-only image, or its
// OS packages were not scanned, and library packages were not selected.
func reportExaminedNothing(updates *unversioned.UpdateManifest, pkgTypes string) bool {
	return updates != nil && (strings.TrimSpace(updates.Metadata.OS.Type) == "" || updates.OSNotExamined) &&
		len(updates.OSUpdates) == 0 && !strings.Contains(pkgTypes, utils.PkgTypeLibrary)
}

// preserveReason says why a platform was selected for preservation.
func preserveReason(opts *types.Options, p *types.PatchPlatform) string {
	switch {
	case !canPatchPlatform(opts, &p.Platform):
		return "Unsupported patch platform"
	case opts.Report != "" && p.ReportFile != "":
		return "Scan report has no results for OS packages"
	case opts.Report != "":
		return "No scan report for platform"
	default:
		return "Not in --platform list"
	}
}

// originalPlatformResult describes a platform whose original manifest goes
// into the output unchanged. captured is the platform's descriptor in the
// captured source of a named image.
func originalPlatformResult(ctx context.Context, opts *types.Options, p *types.PatchPlatform, captured *ispec.Descriptor) (*types.PatchResult, error) {
	originalRef, _, _, err := resolvePatchNames(opts)
	if err != nil {
		return nil, err
	}
	if opts.OCISource != nil {
		return createOriginalImageResult(ctx, originalRef, p, opts.Image, opts.OCISource)
	}
	if captured == nil {
		return nil, errors.New("the original platform descriptor was not captured")
	}
	return &types.PatchResult{OriginalRef: originalRef, PatchedRef: originalRef, PatchedDesc: captured}, nil
}

// checkOCIDir runs before any platform is patched. For the --oci-dir export
// of a named image, it rejects a path that is not a directory of its own, such
// as "." or a parent of the current directory, and decides whether the export
// can be staged beside --oci-dir and published with a no-replace rename, so
// that a failed, timed out or canceled export never leaves a partial layout
// there. Otherwise, for example for an existing directory, a mount point, or a
// filesystem without that rename, the export writes into --oci-dir next to
// what it holds and removes what it added if it fails. Layout input is always
// published atomically and is not checked here.
func checkOCIDir(opts *types.Options) (bool, error) {
	if opts.OCIDir == "" || opts.Push || opts.OCISource != nil {
		return false, nil
	}
	if err := ocilayout.ValidateOutputDirectory(opts.OCIDir); err != nil {
		return false, err
	}
	staged, reason := buildkit.CanPublishOCILayoutAtomically(opts.OCIDir)
	if staged {
		log.Debugf("The OCI layout will be staged beside %s and published once complete", opts.OCIDir)
	} else {
		log.Debugf("The OCI layout will be written into %s in place: %v", opts.OCIDir, reason)
	}
	return staged, nil
}

// pathExists reports whether anything exists at path. The --oci-dir export
// writes in place if something, such as a VEX document, a working folder or
// TMPDIR inside it, or another bulk job, created --oci-dir after
// checkOCIDir checked it.
func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

// resolveOCIReportDirPlatform matches a report in a report directory to a
// layout platform. As with a single report, a report without platform
// metadata applies only when the layout has exactly one platform.
func resolveOCIReportDirPlatform(discovered []types.PatchPlatform, report *types.PatchPlatform) (types.PatchPlatform, error) {
	if strings.TrimSpace(report.Architecture) == "" {
		if len(discovered) != 1 {
			return types.PatchPlatform{}, fmt.Errorf("scan report has no platform metadata; it can only target an OCI image with one platform, not %d", len(discovered))
		}
		return discovered[0], nil
	}
	return resolveOCIPlatform(discovered, &report.Platform)
}

func platformsForSingleReport(
	discovered []types.PatchPlatform,
	target *types.PatchPlatform,
	reportFile string,
) ([]types.PatchPlatform, error) {
	resolved, err := resolveOCIPlatform(discovered, &target.Platform)
	if err != nil {
		return nil, err
	}
	if !isSupportedPatchPlatform(&resolved.Platform) {
		return nil, fmt.Errorf("unsupported scan report platform %q", buildkit.FormatPlatform(resolved.Platform))
	}
	targetKey := buildkit.PlatformKey(resolved.Platform)
	available := make([]string, 0, len(discovered))
	platforms := make([]types.PatchPlatform, 0, len(discovered))
	matched := false
	for _, platform := range discovered {
		platformCopy := platform
		key := buildkit.PlatformKey(platform.Platform)
		available = append(available, buildkit.FormatPlatform(platform.Platform))
		if key == targetKey {
			platformCopy.ReportFile = reportFile
			platformCopy.ShouldPreserve = false
			matched = true
		} else {
			platformCopy.ReportFile = ""
			platformCopy.ShouldPreserve = true
		}
		platforms = append(platforms, platformCopy)
	}
	if !matched {
		return nil, fmt.Errorf(
			"report target platform %s is not available in the selected OCI image; available platforms: %s",
			buildkit.FormatPlatform(resolved.Platform),
			strings.Join(available, ", "),
		)
	}
	return platforms, nil
}

// captureSelectedSourceAnnotations captures each patching platform's source
// annotations. A locally named index is read once for all of them through the
// operation's shared local source.
func captureSelectedSourceAnnotations(
	ctx context.Context, image string, local localSource, platforms []types.PatchPlatform,
	sourceImages map[string]string, sourceDescriptors map[string]*ispec.Descriptor,
) (map[string]map[string]string, error) {
	readLocal := localManifestAnnotations
	if local != nil {
		readLocal = local.ManifestAnnotations
	}
	sourceAnnotations := make(map[string]map[string]string, len(platforms))
	for _, p := range platforms {
		if p.ShouldPreserve {
			continue
		}
		key := buildkit.PlatformKey(p.Platform)
		annotations, err := captureSourceAnnotationsWith(ctx, image, sourceImages[key], sourceDescriptors[key], &p.Platform, readLocal)
		if err != nil {
			return nil, fmt.Errorf("capture source annotations for platform %s: %w", buildkit.FormatPlatform(p.Platform), err)
		}
		sourceAnnotations[key] = annotations
	}
	return sourceAnnotations, nil
}

// multiPlatformBaseImageLocator returns the BaseImage label for a patched child.
// Copa has always named the child of a locally inspected index by digest there,
// because BuildKit may not resolve a local tag for every platform. Other
// sources keep the supplied locator.
func multiPlatformBaseImageLocator(image string, current *buildkit.ImageSource, child string) string {
	if current != nil && !current.Registry {
		return child
	}
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return image
	}
	return named.String()
}

type multiPlatformSource struct {
	Current      *buildkit.ImageSource
	Base         *buildkit.ImageSource
	IndexLineage *types.SourceLineage
	// local and baseLocal read each locally named source's archive at most
	// once for the operation, bound to its captured root digest.
	local, baseLocal localSource
	// baseRead reads Base's children. It is nil unless Base came from another
	// repository, which is then read the same anonymous way it was resolved.
	baseRead indexMetadataReader
}

func captureMultiPlatformSource(ctx context.Context, image string) (*multiPlatformSource, error) {
	current, err := resolveImageSource(ctx, image)
	if err != nil {
		return nil, err
	}
	if current.Index == nil {
		// Report directories also support ordinary single-manifest images.
		// They have per-image origin metadata, but no original index claim.
		return &multiPlatformSource{Current: current, local: newLocalSource(current.Name, current.Descriptor.Digest)}, nil
	}
	return captureIndexSource(ctx, current)
}

// captureIndexSource also validates index origins when a one-child index is
// dispatched through the single-platform patch path.
func captureIndexSource(ctx context.Context, current *buildkit.ImageSource) (*multiPlatformSource, error) {
	return captureIndexSourceWithAccess(ctx, current, sourceAccess{resolve: resolveImageSource, readMetadata: readIndexChildMetadata})
}

func captureIndexSourceWithAccess(ctx context.Context, current *buildkit.ImageSource, access sourceAccess) (*multiPlatformSource, error) {
	if current.Index == nil {
		return nil, fmt.Errorf("source %s is not an image index", current.Name)
	}

	source := &multiPlatformSource{Current: current, local: newLocalSource(current.Name, current.Descriptor.Digest)}
	annotations := current.Index.Annotations
	_, hasKind := annotations[types.AnnotationPatchOriginKind]
	_, hasName := annotations[types.AnnotationPatchOriginName]
	_, hasDigest := annotations[types.AnnotationPatchOriginDigest]
	if !hasKind && !hasName && !hasDigest {
		// Legacy and deliberately omitted common origins are not recovery claims.
		// An unmarked index is only a candidate original; final aggregation
		// must verify unchanged children before publishing a common origin.
		if _, repatch := annotations[copaAnnotationKeyPrefix+".patched"]; !repatch {
			source.Base, source.baseLocal = current, source.local
			source.IndexLineage = &types.SourceLineage{Kind: types.PatchOriginImage, Name: current.Name, Digest: current.Descriptor.Digest}
		}
		return source, nil
	}

	recorded := sourceLineageFromAnnotations(annotations)
	if !recorded.Valid() {
		return nil, fmt.Errorf("%w: invalid origin metadata", errRecordedIndexOrigin)
	}
	pinned, err := immutableLineageReference(recorded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRecordedIndexOrigin, err)
	}
	// The recorded index comes from annotations anyone who can push the index
	// chooses. Read it with the caller's authority only in the index's own
	// repository, and anonymously from its registry anywhere else.
	anonymous := !sameOriginRepository(recorded.Name, current.Name)
	resolve := access.resolve
	if anonymous {
		resolve = resolveImageSourceAnonymously
	}
	base, err := resolve(ctx, pinned)
	if err != nil {
		if anonymous && errors.Is(err, buildkit.ErrAnonymousLookup) && ctx.Err() == nil {
			// Claim no common origin and recover none, as for an index whose
			// origin was deliberately omitted. The recorded target is not logged.
			log.Warnf("Not using the recorded original index of %s: it is in another repository that is not publicly readable", current.Name)
			return source, nil
		}
		return nil, fmt.Errorf("%w: resolve %s: %w", errRecordedIndexOrigin, pinned, &indexLookupError{error: err, source: current})
	}
	if base == nil || base.Index == nil || base.Descriptor.Digest != recorded.Digest {
		return nil, fmt.Errorf("%w: %s did not resolve to the recorded index", errRecordedIndexOrigin, pinned)
	}
	source.Base = base
	if anonymous {
		source.baseRead = readIndexChildMetadataAnonymously
	} else {
		source.baseLocal = newLocalSource(base.Name, base.Descriptor.Digest)
	}
	source.IndexLineage = recorded
	if err := validateRecordedIndexChildrenWithReader(ctx, source, access.readMetadata); err != nil {
		var lookup *indexLookupError
		if errors.As(err, &lookup) {
			err = &indexLookupError{error: err, source: current}
		}
		return nil, fmt.Errorf("%w: %w", errRecordedIndexOrigin, err)
	}
	return source, nil
}

func sourceLineageFromAnnotations(annotations map[string]string) *types.SourceLineage {
	return types.SourceLineageFromAnnotations(annotations)
}

func immutableLineageReference(lineage *types.SourceLineage) (string, error) {
	if !lineage.Valid() || lineage.Kind != types.PatchOriginImage {
		return "", errors.New("source lineage is incomplete")
	}
	name, err := reference.ParseNormalizedNamed(lineage.Name)
	if err != nil {
		return "", err
	}
	pinned, err := reference.WithDigest(reference.TrimNamed(name), lineage.Digest)
	if err != nil {
		return "", err
	}
	return pinned.String(), nil
}

func immutableCurrentIndexReference(source *multiPlatformSource) (reference.Canonical, error) {
	if source == nil || source.Current == nil {
		return nil, nil
	}
	if err := source.Current.Descriptor.Digest.Validate(); err != nil {
		return nil, fmt.Errorf("current index digest is invalid: %w", err)
	}
	name, err := reference.ParseNormalizedNamed(source.Current.Name)
	if err != nil {
		return nil, err
	}
	pinned, err := reference.WithDigest(reference.TrimNamed(name), source.Current.Descriptor.Digest)
	if err != nil {
		return nil, err
	}
	return pinned, nil
}

func sourcePlatformDescriptor(source *buildkit.ImageSource, platform *ispec.Platform) (*ispec.Descriptor, error) {
	if source == nil || platform == nil {
		return nil, errors.New("source and platform are required")
	}
	if source.Index != nil {
		return source.PlatformDescriptor(platform)
	}
	descriptor := source.Descriptor
	descriptor.Platform = platform
	return &descriptor, nil
}

func platformSourceReference(source *buildkit.ImageSource, platform *ispec.Platform) (string, error) {
	if source == nil {
		return "", errors.New("source is nil")
	}
	descriptor, err := sourcePlatformDescriptor(source, platform)
	if err != nil {
		return "", err
	}
	name, err := reference.ParseNormalizedNamed(source.Name)
	if err != nil {
		return "", err
	}
	pinned, err := reference.WithDigest(reference.TrimNamed(name), descriptor.Digest)
	if err != nil {
		return "", err
	}
	return pinned.String(), nil
}

func commonBaseIndexLineage(ctx context.Context, source *multiPlatformSource, items []types.PatchResult) *types.SourceLineage {
	if source == nil || source.Base == nil || !source.IndexLineage.Valid() || len(items) == 0 {
		log.Debug("Omitting index source lineage: source index identity is incomplete")
		return nil
	}
	for i := range items {
		item := &items[i]
		if item.PatchedDesc == nil || item.PatchedDesc.Platform == nil {
			log.Debug("Omitting index source lineage: result descriptor platform is unavailable")
			return nil
		}
		expected, err := source.Base.PlatformDescriptor(item.PatchedDesc.Platform)
		if err != nil {
			log.Debugf("Omitting index source lineage: source descriptor for platform %s is unavailable: %v", buildkit.FormatPlatform(*item.PatchedDesc.Platform), err)
			return nil
		}

		patched := item.PatchedState != nil || (item.PatchedRef != nil && item.OriginalRef != nil && item.PatchedRef.String() != item.OriginalRef.String())
		if patched {
			lineage := sourceLineageFromAnnotations(item.PatchedDesc.Annotations)
			if !lineage.Valid() || lineage.Kind != source.IndexLineage.Kind ||
				!sameOriginRepository(lineage.Name, source.IndexLineage.Name) ||
				(lineage.Digest != expected.Digest && lineage.Digest != source.IndexLineage.Digest) {
				log.Debugf("Omitting index source lineage: patched platform %s does not map to source descriptor %s", buildkit.FormatPlatform(*item.PatchedDesc.Platform), expected.Digest)
				return nil
			}
			continue
		}
		if item.PatchedDesc.Digest == expected.Digest {
			if !unpatchedIndexChild(ctx, source.baseLocal, source.Base, expected, source.baseRead) {
				log.Debugf("Omitting index source lineage: unchanged platform %s has unverified original ancestry", buildkit.FormatPlatform(*item.PatchedDesc.Platform))
				return nil
			}
			continue
		}
		// Preserved descriptor annotations are unverified ancestry assertions.
		// Only unchanged original bytes establish this child's common origin.
		log.Debugf("Omitting index source lineage: preserved platform %s differs from original descriptor %s", buildkit.FormatPlatform(*item.PatchedDesc.Platform), expected.Digest)
		return nil
	}
	lineage := *source.IndexLineage
	return &lineage
}

// platformBuildOptions copies opts for one platform build in a multi-platform run.
// Output is cleared so the platform build does not write the shared VEX path.
// The multi-platform document is written once after every platform finishes.
func platformBuildOptions(opts *types.Options, reportFile string) *types.Options {
	patchOpts := *opts
	patchOpts.Report = reportFile
	patchOpts.Output = ""
	return &patchOpts
}

// writeMultiPlatformVEX writes one VEX document for patched platforms.
// Products follow platforms. Platforms with no map entry are omitted.
// Nothing is written when output is empty or the map has no entries.
func writeMultiPlatformVEX(platforms []types.PatchPlatform, vexByPlatform map[string]*types.PlatformVEX, format, output string) error {
	if output == "" {
		return nil
	}

	images := make([]vex.ImageUpdates, 0, len(vexByPlatform))
	for _, p := range platforms {
		vexData := vexByPlatform[buildkit.PlatformKey(p.Platform)]
		if vexData == nil || vexData.Updates == nil {
			continue
		}
		images = append(images, vex.ImageUpdates{
			Updates:          vexData.Updates,
			PkgType:          vexData.PkgType,
			PatchedImageName: vexData.NameDigestOrTag,
		})
	}
	if len(images) == 0 {
		return nil
	}
	return vex.TryOutputMultiVexDocument(images, format, output)
}

func markPlatformPreserved(platforms []types.PatchPlatform, targetKey string) {
	for i := range platforms {
		if buildkit.PlatformKey(platforms[i].Platform) == targetKey {
			platforms[i].ShouldPreserve = true
			return
		}
	}
}

// buildPatchingPlan creates a PatchingPlan from the options and platforms.
func buildPatchingPlan(opts *types.Options, platforms []types.PatchPlatform) tui.PatchingPlan {
	var targetPlatforms []string
	var preservedPlatforms []string

	for _, p := range platforms {
		platformStr := p.String() // Includes variant for ARM platforms
		if p.ShouldPreserve {
			preservedPlatforms = append(preservedPlatforms, platformStr)
		} else {
			targetPlatforms = append(targetPlatforms, platformStr)
		}
	}

	targetStr := strings.Join(targetPlatforms, ", ")
	if len(targetPlatforms) == 0 {
		targetStr = "no platforms"
	}

	// Use the same resolution logic as the actual patching to get accurate name
	patchedName := opts.Image + "-patched" // fallback
	if _, imageName, tag, err := resolvePatchNames(opts); err == nil {
		patchedName = fmt.Sprintf("%s:%s", imageName, tag)
	}

	return tui.PatchingPlan{
		TargetPlatform:     targetStr,
		PatchedImageName:   patchedName,
		PreservedPlatforms: preservedPlatforms,
	}
}

func sameOriginRepository(left, right string) bool {
	return buildkit.SameRepository(left, right)
}

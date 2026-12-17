package patch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	buildkitclient "github.com/moby/buildkit/client"
	"github.com/moby/buildkit/util/progress/progressui"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/tui"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// for testing.
var (
	bkNewClient = buildkit.NewClient
	listWorkers = func(ctx context.Context, client *buildkitclient.Client) ([]*buildkitclient.WorkerInfo, error) {
		return client.ListWorkers(ctx)
	}
	runPatch = patchWithContext
)

// After a timeout or cancellation, Patch waits up to shutdownGracePeriod for
// the patch to stop, so its deferred cleanup removes temporary directories and
// staging output before the process exits. shutdownNoticeDelay is how long it
// waits before telling the user it is still shutting down.
var (
	shutdownGracePeriod = 30 * time.Second
	shutdownNoticeDelay = 1 * time.Second
)

// Patch command applies package updates to an OCI image given a vulnerability report for a given set of options.
func Patch(ctx context.Context, opts *types.Options) error {
	allowedProgressModes := map[string]struct{}{
		"auto":    {},
		"plain":   {},
		"tty":     {},
		"quiet":   {},
		"rawjson": {},
	}
	if _, ok := allowedProgressModes[string(opts.Progress)]; !ok {
		log.Warnf("Invalid value for --progress: %q. Allowed values are 'auto', 'plain' 'tty', 'quiet' or 'rawjson'. Defaulting to 'auto'.", string(opts.Progress))
		opts.Progress = progressui.DisplayMode("auto")
	}
	// Create timeout context
	timeoutCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	ch := make(chan error, 1)

	run := runPatch
	go func() {
		ch <- run(timeoutCtx, opts)
		close(ch)
	}()
	select {
	case err := <-ch:
		if err != nil {
			// Display styled error
			fmt.Fprintln(os.Stderr, tui.RenderError(getErrorInfo(err)))
		}
		return err
	case <-timeoutCtx.Done():
		canceled := ctx.Err() == context.Canceled
		finished, err := waitForPatchShutdown(ch, canceled)
		// The patch can finish on its own just as the deadline passes. Report
		// that outcome rather than a timeout. Other errors here are usually
		// the cancellation itself, which is reported below.
		if finished && (err == nil || errors.Is(err, types.ErrNoUpdatesFound)) {
			return err
		}

		// Check if this was a cancellation (Ctrl+C) or actual timeout
		if canceled {
			// Parent context was canceled (user pressed Ctrl+C)
			fmt.Fprintln(os.Stderr, tui.RenderError(tui.ErrorInfo{
				Title:   "Operation Canceled",
				Message: "Patch was canceled by user",
				Hint:    "",
			}))
			return context.Canceled
		}

		// Actual timeout
		err = fmt.Errorf("patch exceeded timeout %v", opts.Timeout)
		fmt.Fprintln(os.Stderr, tui.RenderError(tui.ErrorInfo{
			Title:   "Operation Timed Out",
			Message: fmt.Sprintf("Patch exceeded timeout of %v", opts.Timeout),
			Hint:    "Try increasing timeout with --timeout flag (e.g., --timeout 10m)",
		}))
		return err
	}
}

// waitForPatchShutdown waits for the canceled patch goroutine to return, so its
// deferred cleanup runs before the caller exits. It returns true and the
// patch's result if the patch returned, or false after shutdownGracePeriod. The CLI
// quits at once on a second Ctrl+C.
func waitForPatchShutdown(done <-chan error, canceled bool) (bool, error) {
	grace := time.NewTimer(shutdownGracePeriod)
	defer grace.Stop()
	notice := time.NewTimer(shutdownNoticeDelay)
	defer notice.Stop()
	for {
		select {
		case err := <-done:
			return true, err
		case <-notice.C:
			// A timeout leaves the first Ctrl+C unused, so the CLI needs two.
			hint := "press Ctrl+C twice to quit immediately"
			if canceled {
				hint = "press Ctrl+C again to quit immediately"
			}
			log.Warnf("Waiting for the patch to stop and remove temporary files (at most %v); %s", shutdownGracePeriod, hint)
		case <-grace.C:
			log.Warnf("Patch did not stop within %v; temporary files or a staging directory may remain", shutdownGracePeriod)
			return false, nil
		}
	}
}

// patchWithContext orchestrates the main patching workflow.
func patchWithContext(ctx context.Context, opts *types.Options) error {
	// A source policy can select a different registry or daemon input. Layout
	// input is read only from the layout, where Image only selects an image,
	// so the policy applies to its tooling sources but not to that selector.
	var err error
	if opts.InputOCILayout == "" {
		opts, err = policyPatchOptions(ctx, opts)
		if err != nil {
			return err
		}
	}
	image := opts.Image
	// Configure EOL API if provided
	if opts.EOLAPIBaseURL != "" {
		utils.SetEOLAPIBaseURL(opts.EOLAPIBaseURL)
		log.Debugf("Configured EOL API base URL: %s", opts.EOLAPIBaseURL)
	}

	reportPath := opts.Report
	targetPlatforms := opts.Platforms
	pkgTypes := opts.PkgTypes

	if opts.InputOCILayout != "" {
		if opts.OCIDir == "" {
			return fmt.Errorf("--input-oci-layout requires --oci-dir")
		}
		if opts.Push {
			return fmt.Errorf("--input-oci-layout cannot be used with --push")
		}
		if opts.Loader != "" {
			return fmt.Errorf("--input-oci-layout cannot be used with --loader")
		}
		source, err := ocilayout.Open(ctx, opts.InputOCILayout, opts.OCIDir, image)
		if err != nil {
			return err
		}
		if err := source.ValidateTempDir(os.TempDir()); err != nil {
			return err
		}
		for _, path := range []string{opts.Output, opts.WorkingFolder} {
			if err := source.ValidateWritePath(path); err != nil {
				return err
			}
			if err := ocilayout.ValidateOutputWritePath(opts.OCIDir, path); err != nil {
				return err
			}
		}
		if opts.Output != "" {
			// The VEX writer stages a new file beside its destination. Use the
			// resolved parent so that link/.. cannot stage it in the input.
			output, err := ocilayout.CanonicalNewPath(opts.Output)
			if err != nil {
				return fmt.Errorf("resolve VEX output path %q: %w", opts.Output, err)
			}
			opts.Output = output
			if err := source.ValidateNotInputFile(opts.Output); err != nil {
				return err
			}
			// VEX is written only for updates from a report; a run without one
			// ignores the VEX output and format, as with registry images.
			if opts.Report != "" {
				if err := validateOCIVEXDestination(opts.Output, opts.Format); err != nil {
					return err
				}
			}
		}
		opts.OCISource = source
		opts.Image = ""
		if source.Reference != nil {
			opts.Image = source.Reference.String()
		}
		image = opts.Image
		if _, _, _, err := resolvePatchNames(opts); err != nil {
			return err
		}
	}

	// Parse and validate package types early
	pkgTypesList, err := parsePkgTypes(pkgTypes)
	if err != nil {
		return fmt.Errorf("invalid package types: %w", err)
	}

	// Validate that library package types require a scanner report
	reportProvided := reportPath != ""
	if err := validateLibraryPkgTypesRequireReport(pkgTypesList, reportProvided); err != nil {
		return err
	}

	if opts.DryRun && !reportProvided {
		return fmt.Errorf("--dry-run requires a vulnerability report (--report) to build a patch plan")
	}

	// Handle empty report path - check if image is manifest list or single platform
	if reportPath == "" {
		// Discover platforms from the image reference to determine if it's multi-platform
		discoveredPlatforms, err := discoverPlatformsForOptions(ctx, opts)
		if err != nil {
			if opts.OCISource != nil {
				return fmt.Errorf("discover platforms in OCI layout input: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Failed to discover platforms - treat as single-platform image
			log.Warnf("Failed to discover platforms for image %s (treating as single-platform): %v", image, err)
			if len(targetPlatforms) > 0 {
				log.Info("Platform flag ignored when platform discovery fails")
			}

			// Fallback to default platform
			defaultPlatform := common.GetDefaultLinuxPlatform()
			patchPlatform := types.PatchPlatform{
				Platform:       defaultPlatform,
				ReportFile:     "",
				ShouldPreserve: false,
			}

			displaySingleArchPlan(opts, &patchPlatform)
			result, err := patchSingleArchImage(ctx, opts, patchPlatform, false, nil)
			if result != nil {
				logPatchSummary(result.Summary)
			}
			if err == nil && result != nil && result.PatchedRef != nil {
				log.Infof("Patched image (%s): %s\n", patchPlatform.OS+"/"+patchPlatform.Architecture, result.PatchedRef)
			}
			if err == nil || (opts.OCISource != nil && errors.Is(err, types.ErrNoUpdatesFound)) {
				patchPlatform.ShouldPreserve = errors.Is(err, types.ErrNoUpdatesFound)
				err = exportSinglePlatformOCI(ctx, opts, result, &patchPlatform)
			}
			return err
		}

		if len(discoveredPlatforms) <= 1 {
			// Single-platform image or multi-platform with only one valid platform
			log.Debugf("Detected single-platform image or multi-platform with single valid platform")
			if len(targetPlatforms) > 0 {
				if opts.OCISource != nil {
					if _, err := filterOCIPlatforms(discoveredPlatforms, targetPlatforms); err != nil {
						return err
					}
				} else {
					log.Info("Platform flag ignored for single-platform image")
				}
			}

			var patchPlatform types.PatchPlatform
			if len(discoveredPlatforms) == 1 {
				// Use the discovered platform from the manifest
				patchPlatform = discoveredPlatforms[0]
				log.Debugf("Using discovered platform from manifest: %s/%s", patchPlatform.OS, patchPlatform.Architecture)
			} else {
				// No platforms discovered, use default
				defaultPlatform := common.GetDefaultLinuxPlatform()
				patchPlatform = types.PatchPlatform{
					Platform:       defaultPlatform,
					ReportFile:     "",
					ShouldPreserve: false,
				}
			}

			if err := rejectPatchedOCITargets(ctx, opts.OCISource, []types.PatchPlatform{patchPlatform}); err != nil {
				return err
			}
			displaySingleArchPlan(opts, &patchPlatform)
			result, err := patchSingleArchImage(ctx, opts, patchPlatform, false, nil)
			if result != nil {
				logPatchSummary(result.Summary)
			}
			if err == nil && result != nil && result.PatchedRef != nil {
				log.Infof("Patched image (%s): %s\n", patchPlatform.OS+"/"+patchPlatform.Architecture, result.PatchedRef)
			}
			if err == nil || (opts.OCISource != nil && errors.Is(err, types.ErrNoUpdatesFound)) {
				patchPlatform.ShouldPreserve = errors.Is(err, types.ErrNoUpdatesFound)
				err = exportSinglePlatformOCI(ctx, opts, result, &patchPlatform)
			}
			return err
		}

		log.Debugf("Detected multi-platform image with %d platforms", len(discoveredPlatforms))
		return patchMultiPlatformImage(ctx, opts, discoveredPlatforms)
	}

	// Check if reportPath exists
	if _, err := os.Stat(reportPath); os.IsNotExist(err) {
		return fmt.Errorf("report path %s does not exist", reportPath)
	}

	// Get file info to determine if it's a file or directory
	f, err := os.Stat(reportPath)
	if err != nil {
		return fmt.Errorf("failed to stat report path %s: %w", reportPath, err)
	}

	if f.IsDir() {
		// Handle directory - multi-platform patching
		log.Debugf("Using report directory: %s", reportPath)
		if len(targetPlatforms) > 0 {
			log.Info("Platform flag ignored when report directory is provided")
		}
		if opts.DryRun {
			return dryRunReportDir(ctx, opts, reportPath)
		}
		// For report directory, we pass nil as discoveredPlatforms - the function will discover them internally
		return patchMultiPlatformImage(ctx, opts, nil)
	}
	// Handle file - single-platform patching
	log.Debugf("Using report file: %s", reportPath)
	var parsedUpdates *unversioned.UpdateManifest
	if len(targetPlatforms) == 0 || opts.OCISource != nil {
		parsedUpdates, err = report.TryParseScanReportWithToolchain(reportPath, opts.Scanner, pkgTypes, opts.LibraryPatchLevel, opts.ToolchainPatchLevel)
		if err != nil {
			return err
		}
	}
	var patchPlatform types.PatchPlatform
	if opts.OCISource != nil {
		discoveredPlatforms, discoverErr := discoverPlatformsForOptions(ctx, opts)
		if discoverErr != nil {
			return fmt.Errorf("discover platforms in OCI layout input: %w", discoverErr)
		}
		patchPlatform, err = resolveOCIReportPlatform(discoveredPlatforms, targetPlatforms, parsedUpdates)
		if err != nil {
			return err
		}
		if opts.DryRun {
			return dryRunSingleReport(opts, &patchPlatform, parsedUpdates)
		}
		if len(discoveredPlatforms) > 1 {
			platforms, prepareErr := platformsForSingleReport(discoveredPlatforms, &patchPlatform, reportPath)
			if prepareErr != nil {
				return prepareErr
			}
			return patchPreparedMultiPlatformImage(ctx, opts, platforms)
		}
	} else {
		patchPlatform, err = resolveSingleReportPlatformWithUpdates(targetPlatforms, parsedUpdates)
		if err != nil {
			return err
		}
	}
	if opts.DryRun {
		return dryRunSingleReport(opts, &patchPlatform, parsedUpdates)
	}
	if err := rejectPatchedOCITargets(ctx, opts.OCISource, []types.PatchPlatform{patchPlatform}); err != nil {
		return err
	}
	displaySingleArchPlan(opts, &patchPlatform)
	result, err := patchSingleArchImageWithUpdates(ctx, opts, patchPlatform, false, nil, parsedUpdates)
	if result != nil {
		logPatchSummary(result.Summary)
	}
	if err == nil && result != nil && result.PatchedRef != nil {
		log.Infof("Patched image (%s): %s\n", patchPlatform.OS+"/"+patchPlatform.Architecture, result.PatchedRef.String())
	}
	if err == nil || (opts.OCISource != nil && errors.Is(err, types.ErrNoUpdatesFound)) {
		patchPlatform.ShouldPreserve = errors.Is(err, types.ErrNoUpdatesFound)
		err = exportSinglePlatformOCI(ctx, opts, result, &patchPlatform)
	}
	return err
}

func dryRunSingleReport(opts *types.Options, patchPlatform *types.PatchPlatform, parsedUpdates *unversioned.UpdateManifest) error {
	prepared, prepErr := preparePatchUpdates(opts, patchPlatform, parsedUpdates)
	if prepErr != nil {
		return prepErr
	}
	plan := BuildPatchPlan(opts.Image, buildkit.FormatPlatform(patchPlatform.Platform), prepared, opts.ToolchainPatchLevel)
	return WritePatchPlan(os.Stdout, plan)
}

func dryRunReportDir(ctx context.Context, opts *types.Options, reportDir string) error {
	pkgTypes := opts.PkgTypes
	if pkgTypes == "" {
		pkgTypes = utils.PkgTypeOS
	}
	pkgTypesList, err := parsePkgTypes(pkgTypes)
	if err != nil {
		return fmt.Errorf("invalid package types: %w", err)
	}
	libraryOnly := !shouldIncludeOSUpdates(pkgTypesList)
	var available []types.PatchPlatform
	if opts.OCISource != nil {
		available, err = discoverPlatformsForOptions(ctx, opts)
		if err != nil {
			return err
		}
	}
	seen := map[string]bool{}

	entries, err := os.ReadDir(reportDir)
	if err != nil {
		return err
	}

	plans := make([]*PatchPlan, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		filePath := filepath.Join(reportDir, entry.Name())
		parsedUpdates, parseErr := report.TryParseScanReportWithToolchain(filePath, opts.Scanner, pkgTypes, opts.LibraryPatchLevel, opts.ToolchainPatchLevel)
		if parseErr != nil {
			return fmt.Errorf("error parsing report %s: %w", filePath, parseErr)
		}
		if parsedUpdates == nil {
			return fmt.Errorf("empty scan report %s", filePath)
		}
		osType := parsedUpdates.Metadata.OS.Type
		if !buildkit.ReportOSSupported(osType, opts.OCISource != nil, libraryOnly) {
			if opts.OCISource != nil {
				return fmt.Errorf("unsupported scan report OS %q in report %s", osType, filePath)
			}
			continue
		}
		var patchPlatform types.PatchPlatform
		if opts.OCISource != nil {
			patchPlatform, err = resolveOCIReportPlatform(available, nil, parsedUpdates)
		} else {
			if parsedUpdates.Metadata.Config.Arch == "" {
				return fmt.Errorf("report %s has no platform metadata", filePath)
			}
			patchPlatform, err = resolveSingleReportPlatformWithUpdates(nil, parsedUpdates)
		}
		if err != nil {
			return fmt.Errorf("report %s: %w", filePath, err)
		}
		key := buildkit.PlatformKey(patchPlatform.Platform)
		if seen[key] {
			return fmt.Errorf("multiple reports target platform %s", buildkit.FormatPlatform(patchPlatform.Platform))
		}
		seen[key] = true
		patchPlatform.ReportFile = filePath
		pOpts := *opts
		pOpts.Report = filePath
		prepared, prepErr := preparePatchUpdates(&pOpts, &patchPlatform, parsedUpdates)
		if prepErr != nil {
			return prepErr
		}
		plans = append(plans, BuildPatchPlan(opts.Image, buildkit.FormatPlatform(patchPlatform.Platform), prepared, opts.ToolchainPatchLevel))
	}
	if len(plans) == 0 {
		return fmt.Errorf("no vulnerability reports found in directory %s", reportDir)
	}
	return WritePatchPlans(os.Stdout, plans)
}

func discoverPlatformsForOptions(ctx context.Context, opts *types.Options) ([]types.PatchPlatform, error) {
	if opts.OCISource == nil {
		return buildkit.DiscoverPlatformsFromReferenceWithContext(ctx, opts.Image)
	}
	discovered, err := opts.OCISource.Platforms(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]types.PatchPlatform, 0, len(discovered))
	hasPatchTarget := false
	for _, platform := range discovered {
		supported := isSupportedPatchPlatform(&platform)
		hasPatchTarget = hasPatchTarget || supported
		result = append(result, types.PatchPlatform{Platform: platform, ShouldPreserve: !supported})
	}
	if !hasPatchTarget {
		return nil, fmt.Errorf("no supported patch platforms found in selected OCI image")
	}
	return result, nil
}

// exportSinglePlatformOCI writes the OCI layout for a single-platform patch of
// OCI layout input. Named single-platform images keep their existing behavior:
// they are loaded into the local runtime and --oci-dir is not written for them.
func exportSinglePlatformOCI(ctx context.Context, opts *types.Options, result *types.PatchResult, platform *types.PatchPlatform) error {
	if opts.OCISource == nil || opts.OCIDir == "" || opts.Push || result == nil {
		return nil
	}
	_, outputName, outputTag, err := resolvePatchNames(opts)
	if err != nil {
		return err
	}
	outputReference := outputName + ":" + outputTag
	exportOpts, err := ociExportOptions(ctx, opts, outputReference)
	if err != nil {
		return err
	}
	if err := buildkit.CreateOCILayoutFromResultsWithOptions(
		opts.OCIDir,
		[]types.PatchResult{*result},
		[]types.PatchPlatform{*platform},
		exportOpts,
	); err != nil {
		return fmt.Errorf("failed to create OCI layout: %w", err)
	}
	return writeOCIVEX(ctx, opts, []types.PatchResult{*result}, outputReference)
}

func resolveSingleReportPlatformWithUpdates(targetPlatforms []string, updates *unversioned.UpdateManifest) (types.PatchPlatform, error) {
	if len(targetPlatforms) > 1 {
		return types.PatchPlatform{}, fmt.Errorf("a single report file can target only one platform; got %d: %s", len(targetPlatforms), strings.Join(targetPlatforms, ", "))
	}

	platform := common.GetDefaultLinuxPlatform()
	if len(targetPlatforms) == 1 {
		target := targetPlatforms[0]
		parsed, err := platforms.Parse(target)
		if err != nil {
			return types.PatchPlatform{}, fmt.Errorf("parse platform %q: %w", target, err)
		}
		platform = platforms.Normalize(parsed)
		if !isSupportedPatchPlatform(&platform) {
			return types.PatchPlatform{}, fmt.Errorf("unsupported platform %q; valid platforms: %s", target, strings.Join(validPlatforms, ", "))
		}
	} else if updates != nil {
		reportArch := strings.TrimSpace(updates.Metadata.Config.Arch)
		if reportArch != "" {
			platform = platforms.Normalize(ocispec.Platform{
				OS:           LINUX,
				Architecture: reportArch,
				Variant:      strings.TrimSpace(updates.Metadata.Config.Variant),
			})
			if !isSupportedPatchPlatform(&platform) {
				return types.PatchPlatform{}, fmt.Errorf("unsupported scan report platform %q; valid platforms: %s", platforms.Format(platform), strings.Join(validPlatforms, ", "))
			}
		}
	}
	if platform.OS != LINUX {
		platform.OS = LINUX
	}

	return types.PatchPlatform{Platform: platform}, nil
}

// logPatchSummary prints the patch summary if available.
func logPatchSummary(summary *unversioned.PatchSummary) {
	if summary == nil {
		return
	}
	log.Infof("Patch Summary: %d total, %d patched, %d skipped", summary.Total, summary.Patched, summary.Skipped)
}

// displaySingleArchPlan shows a patching plan for single-arch images.
func displaySingleArchPlan(opts *types.Options, platform *types.PatchPlatform) {
	// Use the same resolution logic as the actual patching to get accurate name
	patchedName := opts.Image + "-patched" // fallback
	if _, imageName, tag, err := resolvePatchNames(opts); err == nil {
		patchedName = fmt.Sprintf("%s:%s", imageName, tag)
	}

	plan := tui.PatchingPlan{
		TargetPlatform:     platform.String(),
		PatchedImageName:   patchedName,
		PreservedPlatforms: nil,
	}
	fmt.Fprintln(os.Stderr, tui.RenderPatchingPlan(plan))
}

// getErrorInfo maps common errors to styled error info.
func getErrorInfo(err error) tui.ErrorInfo {
	errStr := err.Error()

	// Check for common error patterns and provide helpful hints
	switch {
	case containsIgnoreCase(errStr, "no updates found"):
		return tui.ErrorInfo{
			Title:   "No Updates Available",
			Message: "No package updates were found for the specified vulnerabilities",
			Hint:    "The image may already be up-to-date or the vulnerabilities may not have fixes available",
		}
	case containsIgnoreCase(errStr, "failed to connect") || containsIgnoreCase(errStr, "connection refused"):
		return tui.ErrorInfo{
			Title:   "Connection Failed",
			Message: errStr,
			Hint:    "Check that BuildKit is running (docker buildx create --use) and accessible",
		}
	case containsIgnoreCase(errStr, "not found") || containsHTTPStatus(errStr, "404"):
		return tui.ErrorInfo{
			Title:   "Resource Not Found",
			Message: errStr,
			Hint:    "Check that the image name is correct and accessible",
		}
	case containsIgnoreCase(errStr, "unauthorized") || containsHTTPStatus(errStr, "401"):
		return tui.ErrorInfo{
			Title:   "Authentication Failed",
			Message: errStr,
			Hint:    "Try logging in with 'docker login' first",
		}
	case containsIgnoreCase(errStr, "EOL") || containsIgnoreCase(errStr, "end of life"):
		return tui.ErrorInfo{
			Title:   "End of Life OS Detected",
			Message: errStr,
			Hint:    "Consider upgrading to a supported OS version",
		}
	default:
		return tui.ErrorInfo{
			Title:   "Patch Failed",
			Message: errStr,
			Hint:    "",
		}
	}
}

// containsHTTPStatus reports whether s mentions the HTTP status code as its own
// token. A plain substring match would also hit digests and other hex strings
// (for example "sha256:...a401b..."), which are common in registry errors.
func containsHTTPStatus(s, code string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], code)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(code)
		if (start == 0 || !isWordByte(s[start-1])) && (end == len(s) || !isWordByte(s[end])) {
			return true
		}
		i = start + 1
	}
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// containsIgnoreCase checks if s contains substr (case-insensitive).
func containsIgnoreCase(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func resolveOCIReportPlatform(discovered []types.PatchPlatform, targets []string, updates *unversioned.UpdateManifest) (types.PatchPlatform, error) {
	// Platform resolution uses only the report's architecture, so a report for
	// another OS family, such as Windows, would otherwise select the Linux
	// sibling. Apply the strict report-directory rule; OS-less reports, such as
	// language-only ones, remain valid.
	if updates != nil {
		if osType := strings.TrimSpace(updates.Metadata.OS.Type); osType != "" && !buildkit.IsSupportedOSType(osType) {
			return types.PatchPlatform{}, fmt.Errorf("unsupported scan report OS %q", osType)
		}
	}
	if len(targets) == 0 && (updates == nil || strings.TrimSpace(updates.Metadata.Config.Arch) == "") {
		if len(discovered) != 1 {
			return types.PatchPlatform{}, fmt.Errorf("scan report has no platform metadata; use --platform to select one of %d OCI image platforms", len(discovered))
		}
		return discovered[0], nil
	}
	var resolved types.PatchPlatform
	if len(targets) > 0 {
		selected, err := filterOCIPlatforms(discovered, targets)
		if err != nil {
			return types.PatchPlatform{}, err
		}
		if len(selected) != 1 {
			return types.PatchPlatform{}, fmt.Errorf("a single report file can target only one platform; got %d after resolving: %s", len(selected), strings.Join(targets, ", "))
		}
		resolved = selected[0]
	} else {
		target, err := resolveSingleReportPlatformWithUpdates(nil, updates)
		if err != nil {
			return types.PatchPlatform{}, err
		}
		resolved, err = resolveOCIPlatform(discovered, &target.Platform)
		if err != nil {
			return types.PatchPlatform{}, err
		}
	}
	if len(targets) > 0 && updates != nil && strings.TrimSpace(updates.Metadata.Config.Arch) != "" {
		reportTarget, err := resolveSingleReportPlatformWithUpdates(nil, updates)
		if err != nil {
			return types.PatchPlatform{}, err
		}
		reportMatch, err := resolveOCIPlatform([]types.PatchPlatform{resolved}, &reportTarget.Platform)
		if err != nil {
			return types.PatchPlatform{}, fmt.Errorf("report platform conflicts with --platform: %w", err)
		}
		resolved = reportMatch
	}
	return resolved, nil
}

// ociExportOptions configures an OCI layout export to resolve sources like the
// patch solve: the same BuildKit connection options and the same source policy.
func ociExportOptions(ctx context.Context, opts *types.Options, outputReference string) (buildkit.OCILayoutExportOptions, error) {
	compression := opts.Compression
	if compression == "" {
		compression = DefaultLocalExportCompression
	}
	sourcePolicy, err := readSourcePolicy()
	if err != nil {
		return buildkit.OCILayoutExportOptions{}, err
	}
	return buildkit.OCILayoutExportOptions{
		Compression:      compression,
		ForceCompression: opts.ForceCompression,
		OutputReference:  outputReference,
		BuildkitOpts: &buildkit.Opts{
			Addr:       opts.BkAddr,
			CACertPath: opts.BkCACertPath,
			CertPath:   opts.BkCertPath,
			KeyPath:    opts.BkKeyPath,
		},
		Atomic:       opts.OCISource != nil,
		SourcePolicy: sourcePolicy,
	}.WithContext(ctx), nil
}

// resolvePatchNames separates the selected source's optional name from the
// required output identity. In OCI mode, --image has already selected content.
func resolvePatchNames(opts *types.Options) (reference.Named, string, string, error) {
	var sourceName reference.Named
	var err error
	if opts.OCISource != nil {
		sourceName = opts.OCISource.Reference
		if sourceName == nil && !strings.ContainsAny(opts.PatchedTag, ":@") {
			return nil, "", "", fmt.Errorf("selected OCI image has no unambiguous usable name; provide a full tagged output reference with --tag (for example example.com/app:patched)")
		}
	} else {
		sourceName, err = reference.ParseNormalizedNamed(opts.Image)
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to parse reference: %w", err)
		}
	}
	name, tag, err := common.ResolvePatchedImageName(sourceName, opts.PatchedTag, opts.Suffix)
	return sourceName, name, tag, err
}

func sourceDisplayName(opts *types.Options) string {
	if opts.Image != "" {
		return opts.Image
	}
	if opts.OCISource != nil {
		return opts.OCISource.Descriptor.Digest.String()
	}
	return ""
}

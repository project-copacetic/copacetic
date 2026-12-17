package frontend

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/containerd/platforms"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/util/bklog"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// osLinux is the only operating system the frontend patches.
const osLinux = "linux"

const (
	// Frontend option keys - matching CLI options.
	keyImage               = "image"
	keyReport              = "report"
	keyScanner             = "scanner"
	keyIgnoreErrors        = "ignore-errors"
	keyPlatform            = "platform"
	keyPatchedTag          = "tag"
	keySuffix              = "suffix"
	keyOutput              = "output"
	keyFormat              = "format"
	keyPkgTypes            = "pkg-types"
	keyLibraryPatchLevel   = "library-patch-level"
	keyToolchainPatchLevel = "toolchain-patch-level"
	keyChiselRelease       = "chisel-release"
)

// Frontend implements the BuildKit frontend interface for Copa.
type Frontend struct {
	client gwclient.Client
}

// Build is the main entry point for the frontend.
func Build(ctx context.Context, client gwclient.Client) (*gwclient.Result, error) {
	f := &Frontend{
		client: client,
	}
	return f.build(ctx)
}

func (f *Frontend) build(ctx context.Context) (*gwclient.Result, error) {
	bklog.G(ctx).WithField("component", "copa-frontend").Info("Frontend started")

	// Parse frontend configuration
	opts, err := ParseOptions(ctx, f.client)
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse frontend configuration")
	}

	bklog.G(ctx).WithField("component", "copa-frontend").Debug("Configuration parsed successfully")

	// Check if report is a directory by examining the extracted temp path
	// The extractReportFromContext function creates different temp paths:
	// - copa-frontend-report-* for single files
	// - copa-frontend-reports-* for directories
	if opts.Report != "" {
		// Check if it's a directory by looking for platform-specific JSON files
		if fi, err := os.Stat(opts.Report); err == nil && fi.IsDir() {
			// Try to discover platforms from the extracted directory
			entries, err := os.ReadDir(opts.Report)
			if err == nil {
				hasPlatformFiles := false
				for _, entry := range entries {
					if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
						// Check if filename matches platform pattern (e.g., linux-amd64.json)
						name := strings.TrimSuffix(entry.Name(), ".json")
						if strings.Contains(name, "-") {
							hasPlatformFiles = true
							break
						}
					}
				}
				if hasPlatformFiles {
					bklog.G(ctx).WithField("component", "copa-frontend").WithField("reportDir", opts.Report).Info("Detected report directory with platform files, using multiplatform patching")
					return f.buildMultiarch(ctx, opts)
				}
			}
		}
	}

	// Handle all platform builds through multiarch logic for consistency
	if len(opts.Platforms) > 0 {
		if len(opts.Platforms) > 1 {
			bklog.G(ctx).WithField("component", "copa-frontend").WithField("platforms", opts.Platforms).WithField("count", len(opts.Platforms)).Info("Building multiarch")
		} else {
			bklog.G(ctx).WithField("component", "copa-frontend").WithField("platform", opts.Platforms[0]).Info("Building single platform")
		}
		return f.buildMultiarch(ctx, opts)
	}

	// No platforms specified - use default build
	bklog.G(ctx).WithField("component", "copa-frontend").Info("Building for default platform")
	st, err := f.buildPatchedImage(ctx, opts, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to build patched image")
	}

	// Solve and return the result
	def, err := st.Marshal(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal LLB")
	}

	res, err := f.client.Solve(ctx, gwclient.SolveRequest{
		Definition: def.ToPB(),
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to solve")
	}

	return res, nil
}

// buildMultiarch handles multiarch builds by processing each platform separately.
func (f *Frontend) buildMultiarch(ctx context.Context, opts *types.Options) (*gwclient.Result, error) {
	if err := validateFrontendReportPlatforms(opts.Report, opts.Platforms); err != nil {
		return nil, err
	}

	var targetPlatforms []ocispecs.Platform
	var reports []types.PatchPlatform
	var unplaced map[string]bool
	reportDir := false

	// If report is a directory, discover platforms from report files
	if opts.Report != "" {
		if fi, err := os.Stat(opts.Report); err == nil && fi.IsDir() {
			reportDir = true
			reports, unplaced, err = placeReports(opts)
			if err != nil {
				return nil, errors.Wrap(err, "failed to discover platforms from report directory")
			}

			// Two reports for one platform are refused when it is built.
			for _, placed := range reports {
				targetPlatforms = append(targetPlatforms, placed.Platform)
			}

			bklog.G(ctx).WithField("component", "copa-frontend").WithField("platforms", targetPlatforms).Info("Discovered platforms from report directory")
		}
	}

	// Explicitly requested platforms are built, whether or not a report
	// covers them; a platform without a report is kept as supplied.
	if len(opts.Platforms) > 0 {
		targetPlatforms = nil
		for _, platformStr := range opts.Platforms {
			platform, err := platforms.Parse(platformStr)
			if err != nil {
				return nil, errors.Wrapf(err, "failed to parse platform: %s", platformStr)
			}
			targetPlatforms = append(targetPlatforms, platform)
		}
	}

	if len(targetPlatforms) == 0 {
		return nil, errors.Errorf("no report in %s declares a platform; request the platforms to patch, such as platform=linux/amd64", opts.Report)
	}

	// Create a new result that will hold all platform references
	res := gwclient.NewResult()

	// Build for each platform and add as separate references
	var expPlatforms exptypes.Platforms
	for _, platform := range targetPlatforms {
		// Use the report discovered for this platform, which is identified by
		// its contents, rather than a file name derived from the platform. A
		// platform no report in the directory describes is kept as supplied.
		report, err := platformReportFile(opts.Report, reports, unplaced, &platform)
		if err != nil {
			return nil, err
		}
		var st llb.State
		switch {
		case report != "":
			platformOpts := *opts
			platformOpts.Report = report
			st, err = f.buildPatchedImage(ctx, &platformOpts, &platform)
		case reportDir:
			bklog.G(ctx).WithField("component", "copa-frontend").
				WithField("platform", platforms.Format(platform)).
				Warn("No report found for platform, skipping patch")
			st, err = f.keepSuppliedImage(ctx, opts, &platform)
		default:
			st, err = f.buildPatchedImage(ctx, opts, &platform)
		}
		if err != nil {
			return nil, errors.Wrapf(err, "failed to build patched image for platform %s", platforms.Format(platform))
		}

		// Solve each platform individually to get a reference
		def, err := st.Marshal(ctx)
		if err != nil {
			return nil, errors.Wrap(err, "failed to marshal LLB")
		}

		platformRes, err := f.client.Solve(ctx, gwclient.SolveRequest{
			Definition: def.ToPB(),
		})
		if err != nil {
			return nil, errors.Wrap(err, "failed to solve platform")
		}
		copyFrontendResultMetadata(res, platformRes)

		ref, err := platformRes.SingleRef()
		if err != nil {
			return nil, errors.Wrap(err, "failed to get platform reference")
		}

		// Add the reference for this platform
		k := platforms.Format(platform)
		res.AddRef(k, ref)

		// Add platform metadata
		expPlatforms.Platforms = append(expPlatforms.Platforms, exptypes.Platform{
			ID:       k,
			Platform: platform,
		})
	}

	// Add platform metadata to result - always add for consistency
	dt, err := json.Marshal(expPlatforms)
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal platforms")
	}
	res.AddMeta(exptypes.ExporterPlatformsKey, dt)

	return res, nil
}

// platformReport returns the report file discovered for platform, if any. Two
// reports for one platform are refused rather than one silently ignored.
func platformReport(reports []types.PatchPlatform, platform *ocispecs.Platform) (string, error) {
	matcher := platforms.OnlyStrict(*platform)
	var found string
	for _, report := range reports {
		if report.ReportFile == "" || !matcher.Match(report.Platform) {
			continue
		}
		if found != "" {
			return "", errors.Errorf("reports %s and %s both describe platform %s", found, report.ReportFile, platforms.Format(*platform))
		}
		found = report.ReportFile
	}
	return found, nil
}

// placeReports returns the reports in the report directory placed by the
// platform they declare, and the reports that declare no architecture, to be
// matched by their file names. Unlike platform discovery, it also places
// reports with no OS family, as for a language-only image. Reports for another
// operating system or a distribution Copa cannot patch are left out.
func placeReports(opts *types.Options) ([]types.PatchPlatform, map[string]bool, error) {
	entries, err := os.ReadDir(opts.Report)
	if err != nil {
		return nil, nil, errors.Wrap(err, "failed to read report directory")
	}
	var placed []types.PatchPlatform
	unplaced := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(opts.Report, entry.Name())
		updates, err := report.TryParseScanReport(path, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
		if err != nil {
			return nil, nil, errors.Wrapf(err, "failed to parse report %s", path)
		}
		config := updates.Metadata.Config
		if osName := strings.TrimSpace(config.OS); osName != "" && osName != osLinux {
			continue
		}
		if family := updates.Metadata.OS.Type; family != "" && !buildkit.IsSupportedOSType(family) {
			continue
		}
		arch := strings.TrimSpace(config.Arch)
		if arch == "" {
			unplaced[path] = true
			continue
		}
		placed = append(placed, types.PatchPlatform{
			Platform:   platforms.Normalize(ocispecs.Platform{OS: osLinux, Architecture: arch, Variant: strings.TrimSpace(config.Variant)}),
			ReportFile: path,
		})
	}
	return placed, unplaced, nil
}

// platformReportFile returns the report for platform: the placed report that
// describes it, or else, for a Linux platform, the unplaced report named for
// it.
func platformReportFile(dir string, placed []types.PatchPlatform, unplaced map[string]bool, platform *ocispecs.Platform) (string, error) {
	file, err := platformReport(placed, platform)
	if err != nil || platform.OS != osLinux {
		return file, err
	}
	named := filepath.Join(dir, platformFileName(platform))
	switch {
	case !unplaced[named]:
		return file, nil
	case file != "":
		return "", errors.Errorf("reports %s and %s both describe platform %s", file, named, platforms.Format(*platform))
	}
	return named, nil
}

// platformFileName is the report file name for platform, such as
// linux-amd64.json.
func platformFileName(platform *ocispecs.Platform) string {
	name := platform.OS + "-" + platform.Architecture
	if platform.Variant != "" {
		name += "-" + platform.Variant
	}
	return name + ".json"
}

package bulk

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/containerd/platforms"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/patch"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const linuxOS = "linux"

// patchImage and discoverPlatforms can be overridden in tests.
var (
	patchImage        = patch.Patch
	discoverPlatforms = buildkit.DiscoverPlatformsFromReferenceWithContext
)

// bindSourceReports replaces opts.Report, which is the report collection of the
// whole run, with the reports of the image this job patches. Reports of other
// images, including the job's own earlier output, would leave out updates that
// the source image needs. Without a report for every platform to patch, OS
// packages are updated comprehensively, and library packages are refused.
//
// latest is the newest existing patched image. Findings in its reports that the
// source reports lack are newer than the source scan, which would not fix them.
func bindSourceReports(ctx context.Context, reports *reportIndex, latest imageRef, opts *types.Options) (cleanup func(), err error) {
	opts.Report = ""
	cleanup = func() {}
	if reports == nil {
		return cleanup, nil
	}

	bound, singlePlatform, err := sourceReports(ctx, reports.lookup(opts.Image), opts)
	if err == nil && latest != (imageRef{}) {
		err = checkSourceReportsCover(bound, reports.lookup(latest.String()), opts)
	}
	if err != nil {
		if strings.Contains(opts.PkgTypes, utils.PkgTypeLibrary) {
			return nil, fmt.Errorf("library packages cannot be patched without a vulnerability report of the source image in %s: %w", reports.path, err)
		}
		message := fmt.Sprintf("Patching %s without a report: %v. All outdated OS packages will be updated", opts.Image, err)
		if opts.Output != "" {
			message += ", and no VEX document will be written"
		}
		log.Warn(message)
		return cleanup, nil
	}

	if singlePlatform {
		opts.Report = bound[0]
		opts.Platforms = nil // They do not apply, as in a run without a report.
		return cleanup, nil
	}
	// A report directory keeps the image's other platforms in the result.
	dir, err := utils.MkdirTemp("copa-bulk-reports-*")
	if err != nil {
		return nil, fmt.Errorf("create report directory: %w", err)
	}
	cleanup = func() { os.RemoveAll(dir) }
	for i, path := range bound {
		data, err := os.ReadFile(path) // #nosec G304 -- found in the report directory given by the user
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), data, 0o600)
		}
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("copy report %s: %w", path, err)
		}
	}
	opts.Report = dir
	return cleanup, nil
}

// sourceReports returns one report for each platform the job patches, and
// whether the image has only one platform. The error says what is missing.
func sourceReports(ctx context.Context, paths []string, opts *types.Options) (bound []string, singlePlatform bool, err error) {
	if len(paths) == 0 {
		return nil, false, fmt.Errorf("there is no report with ArtifactName %q", opts.Image)
	}
	type platformReport struct{ path, osType string }
	byPlatform := make(map[string]platformReport, len(paths))
	for _, path := range paths {
		manifest, err := report.TryParseScanReport(path, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
		if err != nil {
			return nil, false, fmt.Errorf("report %s: %w", path, err)
		}
		key := reportPlatform(manifest)
		if key == "" {
			return nil, false, fmt.Errorf("report %s does not say which platform it describes", path)
		}
		if other, exists := byPlatform[key]; exists {
			return nil, false, fmt.Errorf("reports %s and %s both describe %s", other.path, path, key)
		}
		byPlatform[key] = platformReport{path: path, osType: manifest.Metadata.OS.Type}
	}

	discovered, err := discoverPlatforms(ctx, opts.Image)
	if err != nil {
		return nil, false, fmt.Errorf("discover platforms: %w", err)
	}
	singlePlatform = len(discovered) == 1
	selected := make([]string, 0, len(opts.Platforms))
	for _, platform := range opts.Platforms {
		parsed, err := platforms.Parse(platform)
		if err != nil {
			return nil, false, fmt.Errorf("parse platform %q: %w", platform, err)
		}
		selected = append(selected, platformName(&parsed))
	}
	for i := range discovered {
		platform := &discovered[i].Platform
		key := platformName(platform)
		if platform.OS != linuxOS || (!singlePlatform && len(selected) > 0 && !slices.Contains(selected, key)) {
			continue
		}
		found, ok := byPlatform[key]
		if !ok {
			return nil, false, fmt.Errorf("there is no report for platform %s", key)
		}
		// Copa leaves the platform of such a report in a directory unpatched.
		languageOnly := found.osType == "" && strings.Contains(opts.PkgTypes, utils.PkgTypeLibrary)
		if !singlePlatform && !languageOnly && !buildkit.IsSupportedOSType(found.osType) {
			return nil, false, fmt.Errorf("report %s has no supported OS", found.path)
		}
		bound = append(bound, found.path)
	}
	if len(bound) == 0 {
		return nil, false, fmt.Errorf("the image has no platform that can be patched")
	}
	return bound, singlePlatform, nil
}

// reportPlatform returns the platform a report describes, or "" if it does not say.
func reportPlatform(manifest *unversioned.UpdateManifest) string {
	arch := strings.TrimSpace(manifest.Metadata.Config.Arch)
	if arch == "" {
		return ""
	}
	return platformName(&ocispec.Platform{OS: linuxOS, Architecture: arch, Variant: strings.TrimSpace(manifest.Metadata.Config.Variant)})
}

// checkSourceReportsCover fails if the reports of the latest patched image list a
// fix that the source reports do not list for the same platform.
func checkSourceReportsCover(sourcePaths, latestPaths []string, opts *types.Options) error {
	type finding struct{ platform, id, name, pkgType, fix string }
	key := func(platform string, update *unversioned.UpdatePackage) finding {
		// The advisory's own versions do not depend on the installed version.
		fix := update.AdvisoryFixedVersions
		if fix == "" {
			fix = update.FixedVersion
		}
		return finding{platform, update.VulnerabilityID, update.Name, update.Type, fix}
	}
	known := make(map[finding]struct{})
	for _, path := range sourcePaths {
		if err := forEachFinding(path, opts, func(platform string, update *unversioned.UpdatePackage) error {
			known[key(platform, update)] = struct{}{}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, path := range latestPaths {
		if err := forEachFinding(path, opts, func(platform string, update *unversioned.UpdatePackage) error {
			if _, ok := known[key(platform, update)]; !ok && update.FixedVersion != "" {
				return fmt.Errorf("the report of the source image is out of date: it does not list the fix for %s in %s, which %s reports; scan the source image again",
					update.VulnerabilityID, update.Name, path)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func forEachFinding(path string, opts *types.Options, fn func(platform string, update *unversioned.UpdatePackage) error) error {
	manifest, err := report.TryParseScanReport(path, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
	if err != nil {
		return fmt.Errorf("report %s: %w", path, err)
	}
	for _, updates := range [][]unversioned.UpdatePackage{manifest.OSUpdates, manifest.LangUpdates} {
		for i := range updates {
			if err := fn(reportPlatform(manifest), &updates[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func platformName(platform *ocispec.Platform) string {
	return platforms.Format(platforms.Normalize(ocispec.Platform{
		OS: platform.OS, Architecture: platform.Architecture, Variant: platform.Variant,
	}))
}

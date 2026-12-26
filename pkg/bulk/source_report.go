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

	// A source policy can select another image, whose packages the report has to list.
	input, err := patch.SelectedInput(ctx, opts.Image)
	if err != nil {
		return nil, err
	}
	bound, singlePlatform, err := sourceReports(ctx, input, reports.lookup(input), opts)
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
func sourceReports(ctx context.Context, input string, paths []string, opts *types.Options) (bound []string, singlePlatform bool, err error) {
	if len(paths) == 0 {
		return nil, false, fmt.Errorf("there is no report with ArtifactName %q", input)
	}
	type platformReport struct {
		path, osType  string
		osNotExamined bool
	}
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
		byPlatform[key] = platformReport{path: path, osType: manifest.Metadata.OS.Type, osNotExamined: manifest.OSNotExamined}
	}

	targets, err := findPatchTargets(ctx, opts.Image, opts.Platforms)
	if err != nil {
		return nil, false, err
	}
	for i := range targets.platforms {
		key := platformName(&targets.platforms[i])
		found, ok := byPlatform[key]
		if !ok {
			return nil, false, fmt.Errorf("there is no report for platform %s", key)
		}
		if found.osNotExamined {
			return nil, false, fmt.Errorf("report %s has no result for OS packages, so they were not scanned", found.path)
		}
		languageOnly := found.osType == "" && strings.Contains(opts.PkgTypes, utils.PkgTypeLibrary)
		if found.osType == "" && !languageOnly {
			return nil, false, fmt.Errorf("report %s has no OS information, so it says nothing about OS packages", found.path)
		}
		// Copa leaves the platform of such a report in a directory unpatched.
		if !targets.single && !languageOnly && !buildkit.IsSupportedOSType(found.osType) {
			return nil, false, fmt.Errorf("report %s has no supported OS", found.path)
		}
		bound = append(bound, found.path)
	}
	if len(bound) == 0 {
		return nil, false, fmt.Errorf("the image has no platform that can be patched")
	}
	return bound, targets.single, nil
}

// patchTargets are the platforms of an image that a job patches.
type patchTargets struct {
	platforms []ocispec.Platform
	single    bool // the image has no other platforms, so no selection applies
}

// findPatchTargets returns the platforms of image that patching does not preserve:
// those that Copa can patch and that selected, if not empty, names.
func findPatchTargets(ctx context.Context, image string, selected []string) (patchTargets, error) {
	input, err := patch.SelectedInput(ctx, image)
	if err != nil {
		return patchTargets{}, err
	}
	discovered, err := discoverPlatforms(ctx, input)
	if err != nil {
		return patchTargets{}, fmt.Errorf("discover platforms: %w", err)
	}
	targets := patchTargets{single: len(discovered) == 1}
	names := make([]string, 0, len(selected))
	for _, platform := range selected {
		// Patching rejects others, so a skip must not hide them.
		if err := patch.ValidateTargetPlatform(platform); err != nil {
			return patchTargets{}, err
		}
		parsed, err := platforms.Parse(platform)
		if err != nil {
			return patchTargets{}, fmt.Errorf("parse platform %q: %w", platform, err)
		}
		names = append(names, platformName(&parsed))
	}
	for i := range discovered {
		platform := discovered[i].Platform
		if patch.PatchesPlatform(&platform) && (targets.single || len(names) == 0 || slices.Contains(names, platformName(&platform))) {
			targets.platforms = append(targets.platforms, platform)
		}
	}
	return targets, nil
}

// reportPlatform returns the platform a report describes, or "" if it does not say.
func reportPlatform(manifest *unversioned.UpdateManifest) string {
	arch := strings.TrimSpace(manifest.Metadata.Config.Arch)
	if os := manifest.ForeignOS(); os != "" {
		return os + "/" + arch // Never a platform to patch, also without an architecture.
	}
	if arch == "" {
		return ""
	}
	return platformName(&ocispec.Platform{OS: linuxOS, Architecture: arch, Variant: strings.TrimSpace(manifest.Metadata.Config.Variant)})
}

// checkSourceReportsCover fails if the reports of the latest patched image list a
// fix that the source reports do not list for the same platform.
func checkSourceReportsCover(sourcePaths, latestPaths []string, opts *types.Options) error {
	type finding struct{ platform, id, name, pkgType, path, fix string }
	key := func(platform string, update *unversioned.UpdatePackage) finding {
		// The advisory's own versions do not depend on the installed version.
		fix := update.AdvisoryFixedVersions
		if fix == "" {
			fix = update.FixedVersion
		}
		// Some paths have the installed version, which patching changes.
		path := update.PkgPath
		if update.InstalledVersion != "" {
			path = strings.ReplaceAll(path, update.InstalledVersion, "*")
		}
		return finding{platform, update.VulnerabilityID, update.Name, update.Type, path, fix}
	}
	known := make(map[finding]struct{})
	covered := make(map[string]bool)
	for _, path := range sourcePaths {
		platform, updates, err := readFindings(path, opts)
		if err != nil {
			return err
		}
		covered[platform] = true
		for i := range updates {
			known[key(platform, &updates[i])] = struct{}{}
		}
	}
	for _, path := range latestPaths {
		platform, updates, err := readFindings(path, opts)
		if err != nil {
			return err
		}
		if platform != "" && !covered[platform] {
			continue // This job does not patch it.
		}
		for i := range updates {
			if _, ok := known[key(platform, &updates[i])]; !ok && updates[i].FixedVersion != "" {
				return fmt.Errorf("the report of the source image is out of date: it does not list the fix for %s in %s, which %s reports; scan the source image again",
					updates[i].VulnerabilityID, updates[i].Name, path)
			}
		}
	}
	return nil
}

// readFindings returns the platform that a report describes and its findings.
func readFindings(path string, opts *types.Options) (platform string, updates []unversioned.UpdatePackage, err error) {
	manifest, err := report.TryParseScanReport(path, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
	if err != nil {
		return "", nil, fmt.Errorf("report %s: %w", path, err)
	}
	return reportPlatform(manifest), slices.Concat([]unversioned.UpdatePackage(manifest.OSUpdates), []unversioned.UpdatePackage(manifest.LangUpdates)), nil
}

func platformName(platform *ocispec.Platform) string {
	return platforms.Format(platforms.Normalize(ocispec.Platform{
		OS: platform.OS, Architecture: platform.Architecture, Variant: platform.Variant,
	}))
}

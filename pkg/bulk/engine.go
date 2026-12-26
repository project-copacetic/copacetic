package bulk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"text/template"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hashicorp/go-multierror"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/helm"
	"github.com/project-copacetic/copacetic/pkg/patch"
	"github.com/project-copacetic/copacetic/pkg/types"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"
)

// jobStatus is how one image job ended.
type jobStatus string

const (
	statusPatched jobStatus = "Patched"
	// statusCurrent means the source image has nothing to update, so no image was made.
	statusCurrent jobStatus = "Up-to-date"
	// statusSkipped means an existing patched image needs no new patch.
	statusSkipped jobStatus = "Skipped"
	statusFailed  jobStatus = "Failed"
)

// patchJobStatus represents the status of a single image patching job.
type patchJobStatus struct {
	Name    string
	Source  string
	Target  string
	Status  jobStatus
	Error   error
	Details string
}

// imageRef is a tagged image, in the spelling the user or chart gave it.
type imageRef struct{ repo, tag string }

func (r imageRef) String() string { return r.repo + ":" + r.tag }

// key is equal for every spelling of the same image.
func (r imageRef) key() string { return helm.CanonicalRepository(r.repo) + ":" + r.tag }

// patchJob is one source image to patch and, once it ran, its outcome.
type patchJob struct {
	name          string
	source        imageRef
	target        TargetSpec
	platforms     []string
	chiselRelease string

	// base is the unversioned destination; output adds the re-patch version.
	base, output imageRef
	// latest is the newest existing patched image, or empty if there is none.
	latest imageRef
	// existing are the tags of the job's existing patched images, and repoTags all
	// tags in the same repository.
	existing, repoTags []string

	status  jobStatus
	err     error
	details string
}

func (j *patchJob) done() bool { return j.status != "" }

func (j *patchJob) fail(err error) {
	j.status, j.err = statusFailed, err
}

// deployed is the image that a chart should use after the job. It always exists.
// A current source is used itself: an earlier patched image, if any, was made
// from an older build of the source tag.
func (j *patchJob) deployed() imageRef {
	switch j.status {
	case statusPatched:
		return j.output
	case statusSkipped:
		return j.latest
	default:
		return j.source
	}
}

func (j *patchJob) summary() patchJobStatus {
	target := j.output
	switch j.status {
	case statusSkipped:
		target = j.latest
	case statusCurrent:
		target = imageRef{}
	}
	targetName := "N/A"
	if target != (imageRef{}) {
		targetName = target.String()
	}
	return patchJobStatus{
		Name: j.name, Source: j.source.String(), Target: targetName,
		Status: j.status, Error: j.err, Details: j.details,
	}
}

var targetTagTemplateCache sync.Map // map[string]*template.Template

// chartImage is an image a chart deploys and the job that patches it. The job's
// source has another tag if an override replaced it.
type chartImage struct {
	rendered helm.ChartImage
	source   imageRef
	job      *patchJob
}

// chartResolution holds a downloaded Helm chart alongside its discovered images.
type chartResolution struct {
	Spec   ChartSpec
	Chart  *helm.Chart
	Images []chartImage
}

// mergeTarget merges top-level target configuration with image-level target.
// Image-level settings take precedence over top-level defaults.
func mergeTarget(globalTarget, imageTarget TargetSpec) TargetSpec {
	result := globalTarget // Start with global defaults

	// Override with image-level settings if provided
	if imageTarget.Registry != "" {
		result.Registry = imageTarget.Registry
	}
	if imageTarget.Tag != "" {
		result.Tag = imageTarget.Tag
	}

	return result
}

// resolveChiselRelease returns the image-level Chisel release when provided,
// otherwise it falls back to the top-level bulk default.
func resolveChiselRelease(defaultRelease, imageRelease string) string {
	if imageRelease != "" {
		return imageRelease
	}
	return defaultRelease
}

// buildTargetRepository constructs the target repository path by combining
// the target registry with the image name (last path segment) from the source image.
//
// Note: Only the last path segment is preserved. Images with the same name but
// different namespaces (e.g., "team-a/redis" and "team-b/redis") both map to
// "<target>/redis"; failCollisions rejects them if their tags are also equal.
//
// Examples:
//   - sourceImage: "quay.io/opstree/redis", targetRegistry: "ghcr.io/myorg" → "ghcr.io/myorg/redis"
//   - sourceImage: "docker.io/library/nginx", targetRegistry: "ghcr.io/myorg" → "ghcr.io/myorg/nginx"
//   - sourceImage: "redis", targetRegistry: "ghcr.io/myorg" → "ghcr.io/myorg/redis"
func buildTargetRepository(sourceImage, targetRegistry string) (string, error) {
	if targetRegistry == "" {
		return sourceImage, nil
	}

	// Parse the source image to extract the image name
	ref, err := name.ParseReference(sourceImage)
	if err != nil {
		return "", fmt.Errorf("failed to parse source image '%s': %w", sourceImage, err)
	}

	// Extract the image name (last segment of the repository path)
	repoStr := ref.Context().RepositoryStr()
	imageName := repoStr
	if idx := strings.LastIndexByte(repoStr, '/'); idx >= 0 {
		imageName = repoStr[idx+1:]
	}

	// Combine target registry with image name
	return strings.TrimSuffix(targetRegistry, "/") + "/" + imageName, nil
}

func resolveChartImagesWithCharts(ctx context.Context, charts []ChartSpec, overrides map[string]OverrideSpec) ([]chartResolution, error) {
	var resolutions []chartResolution
	var errs *multierror.Error

	for _, chartSpec := range charts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		log.Infof("Downloading Helm chart '%s' v%s from %s...", chartSpec.Name, chartSpec.Version, chartSpec.Repository)
		ch, err := helm.DownloadChart(ctx, chartSpec.Name, chartSpec.Version, chartSpec.Repository)
		if err != nil {
			errs = multierror.Append(errs, fmt.Errorf("chart '%s': %w", chartSpec.Name, err))
			continue
		}

		rendered, err := helm.DiscoverChartImages(ctx, ch)
		if err != nil {
			errs = multierror.Append(errs, fmt.Errorf("chart '%s': %w", chartSpec.Name, err))
			continue
		}

		log.Infof("Found %d image(s) in chart '%s'", len(rendered), chartSpec.Name)
		images := make([]chartImage, len(rendered))
		for i, source := range helm.ApplyOverrides(rendered, toHelmOverrides(overrides)) {
			images[i] = chartImage{rendered: rendered[i], source: imageRef{repo: source.Repository, tag: source.Tag}}
		}
		resolutions = append(resolutions, chartResolution{Spec: chartSpec, Chart: ch, Images: images})
	}

	if err := errs.ErrorOrNil(); err != nil {
		return nil, err
	}
	warnUnusedOverrides(resolutions, overrides)
	return resolutions, nil
}

func toHelmOverrides(overrides map[string]OverrideSpec) map[string]helm.OverrideSpec {
	if overrides == nil {
		return nil
	}
	result := make(map[string]helm.OverrideSpec, len(overrides))
	for key, override := range overrides {
		if override.From != "" {
			result[key] = helm.OverrideSpec{From: override.From, To: override.To}
		}
	}
	return result
}

func warnUnusedOverrides(resolutions []chartResolution, overrides map[string]OverrideSpec) {
	for key := range overrides {
		used := slices.ContainsFunc(resolutions, func(res chartResolution) bool {
			return slices.ContainsFunc(res.Images, func(image chartImage) bool {
				return helm.MatchRepositoryPattern(image.rendered.Repository, key)
			})
		})
		if !used {
			log.Warnf("overrides[%q] matches no chart image; use the complete repository name, such as ghcr.io/org/app or org/app", key)
		}
	}
}

// generateAndPushPatchedCharts publishes a wrapper for each chart whose image
// jobs all succeeded.
func generateAndPushPatchedCharts(ctx context.Context, resolutions []chartResolution, config *PatchConfig) error {
	if config.ChartTarget == nil || config.ChartTarget.Registry == "" {
		return nil
	}

	explicitPaths := make(map[string]string)
	for key, o := range config.Overrides {
		if o.ValuePath != "" {
			explicitPaths[key] = o.ValuePath
		}
	}

	var errs *multierror.Error
	for i := range resolutions {
		if err := generateAndPushPatchedChart(ctx, &resolutions[i], config.ChartTarget.Registry, explicitPaths); err != nil {
			errs = multierror.Append(errs, fmt.Errorf("chart '%s': %w", resolutions[i].Spec.Name, err))
		}
	}
	return errs.ErrorOrNil()
}

func generateAndPushPatchedChart(ctx context.Context, res *chartResolution, registry string, explicitPaths map[string]string) error {
	var changed, expected, rendered []helm.ChartImage
	var mappings []helm.ImageMapping
	seen := make(map[string]struct{}, len(res.Images))
	for _, image := range res.Images {
		if image.job.status == statusFailed {
			return fmt.Errorf("not publishing wrapper because one or more image patch jobs failed (%s)", image.source)
		}
		deployed := image.job.deployed()
		rendered = append(rendered, image.rendered)
		expected = append(expected, helm.ChartImage{Repository: deployed.repo, Tag: deployed.tag})
		if deployed.key() == (imageRef{repo: image.rendered.Repository, tag: image.rendered.Tag}).key() {
			log.Infof("Chart '%s' keeps %s, which has no updates", res.Spec.Name, deployed)
			continue
		}
		// A chart can spell one image in several ways.
		name := imageRef{repo: image.rendered.Repository, tag: image.rendered.Tag}.key()
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		changed = append(changed, image.rendered)
		mappings = append(mappings, helm.ImageMapping{
			OriginalRepo: image.rendered.Repository,
			OriginalTag:  image.rendered.Tag,
			PatchedRepo:  deployed.repo,
			PatchedTag:   deployed.tag,
		})
	}
	if len(changed) == 0 {
		log.Infof("Every image of chart '%s' is up to date, so there is no wrapper chart to publish", res.Spec.Name)
		return nil
	}

	valuePaths, err := helm.ResolveImageValuePaths(res.Chart.Values, changed, rendered, explicitPaths)
	if err != nil {
		return err
	}
	patchedChart, err := helm.BuildPatchedChart(res.Chart, helm.ChartSourceSpec{
		Name:       res.Spec.Name,
		Version:    res.Spec.Version,
		Repository: res.Spec.Repository,
	}, mappings, valuePaths)
	if err != nil {
		return fmt.Errorf("failed to build patched chart: %w", err)
	}
	if err := helm.VerifyWrapperImages(ctx, patchedChart, expected); err != nil {
		return fmt.Errorf("not publishing wrapper: %w", err)
	}

	ociRef := fmt.Sprintf(
		"%s/%s:%s",
		strings.TrimSuffix(registry, "/"),
		patchedChart.Metadata.Name,
		patchedChart.Metadata.Version,
	)
	log.Infof("Packaging and pushing patched chart '%s' to %s...", patchedChart.Metadata.Name, ociRef)
	result, err := helm.PackageAndPush(ctx, patchedChart, ociRef)
	if err != nil {
		return fmt.Errorf("failed to push: %w", err)
	}
	log.Infof("Successfully pushed patched chart '%s' → %s", patchedChart.Metadata.Name, result)
	return nil
}

// PatchFromConfig orchestrates the bulk patching process based on a configuration file.
func PatchFromConfig(ctx context.Context, configPath string, opts *types.Options) error {
	yamlFile, err := os.ReadFile(configPath) // #nosec G304 - configPath is provided by user via CLI flag
	if err != nil {
		return fmt.Errorf("failed to read config file %s: %w", configPath, err)
	}

	var config PatchConfig
	if err := yaml.Unmarshal(yamlFile, &config); err != nil {
		return fmt.Errorf("failed to parse YAML from %s: %w", configPath, err)
	}
	if len(config.Charts) > 0 && os.Getenv("COPA_EXPERIMENTAL") != "1" {
		return fmt.Errorf("chart patching is experimental; set COPA_EXPERIMENTAL=1")
	}

	if config.APIVersion != ExpectedAPIVersion {
		return fmt.Errorf("invalid apiVersion: expected '%s', but got '%s'", ExpectedAPIVersion, config.APIVersion)
	}
	if config.Kind != ExpectedKind {
		return fmt.Errorf("invalid kind: expected '%s', but got '%s'", ExpectedKind, config.Kind)
	}

	if len(config.Charts) == 0 && len(config.Images) == 0 {
		return fmt.Errorf("config must specify at least one chart or image")
	}

	if err := validateCharts(config.Charts); err != nil {
		return fmt.Errorf("invalid chart config: %w", err)
	}
	if err := validateOverrides(config.Overrides); err != nil {
		return fmt.Errorf("invalid overrides config: %w", err)
	}
	if err := validateChartTarget(config.ChartTarget); err != nil {
		return fmt.Errorf("invalid chart target config: %w", err)
	}
	if opts.ChartRegistry != "" && config.ChartTarget == nil {
		config.ChartTarget = &ChartTargetSpec{Registry: opts.ChartRegistry}
		if err := validateChartTarget(config.ChartTarget); err != nil {
			return fmt.Errorf("invalid --chart-registry flag: %w", err)
		}
	}
	if len(config.Charts) > 0 && config.ChartTarget != nil && !opts.Push {
		return fmt.Errorf("chartTarget requires --push so wrapper charts only reference published images")
	}

	log.Infof("Starting bulk patch for %d image(s) and %d chart(s) defined in %s...", len(config.Images), len(config.Charts), configPath)
	return runConfig(ctx, &config, opts)
}

// runConfig patches the images and charts of a validated config. The returned
// error covers failures only and never matches types.ErrNoUpdatesFound.
func runConfig(ctx context.Context, config *PatchConfig, opts *types.Options) error {
	resolutions, err := resolveChartImagesWithCharts(ctx, config.Charts, config.Overrides)
	if err != nil {
		return fmt.Errorf("failed to resolve chart images: %w", err)
	}

	var reports *reportIndex
	if opts.Report != "" {
		if reports, err = buildReportIndex(opts.Report); err != nil {
			return err
		}
	}

	log.Debug("Discovering all tags to calculate total job count...")
	jobs := planJobs(config, resolutions)
	if len(jobs) == 0 {
		log.Warn("No images found to patch.")
		return nil
	}

	log.Debugf("Total number of patch jobs to execute: %d", len(jobs))
	failCollisions(jobs, func(j *patchJob) imageRef { return j.base })
	forEachPendingJob(jobs, func(j *patchJob) { evaluateJob(ctx, j, reports, opts) })
	failCollisions(jobs, func(j *patchJob) imageRef { return j.output })
	failPlatformTagCollisions(ctx, jobs)
	outputs := newJobOutputs(jobs, opts)
	forEachPendingJob(jobs, func(j *patchJob) { runJob(ctx, j, reports, outputs, opts) })

	results := make([]patchJobStatus, len(jobs))
	var errs *multierror.Error
	for i, j := range jobs {
		results[i] = j.summary()
		if j.status == statusFailed && !opts.IgnoreError {
			errs = multierror.Append(errs, fmt.Errorf("%s: %w", j.source, j.err))
		}
	}
	// Sort results for consistent output.
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Name != results[j].Name {
			return results[i].Name < results[j].Name
		}
		return results[i].Source < results[j].Source
	})
	printSummary(results)

	// --ignore-errors covers images. A requested chart that was not published is
	// still reported.
	if err := generateAndPushPatchedCharts(ctx, resolutions, config); err != nil {
		log.Errorf("Failed to generate/push patched charts: %v", err)
		errs = multierror.Append(errs, err)
	}
	return errs.ErrorOrNil()
}

// planJobs expands the config's tag rules into one job per image and adds the
// images of charts, which are always patched whatever the rules select. A rule
// that cannot be expanded becomes a failed job.
func planJobs(config *PatchConfig, resolutions []chartResolution) []*patchJob {
	var jobs []*patchJob
	bySource := make(map[string][]*patchJob)
	add := func(spec *ImageSpec, source imageRef) {
		j := newJob(config, spec, source)
		key := source.key()
		if !slices.ContainsFunc(bySource[key], j.sameWork) {
			jobs = append(jobs, j)
			bySource[key] = append(bySource[key], j)
		}
	}

	specs := make(map[string]*ImageSpec, len(config.Images))
	for i := range config.Images {
		spec := &config.Images[i]
		if repo := helm.CanonicalRepository(spec.Image); specs[repo] == nil {
			specs[repo] = spec
		}
		tags, err := FindTagsToPatch(spec)
		if err != nil {
			j := &patchJob{name: spec.Name, source: imageRef{repo: spec.Image, tag: "*"}}
			j.fail(fmt.Errorf("error discovering tags: %w", err))
			jobs = append(jobs, j)
			continue
		}
		for _, tag := range tags {
			add(spec, imageRef{repo: spec.Image, tag: tag})
		}
	}

	for i := range resolutions {
		for k := range resolutions[i].Images {
			image := &resolutions[i].Images[k]
			key := image.source.key()
			if len(bySource[key]) == 0 {
				spec := specs[helm.CanonicalRepository(image.source.repo)]
				if spec == nil {
					spec = &ImageSpec{Name: image.source.repo, Platforms: config.chartPlatforms}
				}
				add(spec, image.source)
			}
			image.job = bySource[key][0]
		}
	}
	return jobs
}

func newJob(config *PatchConfig, spec *ImageSpec, source imageRef) *patchJob {
	j := &patchJob{
		name:          spec.Name,
		source:        source,
		target:        mergeTarget(config.Target, spec.Target),
		platforms:     spec.Platforms,
		chiselRelease: resolveChiselRelease(config.ChiselRelease, spec.ChiselRelease),
	}
	targetRepo, err := buildTargetRepository(source.repo, j.target.Registry)
	if err != nil {
		j.fail(fmt.Errorf("error building target repository: %w", err))
		return j
	}
	targetTag, err := resolveTargetTag(j.target, source.tag)
	if err != nil {
		j.fail(fmt.Errorf("error resolving target tag: %w", err))
		return j
	}
	if err := validateTag(targetRepo, targetTag); err != nil {
		j.fail(fmt.Errorf("target.tag gives %q, which is not a valid tag: %w", targetTag, err))
		return j
	}
	j.base = imageRef{repo: targetRepo, tag: targetTag}
	return j
}

func validateTag(repo, tag string) error {
	named, err := reference.ParseNormalizedNamed(repo)
	if err != nil {
		return err
	}
	_, err = reference.WithTag(reference.TrimNamed(named), tag)
	return err
}

// sameWork reports whether two jobs for the same source image also have the
// same destination and settings.
func (j *patchJob) sameWork(other *patchJob) bool {
	return j.base.key() == other.base.key() && j.sharesTagNames() == other.sharesTagNames() &&
		j.chiselRelease == other.chiselRelease && slices.Equal(j.platforms, other.platforms)
}

// failCollisions fails every pending job whose destination another pending job
// also writes, because the last one to finish would replace the other's image.
func failCollisions(jobs []*patchJob, destination func(*patchJob) imageRef) {
	byDestination := make(map[string][]*patchJob)
	for _, j := range jobs {
		if !j.done() {
			key := destination(j).key()
			byDestination[key] = append(byDestination[key], j)
		}
	}
	for _, group := range byDestination {
		if len(group) < 2 {
			continue
		}
		sources := make([]string, len(group))
		for i, j := range group {
			sources[i] = j.source.String()
		}
		for _, j := range group {
			j.fail(fmt.Errorf("%s would all be written to %s; give each its own target.registry or target.tag, or list an image only once",
				strings.Join(sources, ", "), destination(j)))
		}
	}
}

// failPlatformTagCollisions fails pending jobs that write each other's images
// through the tags of single platforms: patching a multi-platform image as "7.0"
// also writes "7.0-amd64" and so on. A pending job must not replace the images that
// another job made in earlier runs either.
func failPlatformTagCollisions(ctx context.Context, jobs []*patchJob) {
	type collision struct {
		multi, other *patchJob
		written      imageRef
	}
	var collisions []collision
	for _, multi := range jobs {
		if multi.done() {
			continue
		}
		repo := helm.CanonicalRepository(multi.output.repo)
		var targets *patchTargets
		for _, other := range jobs {
			if other == multi || helm.CanonicalRepository(other.base.repo) != repo {
				continue
			}
			tags := other.existing
			if !other.done() {
				tags = append(slices.Clone(tags), other.output.tag)
			}
			tags = slices.DeleteFunc(slices.Clone(tags), func(tag string) bool { return !mayBePlatformTag(tag, multi.output.tag) })
			if len(tags) == 0 {
				continue
			}
			// Only now does it matter whether the image has several platforms.
			if targets == nil {
				found, err := findPatchTargets(ctx, multi.source.String(), multi.platforms)
				if err != nil {
					multi.fail(fmt.Errorf("cannot tell whether %s:%s would be replaced by an image for one platform of %s: %w",
						multi.output.repo, tags[0], multi.source, err))
					break
				}
				targets = &found
			}
			if targets.single {
				break
			}
			for i := range targets.platforms {
				if tag := patch.ArchTag(multi.output.tag, &targets.platforms[i]); slices.Contains(tags, tag) {
					collisions = append(collisions, collision{multi, other, imageRef{repo: multi.output.repo, tag: tag}})
					break
				}
			}
		}
	}
	for _, c := range collisions {
		err := fmt.Errorf("%s has several platforms, and the image for one of them would be written to %s, which is a patched image of %s; give each its own target.registry or target.tag",
			c.multi.source, c.written, c.other.source)
		c.multi.fail(err)
		if !c.other.done() {
			c.other.fail(err)
		}
	}
	forEachPendingJob(jobs, func(j *patchJob) {
		if err := checkExistingPlatformTags(ctx, j); err != nil {
			j.fail(err)
		}
	})
}

// checkExistingPlatformTags fails if the images for single platforms of j would
// replace existing ones that were not made from the same source image.
func checkExistingPlatformTags(ctx context.Context, j *patchJob) error {
	var targets *patchTargets
	for _, tag := range j.repoTags {
		if !mayBePlatformTag(tag, j.output.tag) {
			continue
		}
		existing := imageRef{repo: j.output.repo, tag: tag}
		if targets == nil {
			found, err := findPatchTargets(ctx, j.source.String(), j.platforms)
			if err != nil {
				return fmt.Errorf("cannot tell whether %s would be replaced by an image for one platform of %s: %w", existing, j.source, err)
			}
			targets = &found
		}
		if targets.single || !slices.ContainsFunc(targets.platforms, func(p ocispec.Platform) bool { return patch.ArchTag(j.output.tag, &p) == tag }) {
			continue
		}
		own, err := madeFromSource(ctx, j, tag)
		if err != nil {
			return fmt.Errorf("failed to read the origin of %s: %w", existing, err)
		}
		if !own {
			return fmt.Errorf("%s has several platforms, and the image for one of them would replace %s, which was not made from it; use another target.registry or target.tag", j.source, existing)
		}
	}
	return nil
}

// mayBePlatformTag reports whether tag can name one platform of an image patched as
// base. Such a tag has the platform as the image spells it, such as x86_64.
func mayBePlatformTag(tag, base string) bool {
	suffix, ok := strings.CutPrefix(tag, base+"-")
	if !ok {
		return false
	}
	// A hyphen can belong to the architecture, as in x86-64, or precede a variant, as
	// the last one in x86-64-v2 does.
	names := []string{suffix}
	for i, c := range suffix {
		if c == '-' {
			names = append(names, suffix[:i]+"/"+suffix[i+1:])
		}
	}
	return slices.ContainsFunc(names, func(name string) bool {
		platform, err := platforms.Parse(linuxOS + "/" + name)
		return err == nil && patch.PatchesPlatform(&platform)
	})
}

// forEachPendingJob runs fn for every job that has no outcome yet.
func forEachPendingJob(jobs []*patchJob, fn func(*patchJob)) {
	var group errgroup.Group
	group.SetLimit(runtime.NumCPU())
	for _, j := range jobs {
		if !j.done() {
			group.Go(func() error {
				fn(j)
				return nil
			})
		}
	}
	_ = group.Wait()
}

// evaluateJob picks the versioned output tag, or skips the job if its latest
// patched image needs nothing.
func evaluateJob(ctx context.Context, j *patchJob, reports *reportIndex, opts *types.Options) {
	if err := ctx.Err(); err != nil {
		j.fail(err)
		return
	}
	existing, err := discoverExistingPatchTags(j.base.repo, j.base.tag, func(tag string) (bool, error) {
		return madeFromSource(ctx, j, tag)
	})
	if err != nil {
		if opts.Push {
			j.fail(fmt.Errorf("cannot tell which patched tags already exist, so a push could overwrite one: %w", err))
			return
		}
		log.Warnf("Failed to discover existing patched tags for %s: %v. Proceeding with tag %s", j.source, err, j.base.tag)
		j.output = j.base
		return
	}
	j.existing, j.repoTags = existing.revisions, existing.all
	action := evaluatePatchAction(j.base.repo, existing, opts.Scanner, reports, opts.PkgTypes, opts.LibraryPatchLevel, func() (patchTargets, error) {
		return findPatchTargets(ctx, j.source.String(), j.platforms)
	})
	if latest := latestPatchTag(existing.revisions); latest != "" {
		j.latest = imageRef{repo: j.base.repo, tag: latest}
	}
	if action.ShouldSkip {
		log.Debugf("Skipping patch for %s: %s", j.source, action.Reason)
		j.status, j.details = statusSkipped, action.Reason
		return
	}
	j.output = imageRef{repo: j.base.repo, tag: action.ResolvedTag}
}

func runJob(ctx context.Context, j *patchJob, reports *reportIndex, outputs *jobOutputs, opts *types.Options) {
	jobOpts := *opts // Shallow copy of the global options
	jobOpts.Image = j.source.String()
	jobOpts.PatchedTag = j.output.String()
	jobOpts.Platforms = j.platforms
	jobOpts.Suffix = ""
	jobOpts.ChiselRelease = j.chiselRelease
	jobOpts.OCIDir, jobOpts.Output = outputs.paths(j)

	cleanup, err := bindSourceReports(ctx, reports, j.latest, &jobOpts)
	if err != nil {
		j.fail(err)
		log.Errorf("Failed to patch %s: %v", j.source, err)
		return
	}
	defer cleanup()

	log.Debugf("Starting patch for %s with tag %s", j.source, j.output)
	err = patchImage(ctx, &jobOpts)
	switch {
	case err == nil:
		j.status = statusPatched
	case errors.Is(err, types.ErrNoUpdatesFound):
		j.status, j.details = statusCurrent, "no updates available"
	default:
		j.fail(err)
		log.Errorf("Failed to patch %s: %v", j.source, err)
	}
}

// jobOutputs gives each job of a run its own --oci-dir and --output, because a
// layout or VEX document describes one image.
type jobOutputs struct {
	ociDir, vex string
	names       map[*patchJob]string // empty for a run with a single job
	longest     int                  // length of the longest name
}

const (
	maxFileNameLength = 255 // of common file systems
	// maxOutputNameLength leaves room for what is added to a name.
	maxOutputNameLength = 220
	minOutputNameLength = 40
)

func newJobOutputs(jobs []*patchJob, opts *types.Options) *jobOutputs {
	outputs := &jobOutputs{ociDir: opts.OCIDir, vex: opts.Output}
	if len(jobs) < 2 {
		return outputs
	}
	outputs.names = make(map[*patchJob]string, len(jobs))
	used := make(map[string]struct{}, len(jobs))
	limit := max(maxOutputNameLength-len(filepath.Base(opts.Output)), minOutputNameLength)
	for _, j := range jobs {
		if j.done() {
			continue
		}
		name := strings.NewReplacer("/", "_", ":", "_").Replace(j.output.String())
		if len(name) > limit {
			sum := sha256.Sum256([]byte(j.output.String()))
			hash := hex.EncodeToString(sum[:8])
			name = name[:limit-len(hash)-1] + "_" + hash
		}
		for _, taken := used[name]; taken; _, taken = used[name] {
			name += "_"
		}
		used[name] = struct{}{}
		outputs.names[j] = name
		outputs.longest = max(outputs.longest, len(name))
	}
	return outputs
}

func (o *jobOutputs) paths(j *patchJob) (ociDir, vex string) {
	name, shared := o.names[j]
	if !shared {
		return o.ociDir, o.vex
	}
	if o.ociDir != "" {
		ociDir = filepath.Join(o.ociDir, name)
	}
	if o.vex != "" {
		extension := filepath.Ext(o.vex)
		stem := strings.TrimSuffix(filepath.Base(o.vex), extension)
		// With the same stem for all jobs, different names stay different files.
		if room := maxFileNameLength - o.longest - len(extension) - 1; len(stem) > room {
			stem = stem[:max(room, 0)]
		}
		vex = filepath.Join(filepath.Dir(o.vex), stem+"-"+name+extension)
	}
	return ociDir, vex
}

// resolveTargetTag resolves the target tag for a patched image based on the provided TargetSpec and the source tag.
func resolveTargetTag(target TargetSpec, sourceTag string) (string, error) {
	if target.Tag == "" {
		return sourceTag + "-patched", nil
	}

	tmpl, err := cachedTargetTagTemplate(target.Tag)
	if err != nil {
		return "", err
	}

	// Execute the template to generate the target tag.
	data := struct{ SourceTag string }{SourceTag: sourceTag}
	var builder strings.Builder
	builder.Grow(len(sourceTag) + len(target.Tag))
	if err := tmpl.Execute(&builder, data); err != nil {
		return "", fmt.Errorf("failed to execute tag template: %w", err)
	}

	return builder.String(), nil
}

func cachedTargetTagTemplate(tagTemplate string) (*template.Template, error) {
	if cached, ok := targetTagTemplateCache.Load(tagTemplate); ok {
		if tmpl, ok := cached.(*template.Template); ok {
			return tmpl, nil
		}
	}

	tmpl, err := template.New("tag").Parse(tagTemplate)
	if err != nil {
		return nil, fmt.Errorf("invalid target tag template: %w", err)
	}
	cached, _ := targetTagTemplateCache.LoadOrStore(tagTemplate, tmpl)
	if tmpl, ok := cached.(*template.Template); ok {
		return tmpl, nil
	}
	return nil, fmt.Errorf("invalid cached target tag template for %q", tagTemplate)
}

// printSummary prints a formatted summary table of all patch jobs.
func printSummary(results []patchJobStatus) {
	if len(results) == 0 {
		// No results to print.
		return
	}

	var buf bytes.Buffer
	writer := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)

	// Write table header.
	fmt.Fprintln(writer, "NAME\tSTATUS\tSOURCE IMAGE\tPATCHED TAG\tDETAILS")

	for _, res := range results {
		details := "OK"
		if res.Error != nil {
			details = res.Error.Error()
		} else if res.Details != "" {
			details = res.Details
		}
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", res.Name, res.Status, res.Source, res.Target, details)
	}

	// Flush the writer to ensure all content is written to the buffer.
	if err := writer.Flush(); err != nil {
		log.Warnf("Failed to flush summary table writer: %v", err)
	}
	log.Infof("\n\nBulk Patch Summary:\n%s", buf.String())
}

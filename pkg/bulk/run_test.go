package bulk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/helm"
	"github.com/project-copacetic/copacetic/pkg/types"
)

type values = map[string]interface{}

// fakeRun replaces helm, the registry and patching for one bulk or chart run.
type fakeRun struct {
	images   []string            // images the chart renders
	values   values              // values of the chart
	tags     map[string][]string // tags by normalized repository; nil fails the listing
	patchErr map[string]error    // result by source image
	recorded map[string][]string // BaseImage labels by image

	platforms map[string][]string // Linux architectures by source image; only amd64 if not listed

	mu      sync.Mutex
	jobs    map[string]types.Options // options by source image
	reports map[string][]string      // report file contents by source image
	pushed  []*helm.Chart
}

func (f *fakeRun) install(t *testing.T) {
	t.Helper()
	t.Setenv("COPA_EXPERIMENTAL", "1")
	f.jobs, f.reports = map[string]types.Options{}, map[string][]string{}

	download, render, renderWrapper, push := helm.DownloadChart, helm.RenderChart, helm.RenderWrapperChart, helm.PackageAndPushFunc
	patchFn, list, recorded, discover := patchImage, listAllTags, recordedBaseImages, discoverPlatforms
	t.Cleanup(func() {
		helm.DownloadChart, helm.RenderChart, helm.RenderWrapperChart, helm.PackageAndPushFunc = download, render, renderWrapper, push
		patchImage, listAllTags, recordedBaseImages, discoverPlatforms = patchFn, list, recorded, discover
	})
	discoverPlatforms = func(_ context.Context, image string) ([]types.PatchPlatform, error) {
		architectures, listed := f.platforms[image]
		if !listed {
			architectures = []string{"amd64"}
		}
		if len(architectures) == 0 {
			return nil, errors.New("503 from registry")
		}
		var result []types.PatchPlatform
		for _, arch := range architectures {
			result = append(result, types.PatchPlatform{Platform: ocispec.Platform{OS: linuxOS, Architecture: arch}})
		}
		return result, nil
	}

	helm.DownloadChart = func(context.Context, string, string, string) (*helm.Chart, error) {
		return &helm.Chart{Metadata: helm.Metadata{Name: "app", Version: "1.0.0"}, Values: f.values}, nil
	}
	helm.RenderChart = func(context.Context, *helm.Chart) (string, error) { return podManifest(f.images...), nil }
	// Every component is {repository, tag}, so a wrapper deploys its overrides on top of the chart's values.
	helm.RenderWrapperChart = func(_ context.Context, ch *helm.Chart) (string, error) {
		overrides, _ := ch.Values["app"].(values)
		var images []string
		for component, value := range f.values {
			image, _ := value.(values)
			if override, ok := overrides[component].(values); ok {
				image = override
			}
			tag := image["tag"]
			if tag == "" {
				tag = "1.0" // the chart's default
			}
			images = append(images, fmt.Sprintf("%v:%v", image["repository"], tag))
		}
		return podManifest(images...), nil
	}
	helm.PackageAndPushFunc = func(_ context.Context, ch *helm.Chart, ref string) (string, error) {
		f.pushed = append(f.pushed, ch)
		return ref, nil
	}
	listAllTags = func(repo name.Repository) ([]string, error) {
		tags, found := f.tags[repo.Name()]
		if found && tags == nil {
			return nil, errors.New("503 from registry")
		}
		return tags, nil
	}
	recordedBaseImages = func(_ context.Context, image string) ([]string, error) { return f.recorded[image], nil }
	patchImage = func(_ context.Context, opts *types.Options) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if _, again := f.jobs[opts.Image]; again {
			t.Errorf("%s was patched twice", opts.Image)
		}
		f.jobs[opts.Image] = *opts
		if opts.Report != "" {
			files := []string{opts.Report}
			if info, err := os.Stat(opts.Report); err == nil && info.IsDir() {
				files, _ = filepath.Glob(filepath.Join(opts.Report, "*"))
			}
			for _, file := range files {
				data, _ := os.ReadFile(file)
				f.reports[opts.Image] = append(f.reports[opts.Image], string(data))
			}
		}
		return f.patchErr[opts.Image]
	}
}

// patched returns the destination of each patched source image.
func (f *fakeRun) patched() map[string]string {
	result := make(map[string]string, len(f.jobs))
	for source := range f.jobs {
		result[source] = f.jobs[source].PatchedTag
	}
	return result
}

func podManifest(images ...string) string {
	manifest := "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n"
	for _, image := range images {
		manifest += "  - image: \"" + image + "\"\n"
	}
	return manifest
}

func component(repository, tag string) values {
	return values{"repository": repository, "tag": tag}
}

const chartConfig = `
chartTarget: {registry: "oci://r.io/charts"}
charts: [{name: app, version: "1.0.0", repository: "oci://r.io/src"}]
`

func runBulk(t *testing.T, config string, opts *types.Options) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("apiVersion: copa.sh/v1alpha1\nkind: PatchConfig\n"+config), 0o600))
	return PatchFromConfig(context.Background(), path, opts)
}

func runChart(opts *types.Options) error {
	opts.ChartName, opts.ChartVersion, opts.ChartRepo, opts.ChartRegistry = "app", "1.0.0", "oci://r.io/src", "oci://r.io/charts"
	opts.Push = true
	return PatchChart(context.Background(), opts)
}

func TestBulkOutcomes(t *testing.T) {
	const images = `images:
  - {name: redis, image: redis, tags: {strategy: list, list: ["7.0"]}}
  - {name: nginx, image: nginx, tags: {strategy: list, list: ["1.0"]}}
`
	upToDate := fmt.Errorf("patch: %w", types.ErrNoUpdatesFound)
	pushDenied := errors.New("push denied")
	tests := []struct {
		name     string
		patchErr map[string]error
		ignore   bool
		wantErr  error
	}{
		{name: "one current, one patched", patchErr: map[string]error{"redis:7.0": upToDate}},
		{name: "all current", patchErr: map[string]error{"redis:7.0": upToDate, "nginx:1.0": upToDate}},
		{name: "one current, one failed", patchErr: map[string]error{"redis:7.0": upToDate, "nginx:1.0": pushDenied}, wantErr: pushDenied},
		{name: "ignored failure", patchErr: map[string]error{"nginx:1.0": pushDenied}, ignore: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := &fakeRun{patchErr: tt.patchErr}
			run.install(t)
			err := runBulk(t, images, &types.Options{Push: true, IgnoreError: tt.ignore})
			assert.Len(t, run.jobs, 2)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			assert.NotErrorIs(t, err, types.ErrNoUpdatesFound)
		})
	}
}

func TestBulkTargetTagMustBeATag(t *testing.T) {
	run := &fakeRun{}
	run.install(t)
	config := fmt.Sprintf(`images: [{name: app, image: r.io/app, target: {tag: "release@sha256:%s"}, tags: {strategy: list, list: ["1.0"]}}]`, strings.Repeat("a", 64))
	err := runBulk(t, config, &types.Options{Push: true})
	require.ErrorContains(t, err, "not a valid tag")
	assert.Empty(t, run.jobs)
}

func TestChartWithTwoSpellingsOfOneImage(t *testing.T) {
	run := &fakeRun{
		images: []string{"nginx:1.0", "docker.io/library/nginx:1.0"},
		values: values{"a": component("nginx", "1.0"), "b": component("docker.io/library/nginx", "1.0")},
	}
	run.install(t)
	require.NoError(t, runChart(&types.Options{}))
	require.Len(t, run.jobs, 1)
	require.Len(t, run.pushed, 1)
	patched := component("nginx", "1.0-patched")
	assert.Equal(t, values{"app": values{"a": patched, "b": patched}}, run.pushed[0].Values)
}

func TestBulkTagDiscoveryFailure(t *testing.T) {
	run := &fakeRun{tags: map[string][]string{"index.docker.io/library/nginx": nil}}
	run.install(t)
	err := runBulk(t, `images:
  - {name: redis, image: redis, tags: {strategy: list, list: ["7.0"]}}
  - {name: nginx, image: nginx, tags: {strategy: latest}}
`, &types.Options{Push: true})
	require.ErrorContains(t, err, "error discovering tags")
	assert.Equal(t, map[string]string{"redis:7.0": "redis:7.0-patched"}, run.patched())
}

func TestBulkFailedTagListing(t *testing.T) {
	const images = `images: [{name: nginx, image: nginx, tags: {strategy: list, list: ["1.0"]}}]`
	run := &fakeRun{tags: map[string][]string{"index.docker.io/library/nginx": nil}}
	run.install(t)
	require.ErrorContains(t, runBulk(t, images, &types.Options{Push: true}), "could overwrite")
	assert.Empty(t, run.jobs)

	require.NoError(t, runBulk(t, images, &types.Options{}))
	assert.Equal(t, map[string]string{"nginx:1.0": "nginx:1.0-patched"}, run.patched())
}

func TestBulkJobIdentity(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		want    map[string]string
		wantErr string
	}{
		{
			name: "two spellings of one image",
			config: `images:
  - {name: a, image: nginx, tags: {strategy: list, list: ["1.0", "1.0"]}}
  - {name: b, image: docker.io/library/nginx, tags: {strategy: list, list: ["1.0"]}}
`,
			want: map[string]string{"nginx:1.0": "nginx:1.0-patched"},
		},
		{
			name: "two spellings with different settings",
			config: `images:
  - {name: a, image: nginx, platforms: [linux/amd64], tags: {strategy: list, list: ["1.0"]}}
  - {name: b, image: docker.io/library/nginx, tags: {strategy: list, list: ["1.0"]}}
`,
			want:    map[string]string{},
			wantErr: "nginx:1.0, docker.io/library/nginx:1.0 would all be written to nginx:1.0-patched",
		},
		{
			name: "two images with one destination",
			config: `target: {registry: ghcr.io/me}
images:
  - {name: a, image: team-a/redis, tags: {strategy: list, list: ["7.0"]}}
  - {name: b, image: team-b/redis, tags: {strategy: list, list: ["7.0", "8.0"]}}
`,
			want:    map[string]string{"team-b/redis:8.0": "ghcr.io/me/redis:8.0-patched"},
			wantErr: "team-a/redis:7.0, team-b/redis:7.0 would all be written to ghcr.io/me/redis:7.0-patched",
		},
		{
			name: "one image with two destinations",
			config: `images:
  - {name: a, image: nginx, tags: {strategy: list, list: ["1.0"]}}
  - {name: b, image: docker.io/library/nginx, target: {registry: ghcr.io/me}, tags: {strategy: list, list: ["1.0"]}}
`,
			want: map[string]string{"nginx:1.0": "nginx:1.0-patched", "docker.io/library/nginx:1.0": "ghcr.io/me/nginx:1.0-patched"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := &fakeRun{}
			run.install(t)
			err := runBulk(t, tt.config, &types.Options{Push: true})
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.want, run.patched())
		})
	}
}

func TestBulkTargetTagWithoutSuffix(t *testing.T) {
	const config = `target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}"}
images: [{name: ubi, image: quay.io/ubi, tags: {strategy: list, list: ["9.4"]}}]`
	tests := []struct {
		name     string
		tags     []string
		recorded map[string][]string
		want     string
	}{
		{name: "tag of another source is not a revision", tags: []string{"9.4", "9.4-1123"}, want: "ghcr.io/me/ubi:9.4-1"},
		{name: "unproven tag is not overwritten", tags: []string{"9.4", "9.4-1"}, want: "ghcr.io/me/ubi:9.4-2"},
		{
			name: "recorded revision", tags: []string{"9.4", "9.4-7", "9.4-1123"},
			recorded: map[string][]string{"ghcr.io/me/ubi:9.4-7": {"quay.io/ubi:9.4"}, "ghcr.io/me/ubi:9.4-1123": {"quay.io/ubi:9.4-1123"}},
			want:     "ghcr.io/me/ubi:9.4-8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := &fakeRun{tags: map[string][]string{"ghcr.io/me/ubi": tt.tags}, recorded: tt.recorded}
			run.install(t)
			require.NoError(t, runBulk(t, config, &types.Options{Push: true}))
			assert.Equal(t, map[string]string{"quay.io/ubi:9.4": tt.want}, run.patched())
		})
	}
}

// An existing image under the target's name can come from another source, because the
// target registry keeps only the last part of a repository.
func TestBulkDoesNotSkipForAnotherSourcesImage(t *testing.T) {
	const byDigest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tt := range []struct {
		suffix, recorded string
		skipped          bool
	}{
		{suffix: "", recorded: "team-a/redis:7.0", skipped: true},
		{suffix: "", recorded: "team-b/redis:7.0"},
		{suffix: "", recorded: ""},
		{suffix: "", recorded: "team-a/redis" + byDigest}, // could be made from another tag
		{suffix: "-patched", recorded: "team-a/redis:7.0", skipped: true},
		{suffix: "-patched", recorded: "team-b/redis:7.0"},
		{suffix: "-patched", recorded: "docker.io/team-a/redis" + byDigest, skipped: true},
		{suffix: "-patched", recorded: "team-b/redis" + byDigest},
		{suffix: "-patched", recorded: "team-a/redis"}, // is team-a/redis:latest
	} {
		t.Run(tt.suffix+" "+tt.recorded, func(t *testing.T) {
			existing := "7.0" + tt.suffix
			report := filepath.Join(t.TempDir(), "report.json")
			require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"ghcr.io/me/redis:`+existing+`","Metadata":{"OS":{"Family":"debian","Name":"12"},`+
				`"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`), 0o600))
			run := &fakeRun{
				platforms: map[string][]string{"team-a/redis:7.0": {"amd64"}},
				tags:      map[string][]string{"ghcr.io/me/redis": {existing}},
				recorded:  map[string][]string{"ghcr.io/me/redis:" + existing: strings.Fields(tt.recorded)},
			}
			run.install(t)
			require.NoError(t, runBulk(t, `
target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}`+tt.suffix+`"}
images: [{name: a, image: team-a/redis, tags: {strategy: list, list: ["7.0"]}}]
`, &types.Options{Push: true, Report: report, Scanner: "trivy", PkgTypes: "os"}))
			want := map[string]string{"team-a/redis:7.0": "ghcr.io/me/redis:" + existing + "-1"}
			if tt.skipped {
				want = map[string]string{}
			}
			assert.Equal(t, want, run.patched())
		})
	}
}

func TestSourceReportCoversEachInstallation(t *testing.T) {
	dir := t.TempDir()
	report := func(name, path, installed string) string {
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, []byte(fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"app:1.0","Metadata":{"ImageConfig":{"architecture":"amd64","os":"linux"}},`+
			`"Results":[{"Class":"lang-pkgs","Type":"python-pkg","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"urllib3","PkgPath":%q,"InstalledVersion":%q,"FixedVersion":"1.26.9"}]}]}`,
			path, installed)), 0o600))
		return file
	}
	source := report("source.json", "a/site-packages/urllib3-1.26.4.dist-info/METADATA", "1.26.4")
	opts := &types.Options{Scanner: "trivy", PkgTypes: "library", LibraryPatchLevel: "patch"}
	upgraded := report("upgraded.json", "a/site-packages/urllib3-1.26.5.dist-info/METADATA", "1.26.5")
	require.NoError(t, checkSourceReportsCover([]string{source}, []string{upgraded}, opts))
	elsewhere := report("elsewhere.json", "b/site-packages/urllib3-1.26.4.dist-info/METADATA", "1.26.4")
	require.ErrorContains(t, checkSourceReportsCover([]string{source}, []string{elsewhere}, opts), "does not list the fix for CVE-1 in urllib3")
}

func TestBulkOutputPaths(t *testing.T) {
	run := &fakeRun{}
	run.install(t)
	opts := &types.Options{OCIDir: "out", Output: "dir/vex.json"}
	require.NoError(t, runBulk(t, `images: [{name: redis, image: redis, tags: {strategy: list, list: ["7.0"]}}]`, opts))
	assert.Equal(t, "out", run.jobs["redis:7.0"].OCIDir)
	assert.Equal(t, "dir/vex.json", run.jobs["redis:7.0"].Output)

	run = &fakeRun{}
	run.install(t)
	require.NoError(t, runBulk(t, `images: [{name: redis, image: r.io/redis, tags: {strategy: list, list: ["7.0", "8.0"]}}]`, opts))
	for _, version := range []string{"7.0", "8.0"} {
		job := run.jobs["r.io/redis:"+version]
		assert.Equal(t, filepath.Join("out", "r.io_redis_"+version+"-patched"), job.OCIDir)
		assert.Equal(t, "dir/vex-r.io_redis_"+version+"-patched.json", job.Output)
	}
}

func writeReport(t *testing.T, path, artifact, arch string) string {
	t.Helper()
	report := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":%q,"Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageConfig":{"architecture":%q,"os":"linux"}},`+
		`"Results":[{"Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"openssl","InstalledVersion":"1","FixedVersion":"2"}]}]}`, artifact, arch)
	require.NoError(t, os.WriteFile(path, []byte(report), 0o600))
	return report
}

func TestBulkReports(t *testing.T) {
	const images = `images:
  - {name: nginx, image: nginx, tags: {strategy: list, list: ["1.0"]}}
  - {name: redis, image: redis, tags: {strategy: list, list: ["7.0"]}}
`
	both := []string{"amd64", "arm64"}
	tests := []struct {
		name          string
		reports       [][2]string // ArtifactName and architecture
		platforms     []string    // of every source image
		config        string
		pkgTypes      string
		wantReports   map[string][]int // indexes into reports by source image
		wantDirectory bool
		wantPlatforms []string
		wantErr       string
	}{
		{
			name:      "reports of patched images are never forwarded",
			reports:   [][2]string{{"nginx:1.0-patched", "amd64"}, {"redis:7.0-patched", "amd64"}},
			platforms: []string{"amd64"}, pkgTypes: "os",
		},
		{
			name:      "report of the source image",
			reports:   [][2]string{{"nginx:1.0-patched", "amd64"}, {"docker.io/library/nginx:1.0", "amd64"}},
			platforms: []string{"amd64"}, pkgTypes: "os",
			wantReports: map[string][]int{"nginx:1.0": {1}},
		},
		{
			name:      "report of another platform",
			reports:   [][2]string{{"nginx:1.0", "arm64"}},
			platforms: []string{"amd64"}, pkgTypes: "os",
		},
		{
			name:      "reports of every platform",
			reports:   [][2]string{{"nginx:1.0", "arm64"}, {"nginx:1.0", "amd64"}},
			platforms: both, pkgTypes: "os",
			wantReports: map[string][]int{"nginx:1.0": {0, 1}}, wantDirectory: true,
		},
		{
			name:      "one platform is missing",
			reports:   [][2]string{{"nginx:1.0", "amd64"}},
			platforms: both, pkgTypes: "os",
		},
		{
			name:      "the missing platform is not selected",
			reports:   [][2]string{{"nginx:1.0", "amd64"}},
			platforms: both, pkgTypes: "os",
			config:      `images: [{name: nginx, image: nginx, platforms: [linux/amd64], tags: {strategy: list, list: ["1.0"]}}]`,
			wantReports: map[string][]int{"nginx:1.0": {0}}, wantDirectory: true, wantPlatforms: []string{"linux/amd64"},
		},
		{
			name:      "library packages need a report of the source image",
			reports:   [][2]string{{"nginx:1.0", "amd64"}, {"redis:7.0-patched", "amd64"}},
			platforms: []string{"amd64"}, pkgTypes: "os,library",
			wantReports: map[string][]int{"nginx:1.0": {0}},
			wantErr:     `there is no report with ArtifactName "redis:7.0"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			contents := make([]string, len(tt.reports))
			for i, report := range tt.reports {
				contents[i] = writeReport(t, filepath.Join(dir, fmt.Sprintf("%d.json", i)), report[0], report[1])
			}
			config := tt.config
			if config == "" {
				config = images
			}

			run := &fakeRun{platforms: map[string][]string{"nginx:1.0": tt.platforms, "redis:7.0": tt.platforms}}
			run.install(t)
			err := runBulk(t, config, &types.Options{Push: true, Report: dir, Scanner: "trivy", PkgTypes: tt.pkgTypes})
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			require.Contains(t, run.jobs, "nginx:1.0")
			for source := range run.jobs {
				var want []string
				for _, i := range tt.wantReports[source] {
					want = append(want, contents[i])
				}
				assert.ElementsMatch(t, want, run.reports[source], source)
				assert.NotEqual(t, dir, run.jobs[source].Report)
			}
			job := run.jobs["nginx:1.0"]
			assert.Equal(t, tt.wantPlatforms, job.Platforms)
			assert.Equal(t, tt.wantDirectory, job.Report != "" && filepath.Ext(job.Report) == "")
		})
	}
}

func TestSourceReportOlderThanPatchedImageReport(t *testing.T) {
	dir := t.TempDir()
	source, same, newer := filepath.Join(dir, "source.json"), filepath.Join(dir, "same.json"), filepath.Join(dir, "newer.json")
	writeReport(t, source, "nginx:1.0", "amd64")
	content := writeReport(t, same, "nginx:1.0-patched", "amd64")
	require.NoError(t, os.WriteFile(newer, []byte(strings.Replace(content, "CVE-1", "CVE-2", 1)), 0o600))
	opts := &types.Options{Scanner: "trivy", PkgTypes: "os"}
	require.NoError(t, checkSourceReportsCover([]string{source}, []string{same}, opts))
	otherFix := filepath.Join(dir, "other-fix.json")
	require.NoError(t, os.WriteFile(otherFix, []byte(strings.Replace(content, `"FixedVersion":"2"`, `"FixedVersion":"3"`, 1)), 0o600))
	require.ErrorContains(t, checkSourceReportsCover([]string{source}, []string{otherFix}, opts), "does not list the fix for CVE-1 in openssl")
	require.ErrorContains(t, checkSourceReportsCover([]string{source}, []string{same, newer}, opts), "does not list the fix for CVE-2 in openssl")
}

func TestChartReportFileAppliesToItsImageOnly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.json")
	report := writeReport(t, file, "nginx:1.0", "amd64")
	run := &fakeRun{images: []string{"nginx:1.0", "redis:7.0"}, values: values{"a": component("nginx", "1.0"), "b": component("redis", "7.0")}}
	run.install(t)
	require.NoError(t, runChart(&types.Options{Report: file, Scanner: "trivy", PkgTypes: "os"}))
	assert.Equal(t, map[string][]string{"nginx:1.0": {report}}, run.reports)
	assert.Len(t, run.jobs, 2)
}

func TestChartRuns(t *testing.T) {
	upToDate := map[string]error{"redis:7.0": types.ErrNoUpdatesFound}
	twoImages := func() *fakeRun {
		return &fakeRun{images: []string{"redis:7.0", "nginx:1.0"}, values: values{"r": component("redis", "7.0"), "n": component("nginx", "1.0")}}
	}
	tests := []struct {
		name       string
		run        *fakeRun
		config     string // added to a config with the chart
		configOnly bool   // --chart cannot express the case
		ignore     bool
		want       map[string]string
		wantValues values // overrides in the published wrapper; nil if there is none
		wantErr    string
	}{
		{
			name:       "all patched",
			run:        twoImages(),
			want:       map[string]string{"redis:7.0": "redis:7.0-patched", "nginx:1.0": "nginx:1.0-patched"},
			wantValues: values{"r": component("redis", "7.0-patched"), "n": component("nginx", "1.0-patched")},
		},
		{
			name: "current image keeps its reference",
			run: func() *fakeRun {
				run := twoImages()
				run.patchErr = upToDate
				return run
			}(),
			want:       map[string]string{"redis:7.0": "redis:7.0-patched", "nginx:1.0": "nginx:1.0-patched"},
			wantValues: values{"n": component("nginx", "1.0-patched")},
		},
		{
			name: "current image with an existing patched tag",
			run: func() *fakeRun {
				run := twoImages()
				run.patchErr = upToDate
				run.tags = map[string][]string{"index.docker.io/library/redis": {"7.0", "7.0-patched"}}
				return run
			}(),
			want:       map[string]string{"redis:7.0": "redis:7.0-patched-1", "nginx:1.0": "nginx:1.0-patched"},
			wantValues: values{"n": component("nginx", "1.0-patched")},
		},
		{
			name: "current image tells whose place has a default tag",
			run: &fakeRun{
				images: []string{"nginx:1.0", "nginx:2.0"}, values: values{"a": component("nginx", ""), "b": component("nginx", "2.0")},
				patchErr: map[string]error{"nginx:2.0": types.ErrNoUpdatesFound},
			},
			want:       map[string]string{"nginx:1.0": "nginx:1.0-patched", "nginx:2.0": "nginx:2.0-patched"},
			wantValues: values{"a": component("nginx", "1.0-patched")},
		},
		{
			name: "all current",
			run: &fakeRun{
				images: []string{"redis:7.0"}, values: values{"r": component("redis", "7.0")}, patchErr: upToDate,
			},
			want: map[string]string{"redis:7.0": "redis:7.0-patched"},
		},
		{
			name: "failed image blocks the wrapper",
			run: func() *fakeRun {
				run := twoImages()
				run.patchErr = map[string]error{"redis:7.0": errors.New("boom")}
				return run
			}(),
			ignore:  true,
			want:    map[string]string{"redis:7.0": "redis:7.0-patched", "nginx:1.0": "nginx:1.0-patched"},
			wantErr: "not publishing wrapper",
		},
		{
			name: "existing patched tags are not overwritten",
			run: &fakeRun{
				images: []string{"redis:7.0"}, values: values{"r": component("redis", "7.0")},
				tags: map[string][]string{"index.docker.io/library/redis": {"7.0", "7.0-patched", "7.0-patched-1"}},
			},
			want:       map[string]string{"redis:7.0": "redis:7.0-patched-2"},
			wantValues: values{"r": component("redis", "7.0-patched-2")},
		},
		{
			name:       "same image in two places",
			run:        &fakeRun{images: []string{"nginx:1.0"}, values: values{"a": component("nginx", "1.0"), "b": component("nginx", "1.0")}},
			want:       map[string]string{"nginx:1.0": "nginx:1.0-patched"},
			wantValues: values{"a": component("nginx", "1.0-patched"), "b": component("nginx", "1.0-patched")},
		},
		{
			name:    "image that the values do not reach",
			run:     &fakeRun{images: []string{"nginx:1.0"}, values: values{"a": component("nginx", "1.0"), "b": component("nginx", "")}},
			want:    map[string]string{"nginx:1.0": "nginx:1.0-patched"},
			wantErr: "do not reach every image",
		},
		{
			name: "config rule does not replace the chart's tag",
			run: &fakeRun{
				images: []string{"nginx:1.0.0"}, values: values{"n": component("nginx", "1.0.0")},
				tags: map[string][]string{"index.docker.io/library/nginx": {"1.0.0", "2.0.0"}},
			},
			configOnly: true,
			config:     `images: [{name: nginx, image: docker.io/library/nginx, target: {tag: "{{ .SourceTag }}-fixed"}, tags: {strategy: latest}}]`,
			want:       map[string]string{"docker.io/library/nginx:2.0.0": "docker.io/library/nginx:2.0.0-fixed", "nginx:1.0.0": "nginx:1.0.0-fixed"},
			wantValues: values{"n": component("nginx", "1.0.0-fixed")},
		},
		{
			name:       "same image name in another namespace",
			run:        &fakeRun{images: []string{"quay.io/acme/nginx:1.0"}, values: values{"n": component("quay.io/acme/nginx", "1.0")}},
			configOnly: true,
			config:     `images: [{name: nginx, image: nginx, tags: {strategy: list, list: ["1.0"]}}]`,
			want:       map[string]string{"nginx:1.0": "nginx:1.0-patched", "quay.io/acme/nginx:1.0": "quay.io/acme/nginx:1.0-patched"},
			wantValues: values{"n": component("quay.io/acme/nginx", "1.0-patched")},
		},
		{
			name: "override applies to each place's own tag",
			run: &fakeRun{
				images: []string{"vector:0.53-libc", "vector:0.52-libc"},
				values: values{"a": component("vector", "0.53-libc"), "b": component("vector", "0.52-libc")},
			},
			configOnly: true,
			config:     `overrides: {vector: {from: libc, to: debian, valuePath: a}}`,
			want:       map[string]string{"vector:0.53-debian": "vector:0.53-debian-patched", "vector:0.52-debian": "vector:0.52-debian-patched"},
			wantValues: values{"a": component("vector", "0.53-debian-patched"), "b": component("vector", "0.52-debian-patched")},
		},
	}
	for _, tt := range tests {
		for _, mode := range []string{"chart", "config"} {
			if tt.configOnly && mode == "chart" {
				continue
			}
			t.Run(tt.name+"/"+mode, func(t *testing.T) {
				run := &fakeRun{images: tt.run.images, values: tt.run.values, tags: tt.run.tags, patchErr: tt.run.patchErr}
				run.install(t)
				opts := &types.Options{Push: true, IgnoreError: tt.ignore}
				var err error
				if mode == "chart" {
					err = runChart(opts)
				} else {
					err = runBulk(t, chartConfig+tt.config, opts)
				}
				if tt.wantErr == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tt.wantErr)
				}
				assert.Equal(t, tt.want, run.patched())
				if tt.wantValues == nil {
					assert.Empty(t, run.pushed)
					return
				}
				require.Len(t, run.pushed, 1)
				assert.Equal(t, values{"app": tt.wantValues}, run.pushed[0].Values)
			})
		}
	}
}

func TestChartRegistryFlagRequiresPush(t *testing.T) {
	run := &fakeRun{images: []string{"redis:7.0"}, values: values{"r": component("redis", "7.0")}}
	run.install(t)
	err := runBulk(t, `charts: [{name: app, version: "1.0.0", repository: "oci://r.io/src"}]`, &types.Options{ChartRegistry: "oci://r.io/charts"})
	require.ErrorContains(t, err, "requires --push")
	assert.Empty(t, run.pushed)
}

func TestChartModeKeepsImageOptions(t *testing.T) {
	run := &fakeRun{images: []string{"redis:7.0"}, values: values{"r": component("redis", "7.0")}}
	run.install(t)
	require.NoError(t, runChart(&types.Options{Platforms: []string{"linux/amd64"}, ChiselRelease: "ubuntu-24.04"}))
	assert.Equal(t, []string{"linux/amd64"}, run.jobs["redis:7.0"].Platforms)
	assert.Equal(t, "ubuntu-24.04", run.jobs["redis:7.0"].ChiselRelease)
}

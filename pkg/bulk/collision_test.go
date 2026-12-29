package bulk

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/vex"
)

// A multi-platform image is also written under one tag per platform.
func TestPlatformTagsCollide(t *testing.T) {
	const config = `
target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}"}
images:
  - {name: a, image: team-a/redis, platforms: [%s], tags: {strategy: list, list: ["7.0"]}}
  - {name: b, image: team-b/redis, tags: {strategy: list, list: ["%s"]}}
`
	const collides = "the image for one of them would be written to ghcr.io/me/redis:7.0-"
	for _, tt := range []struct {
		name      string
		platforms []string // of the first image; empty if they cannot be discovered
		selected  string
		other     string // tag of the second image
		patched   int
		wantErr   string
	}{
		{name: "same tag", platforms: []string{"amd64", "arm64"}, other: "7.0-amd64", wantErr: collides + "amd64"},
		{name: "x86_64", platforms: []string{"x86_64", "aarch64"}, other: "7.0-x86_64", wantErr: collides + "x86_64"},
		{name: "aarch64", platforms: []string{"x86_64", "aarch64"}, other: "7.0-aarch64", wantErr: collides + "aarch64"},
		{name: "x86-64", platforms: []string{"x86-64", "arm64"}, other: "7.0-x86-64", wantErr: collides + "x86-64"},
		{name: "single platform", platforms: []string{"amd64"}, other: "7.0-amd64", patched: 2},
		{name: "other architecture", platforms: []string{"amd64", "arm64"}, other: "7.0-s390x", patched: 2},
		{name: "architecture not selected", platforms: []string{"amd64", "arm64"}, selected: "linux/arm64", other: "7.0-amd64", patched: 2},
		{name: "no architecture", platforms: []string{"amd64", "arm64"}, other: "7.0-alpine", patched: 2},
		{name: "unknown platforms", platforms: []string{}, other: "7.0-amd64", patched: 1, wantErr: "cannot tell whether ghcr.io/me/redis:7.0-amd64 would be replaced"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := &fakeRun{platforms: map[string][]string{"team-a/redis:7.0": tt.platforms}}
			run.install(t)
			err := runBulk(t, fmt.Sprintf(config, tt.selected, tt.other), &types.Options{Push: true})
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			assert.Len(t, run.jobs, tt.patched)
		})
	}
}

// A skipped image already exists and must not be replaced.
func TestPlatformTagKeepsSkippedImage(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"ghcr.io/me/redis:7.0-amd64","Metadata":{"OS":{"Family":"debian","Name":"12"},`+
		`"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`), 0o600))
	run := &fakeRun{
		platforms: map[string][]string{"team-a/redis:7.0": {"amd64", "arm64"}},
		tags:      map[string][]string{"ghcr.io/me/redis": {"7.0-amd64"}},
		recorded:  map[string][]string{"ghcr.io/me/redis:7.0-amd64": {"team-b/redis:7.0-amd64"}},
	}
	run.install(t)
	err := runBulk(t, `
target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}"}
images:
  - {name: a, image: team-a/redis, tags: {strategy: list, list: ["7.0"]}}
  - {name: b, image: team-b/redis, tags: {strategy: list, list: ["7.0-amd64"]}}
`, &types.Options{Push: true, Report: report, Scanner: "trivy", PkgTypes: "os"})
	require.ErrorContains(t, err, "which is a patched image of team-b/redis:7.0-amd64")
	assert.Empty(t, run.jobs)

	// The same holds if that image is due for another patch, which gets a new tag.
	run = &fakeRun{platforms: run.platforms, tags: run.tags, recorded: run.recorded}
	run.install(t)
	err = runBulk(t, `
target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}"}
images:
  - {name: a, image: team-a/redis, tags: {strategy: list, list: ["7.0"]}}
  - {name: b, image: team-b/redis, tags: {strategy: list, list: ["7.0-amd64"]}}
`, &types.Options{Push: true})
	require.ErrorContains(t, err, "written to ghcr.io/me/redis:7.0-amd64")
	assert.Empty(t, run.jobs)
}

// The tags of single platforms can exist without a job for them.
func TestPlatformTagKeepsUnrelatedImage(t *testing.T) {
	const config = `
target: {registry: ghcr.io/me, tag: "{{ .SourceTag }}%s"}
images: [{name: a, image: team-a/redis, tags: {strategy: list, list: ["7.0"]}}]
`
	both := []string{"amd64", "arm64"}
	for _, tt := range []struct {
		name, suffix string
		platforms    []string
		tags         []string
		recorded     string // sources of the platforms of the existing image
		wantErr      string
	}{
		{name: "unrelated", platforms: both, tags: []string{"7.0-amd64"}, wantErr: "would replace ghcr.io/me/redis:7.0-amd64, which was not made from it"},
		{name: "other source", platforms: both, tags: []string{"7.0-arm64"}, recorded: "team-b/redis:7.0", wantErr: "would replace ghcr.io/me/redis:7.0-arm64"},
		{name: "from an incomplete run", platforms: both, tags: []string{"7.0-amd64"}, recorded: "docker.io/team-a/redis:7.0"},
		{name: "index of several sources", platforms: both, tags: []string{"7.0-amd64"}, recorded: "team-a/redis:7.0 team-b/redis:7.0", wantErr: "would replace ghcr.io/me/redis:7.0-amd64"},
		{name: "single platform", platforms: []string{"amd64"}, tags: []string{"7.0-amd64"}},
		{name: "another architecture", platforms: both, tags: []string{"7.0-s390x", "7.0-alpine"}},
		{
			name: "default suffix, other source", suffix: "-patched", platforms: both, tags: []string{"7.0-patched-amd64"}, recorded: "team-b/redis:7.0",
			wantErr: "would replace ghcr.io/me/redis:7.0-patched-amd64",
		},
		{name: "default suffix, from an incomplete run", suffix: "-patched", platforms: both, tags: []string{"7.0-patched-amd64"}, recorded: "team-a/redis:7.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := &fakeRun{
				platforms: map[string][]string{"team-a/redis:7.0": tt.platforms},
				tags:      map[string][]string{"ghcr.io/me/redis": tt.tags},
				recorded:  map[string][]string{"ghcr.io/me/redis:" + tt.tags[0]: strings.Fields(tt.recorded)},
			}
			run.install(t)
			err := runBulk(t, fmt.Sprintf(config, tt.suffix), &types.Options{Push: true})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, run.jobs)
				return
			}
			require.NoError(t, err)
			assert.Len(t, run.jobs, 1)
		})
	}
}

// Library-only reports of both images must not make an unscanned image current.
func TestSourceReportWithoutOSScan(t *testing.T) {
	dir := t.TempDir()
	for i, artifact := range []string{"nginx:1.0", "nginx:1.0-patched"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.json", i)), fmt.Appendf(nil,
			`{"SchemaVersion":2,"ArtifactName":%q,"Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageConfig":{"architecture":"amd64","os":"linux"}},`+
				`"Results":[{"Class":"lang-pkgs","Type":"gobinary","Target":"app"}]}`, artifact), 0o600))
	}
	// A platform that is not patched needs no such result.
	for i, arch := range []string{"amd64", "arm64"} {
		selected := t.TempDir()
		writeReport(t, filepath.Join(selected, "amd64.json"), "nginx:1.0", "amd64")
		unscanned, err := os.ReadFile(filepath.Join(dir, "0.json"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(selected, "arm64.json"), []byte(strings.Replace(string(unscanned), "amd64", "arm64", 1)), 0o600))
		run := &fakeRun{platforms: map[string][]string{"nginx:1.0": {"amd64", "arm64"}}}
		run.install(t)
		err = runBulk(t, fmt.Sprintf(`images: [{name: nginx, image: nginx, platforms: [linux/%s], tags: {strategy: list, list: ["1.0"]}}]`, arch),
			&types.Options{Push: true, Report: selected, Scanner: "trivy", PkgTypes: "os,library"})
		assert.Equal(t, i == 0, err == nil, "%s: %v", arch, err)
	}
	for pkgTypes, wantErr := range map[string]string{"os": "", "os,library": "they were not scanned"} {
		run := &fakeRun{
			tags:     map[string][]string{"index.docker.io/library/nginx": {"1.0-patched"}},
			recorded: map[string][]string{"nginx:1.0-patched": {"docker.io/library/nginx:1.0"}},
		}
		run.install(t)
		err := runBulk(t, `images: [{name: nginx, image: nginx, tags: {strategy: list, list: ["1.0"]}}]`,
			&types.Options{Push: true, Report: dir, Scanner: "trivy", PkgTypes: pkgTypes})
		if wantErr != "" {
			require.ErrorContains(t, err, wantErr)
			continue
		}
		require.NoError(t, err)
		require.Contains(t, run.jobs, "nginx:1.0")
		assert.Empty(t, run.jobs["nginx:1.0"].Report, "all outdated OS packages are to be updated")
	}
}

// A report that does not name the OS says nothing about its packages.
func TestSourceReportWithoutOSInformation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"SchemaVersion":2,"ArtifactName":"nginx:1.0","Metadata":{"ImageConfig":{"architecture":"amd64","os":"linux"}},`+
		`"Results":[{"Class":"lang-pkgs","Type":"gobinary","Target":"app"}]}`), 0o600))
	for _, architectures := range [][]string{{"amd64"}, {"amd64", "arm64"}} {
		for pkgTypes, used := range map[string]bool{"os": false, "library": true} {
			run := &fakeRun{platforms: map[string][]string{"nginx:1.0": architectures}}
			run.install(t)
			require.NoError(t, runBulk(t, `images: [{name: nginx, image: nginx, platforms: [linux/amd64], tags: {strategy: list, list: ["1.0"]}}]`,
				&types.Options{Push: true, Report: file, Scanner: "trivy", PkgTypes: pkgTypes}))
			assert.Equal(t, used, run.jobs["nginx:1.0"].Report != "", "%v %s", architectures, pkgTypes)
		}
	}
}

func TestOutputNamesFitTheFileSystem(t *testing.T) {
	repository := "registry.example.com/" + strings.Repeat("long/", 36) + "app"
	dir := t.TempDir()
	for _, output := range []string{"vex.json", strings.Repeat("x", 218) + ".json"} {
		t.Run(output[:3], func(t *testing.T) { testOutputNames(t, repository, dir, output) })
	}
}

func testOutputNames(t *testing.T, repository, dir, output string) {
	run := &fakeRun{}
	run.install(t)
	opts := &types.Options{OCIDir: filepath.Join(dir, "out"), Output: filepath.Join(dir, output)}
	tag := strings.Repeat("v", 90)
	require.NoError(t, runBulk(t, fmt.Sprintf(`images: [{name: app, image: %s, tags: {strategy: list, list: ["%s1", "%s2"]}}]`, repository, tag, tag), opts))
	require.Len(t, run.jobs, 2)
	seen := map[string]bool{}
	for source := range run.jobs {
		job := run.jobs[source]
		require.NoError(t, os.MkdirAll(job.OCIDir, 0o700))
		require.NoError(t, vex.TryOutputVexDocument(&unversioned.UpdateManifest{
			OSUpdates: unversioned.UpdatePackages{{Name: "curl", FixedVersion: "2", VulnerabilityID: "CVE-1"}},
		}, "deb", "app:1", "openvex", job.Output))
		seen[job.OCIDir], seen[job.Output] = true, true
		assert.Equal(t, ".json", filepath.Ext(job.Output))
	}
	assert.Len(t, seen, 4)
}

func TestSourceReportScope(t *testing.T) {
	const image = `images: [{name: nginx, image: nginx, %s tags: {strategy: list, list: ["1.0"]}}]`
	for _, tt := range []struct {
		name      string
		platforms []string
		selected  string
		sources   []string // architectures with a report of the source image
		latest    []string // architectures with a newer report of the patched image
		want      int      // reports the job gets
	}{
		{name: "unsupported architecture needs no report", platforms: []string{"amd64", "mips64le"}, sources: []string{"amd64"}, want: 1},
		{
			name: "newer finding on a platform that is not selected", platforms: []string{"amd64", "arm64"}, selected: "platforms: [linux/amd64],",
			sources: []string{"amd64"}, latest: []string{"arm64"}, want: 1,
		},
		{name: "newer finding on a selected platform", platforms: []string{"amd64", "arm64"}, sources: []string{"amd64", "arm64"}, latest: []string{"arm64"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, arch := range tt.sources {
				writeReport(t, filepath.Join(dir, "source-"+arch+".json"), "nginx:1.0", arch)
			}
			run := &fakeRun{platforms: map[string][]string{"nginx:1.0": tt.platforms}}
			for _, arch := range tt.latest {
				path := filepath.Join(dir, "latest-"+arch+".json")
				content := writeReport(t, path, "nginx:1.0-patched", arch)
				require.NoError(t, os.WriteFile(path, []byte(strings.Replace(content, "CVE-1", "CVE-2", 1)), 0o600))
				run.tags = map[string][]string{"index.docker.io/library/nginx": {"1.0-patched"}}
				run.recorded = map[string][]string{"nginx:1.0-patched": {"docker.io/library/nginx:1.0"}}
			}
			run.install(t)
			require.NoError(t, runBulk(t, fmt.Sprintf(image, tt.selected), &types.Options{Push: true, Report: dir, Scanner: "trivy", PkgTypes: "os"}))
			assert.Len(t, run.reports["nginx:1.0"], tt.want)
		})
	}
}

func TestMayBePlatformTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"7.0-amd64": true, "7.0-x86_64": true, "7.0-x86-64": true, "7.0-x86-64-v2": true, "7.0-amd64-v3": true, "7.0-arm-v7": true, "7.0-aarch64": true,
		"7.0": false, "7.0-alpine": false, "7.0-patched-1": false, "7.0-windows-amd64": false, "7.01-amd64": false, "7.0-mips64le": false,
	} {
		assert.Equal(t, want, mayBePlatformTag(tag, "7.0"), tag)
	}
}

// A shortened output name must not make the files of two jobs equal.
func TestShortenedOutputNamesStayDistinct(t *testing.T) {
	jobs := []*patchJob{
		{output: imageRef{repo: "r.io/app", tag: "1-patched"}},
		{output: imageRef{repo: "a-r.io/app", tag: "1-patched"}},
	}
	outputs := newJobOutputs(jobs, &types.Options{Output: strings.Repeat("v", 229) + "-a" + strings.Repeat("s", 9) + ".json"})
	_, first := outputs.paths(jobs[0])
	_, second := outputs.paths(jobs[1])
	assert.NotEqual(t, first, second)
	assert.LessOrEqual(t, max(len(first), len(second)), maxFileNameLength)
}

// Every source tag has the same output if the template does not use it.
func TestConstantTargetTagNeedsTheRecordedSource(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"r.io/nginx:release","Metadata":{"OS":{"Family":"debian","Name":"12"},`+
		`"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`), 0o600))
	for recorded, want := range map[string]map[string]string{
		"r.io/nginx:1.0": {},
		"r.io/nginx:2.0": {"r.io/nginx:1.0": "r.io/nginx:release-1"},
	} {
		run := &fakeRun{tags: map[string][]string{"r.io/nginx": {"release"}}, recorded: map[string][]string{"r.io/nginx:release": {recorded}}}
		run.install(t)
		require.NoError(t, runBulk(t, `
target: {tag: release}
images: [{name: a, image: r.io/nginx, tags: {strategy: list, list: ["1.0"]}}]
`, &types.Options{Push: true, Report: report, Scanner: "trivy", PkgTypes: "os"}))
		assert.Equal(t, want, run.patched(), recorded)
	}
}

func TestSharesTagNames(t *testing.T) {
	for template, want := range map[string]bool{
		"":                            false,
		"{{ .SourceTag }}-patched":    false,
		"{{ .SourceTag }}-patched-2":  false,
		"copa-{{ .SourceTag }}.fixed": false,
		"{{ .SourceTag }}":            true,
		"copa-{{ .SourceTag }}":       true,
		"{{ .SourceTag }}-2":          true,
		"{{ .SourceTag }}-1-1":        true,
		`{{ if eq .SourceTag "latest" }}7.0-patched{{ else }}{{ .SourceTag }}-patched{{ end }}`: true,
		`{{ slice .SourceTag 0 1 }}-patched`:                                                    true,
		"{{ .SourceTag -}} -2":                                                                  true,
		"{{ .SourceTag -}}\n-patched":                                                           false,
		"{{- .SourceTag -}}-patched":                                                            false,
		"release":                                                                               true,
		`{{ if eq .SourceTag "7.0" }}x{{ else }}{{ .SourceTag }}-patched{{ end }}`: true,
	} {
		j := &patchJob{source: imageRef{repo: "r.io/app", tag: "7.0"}, target: TargetSpec{Tag: template}}
		tag, err := resolveTargetTag(j.target, j.source.tag)
		require.NoError(t, err)
		j.base = imageRef{repo: "r.io/app", tag: tag}
		assert.Equal(t, want, j.sharesTagNames(), template)
	}
}

// One entry proves the source of an existing image by its tag, and the other does not.
func TestSameOutputWithDifferentProofIsACollision(t *testing.T) {
	run := &fakeRun{}
	run.install(t)
	err := runBulk(t, `
images:
  - {name: a, image: r.io/nginx, tags: {strategy: list, list: ["1.0"]}}
  - {name: b, image: r.io/nginx, tags: {strategy: list, list: ["1.0"]}, target: {tag: 1.0-patched}}
`, &types.Options{Push: true})
	require.ErrorContains(t, err, "would all be written to r.io/nginx:1.0-patched")
	assert.Empty(t, run.jobs)
}

// Another entry can have a template that gives its image the name of a revision, also in
// the repository of the source.
func TestRevisionOfAnotherSourceTagIsNotSkipped(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte(`{"SchemaVersion":2,"ArtifactName":"r.io/app:1.0-patched-1","Metadata":{"OS":{"Family":"debian","Name":"12"},`+
		`"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`), 0o600))
	for recorded, want := range map[string]map[string]string{
		"r.io/app:1.0": {},
		"r.io/app:2.0": {"r.io/app:1.0": "r.io/app:1.0-patched"},
	} {
		run := &fakeRun{tags: map[string][]string{"r.io/app": {"1.0-patched-1"}}, recorded: map[string][]string{"r.io/app:1.0-patched-1": {recorded}}}
		run.install(t)
		require.NoError(t, runBulk(t, `images: [{name: a, image: r.io/app, tags: {strategy: list, list: ["1.0"]}}]`,
			&types.Options{Push: true, Report: dir, Scanner: "trivy", PkgTypes: "os"}))
		assert.Equal(t, want, run.patched(), recorded)
	}
}

// A source policy can select another image than the configured one, which the patched
// image then records, and which can have other platforms.
func TestSourcePolicySelectsTheInput(t *testing.T) {
	policy := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policy, []byte(`{"rules":[{"action":"CONVERT","selector":{"identifier":"docker-image://r.io/app:1.0"},`+
		`"updates":{"identifier":"docker-image://mirror.io/team/app:1.0"}}]}`), 0o600))
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", policy)
	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"r.io/app:1.0-patched","Metadata":{"OS":{"Family":"debian","Name":"12"},`+
		`"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[{"Class":"os-pkgs","Type":"debian"}]}`), 0o600))
	const config = `images: [{name: a, image: r.io/app, tags: {strategy: list, list: ["1.0"]}}]`
	opts := &types.Options{Push: true, Report: report, Scanner: "trivy", PkgTypes: "os"}

	for recorded, skipped := range map[string]bool{"mirror.io/team/app:1.0": true, "r.io/app:1.0": true, "mirror.io/team/app:2.0": false, "other.io/team/app:1.0": false} {
		run := &fakeRun{
			tags: map[string][]string{"r.io/app": {"1.0-patched"}}, recorded: map[string][]string{"r.io/app:1.0-patched": {recorded}},
			platforms: map[string][]string{"mirror.io/team/app:1.0": {"amd64"}, "r.io/app:1.0": {}},
		}
		run.install(t)
		require.NoError(t, runBulk(t, config, opts))
		assert.Equal(t, skipped, len(run.jobs) == 0, recorded)
	}

	// The report of the configured image does not describe what is patched.
	for artifact, used := range map[string]bool{"r.io/app:1.0": false, "mirror.io/team/app:1.0": true} {
		file := filepath.Join(t.TempDir(), "report.json")
		writeReport(t, file, artifact, "amd64")
		run := &fakeRun{platforms: map[string][]string{"mirror.io/team/app:1.0": {"amd64"}}}
		run.install(t)
		require.NoError(t, runBulk(t, config, &types.Options{Push: true, Report: file, Scanner: "trivy", PkgTypes: "os"}))
		assert.Equal(t, used, run.jobs["r.io/app:1.0"].Report != "", artifact)
	}

	// Only the selected image has several platforms, whose tags must not replace others.
	run := &fakeRun{
		tags: map[string][]string{"r.io/app": {"1.0-patched-arm64"}}, recorded: map[string][]string{"r.io/app:1.0-patched-arm64": {"r.io/other:1.0"}},
		platforms: map[string][]string{"mirror.io/team/app:1.0": {"amd64", "arm64"}, "r.io/app:1.0": {"amd64"}},
	}
	run.install(t)
	require.ErrorContains(t, runBulk(t, config, &types.Options{Push: true}), "would replace r.io/app:1.0-patched-arm64")
}

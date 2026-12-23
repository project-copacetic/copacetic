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
	run = &fakeRun{platforms: run.platforms, tags: run.tags}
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
		require.NoError(t, os.WriteFile(job.Output, nil, 0o600))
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
			}
			run.install(t)
			require.NoError(t, runBulk(t, fmt.Sprintf(image, tt.selected), &types.Options{Push: true, Report: dir, Scanner: "trivy", PkgTypes: "os"}))
			assert.Len(t, run.reports["nginx:1.0"], tt.want)
		})
	}
}

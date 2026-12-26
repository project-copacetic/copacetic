package patch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/client"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outcomeImage is an image in an in-memory registry, with no local daemon.
type outcomeImage struct {
	ref     string
	digests map[string]string // platform label -> original manifest digest
}

func outcomeConfigImage(t *testing.T, platform *v1.Platform) v1.Image {
	t.Helper()
	image, err := random.Image(64, 1)
	require.NoError(t, err)
	config, err := image.ConfigFile()
	require.NoError(t, err)
	config = config.DeepCopy()
	config.OS, config.Architecture, config.Variant, config.OSVersion = platform.OS, platform.Architecture, platform.Variant, platform.OSVersion
	image, err = mutate.ConfigFile(image, config)
	require.NoError(t, err)
	return image
}

func outcomeRepository(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(server.Close)
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
	return strings.TrimPrefix(server.URL, "http://") + "/team/app"
}

func pushOutcomeIndex(t *testing.T, platforms ...v1.Platform) outcomeImage {
	t.Helper()
	result := outcomeImage{ref: outcomeRepository(t) + ":1.0", digests: map[string]string{}}
	var index v1.ImageIndex = empty.Index
	for i := range platforms {
		image := outcomeConfigImage(t, &platforms[i])
		dgst, err := image.Digest()
		require.NoError(t, err)
		result.digests[platforms[i].String()] = dgst.String()
		index = mutate.AppendManifests(index, mutate.IndexAddendum{Add: image, Descriptor: v1.Descriptor{Platform: &platforms[i]}})
	}
	ref, err := name.ParseReference(result.ref)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, index))
	return result
}

// stubPlatformPatcher replaces the BuildKit patch. outcome decides each
// platform's result; a nil outcome pushes a new image for the platform.
func stubPlatformPatcher(t *testing.T, outcome func(*types.PatchPlatform) error) {
	t.Helper()
	patcher, preflight := patchPlatformImage, preflightPlatformOrigins
	t.Cleanup(func() { patchPlatformImage, preflightPlatformOrigins = patcher, preflight })
	preflightPlatformOrigins = func(context.Context, *types.Options, []types.PatchPlatform, map[string]platformPatchInput, digest.Digest) error {
		return nil
	}
	patchPlatformImage = func(
		_ context.Context, opts *types.Options, p types.PatchPlatform, _ bool, _ chan<- *client.SolveStatus,
		_ *unversioned.UpdateManifest, _, _ string, _ map[string]string, _ digest.Digest,
	) (*types.PatchResult, error) {
		original, err := reference.ParseNormalizedNamed(opts.Image)
		if err != nil {
			return nil, err
		}
		if err := outcome(&p); err != nil {
			if errors.Is(err, types.ErrNoUpdatesFound) {
				return &types.PatchResult{OriginalRef: original, PatchedRef: original}, err
			}
			return nil, err
		}
		tag := archTag(original.String()+"-patched", p.Architecture, p.Variant)
		image := outcomeConfigImage(t, &v1.Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant})
		ref, err := name.ParseReference(tag)
		if err != nil {
			return nil, err
		}
		if err := remote.Write(ref, image); err != nil {
			return nil, err
		}
		dgst, _ := image.Digest()
		size, _ := image.Size()
		mediaType, _ := image.MediaType()
		patched, err := reference.ParseNormalizedNamed(tag)
		if err != nil {
			return nil, err
		}
		return &types.PatchResult{OriginalRef: original, PatchedRef: patched, PatchedDesc: &specs.Descriptor{
			MediaType: string(mediaType), Digest: digest.Digest(dgst.String()), Size: size, Platform: &p.Platform,
		}}, nil
	}
}

func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stderr")
	require.NoError(t, err)
	previous := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = previous }()
	run()
	data, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	require.NoError(t, file.Close())
	return string(data)
}

func outcomeOptions(image string) *types.Options {
	return &types.Options{Image: image, Scanner: "trivy", PkgTypes: "os", Progress: "quiet", Timeout: 30 * time.Second}
}

func outcomeReport(t *testing.T, dir, file, metadata string) {
	t.Helper()
	scannedOS := ""
	if strings.Contains(metadata, `"Family":"alpine"`) {
		scannedOS = `{"Class":"os-pkgs","Type":"alpine"},`
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(`{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":`+metadata+`,
		"Results":[`+scannedOS+`{"Class":"lang-pkgs","Type":"gobinary","Target":"app","Vulnerabilities":[{
			"VulnerabilityID":"CVE-1","PkgName":"golang.org/x/net","InstalledVersion":"v0.1.0","FixedVersion":"0.2.0"}]}]}`), 0o600))
}

func publishedIndex(t *testing.T, image string) map[string]string {
	t.Helper()
	ref, err := name.ParseReference(image)
	require.NoError(t, err)
	index, err := remote.Index(ref)
	require.NoError(t, err)
	manifest, err := index.IndexManifest()
	require.NoError(t, err)
	return indexDigests(manifest)
}

func indexDigests(manifest *v1.IndexManifest) map[string]string {
	digests := map[string]string{}
	for i := range manifest.Manifests {
		digests[manifest.Manifests[i].Platform.String()] = manifest.Manifests[i].Digest.String()
	}
	return digests
}

var (
	outcomeAMD64   = v1.Platform{OS: "linux", Architecture: "amd64"}
	outcomeARM64   = v1.Platform{OS: "linux", Architecture: "arm64"}
	outcomeWindows = v1.Platform{OS: "windows", Architecture: "amd64", OSVersion: "10.0.20348.1"}
)

func failARM64(p *types.PatchPlatform) error {
	if p.Architecture == ARM64 {
		return errors.New("apt failed")
	}
	return nil
}

func TestIgnoredPlatformFailureKeepsOriginalManifest(t *testing.T) {
	t.Run("push", func(t *testing.T) {
		image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
		stubPlatformPatcher(t, failARM64)
		opts := outcomeOptions(image.ref)
		opts.IgnoreError, opts.Push = true, true
		var err error
		output := captureStderr(t, func() { err = Patch(t.Context(), opts) })
		require.NoError(t, err)
		published := publishedIndex(t, image.ref+"-patched")
		require.Len(t, published, 2)
		assert.Equal(t, image.digests["linux/arm64"], published["linux/arm64"])
		assert.NotEqual(t, image.digests["linux/amd64"], published["linux/amd64"])
		assert.Contains(t, output, "Patch failed, original preserved: apt failed")
	})

	t.Run("printed manifest command", func(t *testing.T) {
		image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
		stubPlatformPatcher(t, failARM64)
		opts := outcomeOptions(image.ref)
		opts.IgnoreError = true
		var err error
		output := captureStderr(t, func() { err = Patch(t.Context(), opts) })
		require.NoError(t, err)
		assert.Contains(t, output, image.ref+"-patched-amd64")
		assert.Contains(t, output, image.ref+"@"+image.digests["linux/arm64"])
	})

	t.Run("every platform fails", func(t *testing.T) {
		image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
		stubPlatformPatcher(t, func(*types.PatchPlatform) error { return errors.New("apt failed") })
		opts := outcomeOptions(image.ref)
		opts.IgnoreError, opts.Push = true, true
		require.ErrorContains(t, Patch(t.Context(), opts), "all platform patches failed")
	})

	t.Run("without --ignore-errors", func(t *testing.T) {
		image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
		stubPlatformPatcher(t, failARM64)
		require.ErrorContains(t, Patch(t.Context(), outcomeOptions(image.ref)), "one or more platform patches failed")
	})
}

func layoutDigests(t *testing.T, dir string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	require.NoError(t, err)
	var manifest v1.IndexManifest
	require.NoError(t, json.Unmarshal(data, &manifest))
	return indexDigests(&manifest)
}

// A digest-pinned input must not produce a reference with two digests.
func TestPrintedManifestCommandForPinnedInput(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
	tagged, err := name.ParseReference(image.ref)
	require.NoError(t, err)
	descriptor, err := remote.Get(tagged)
	require.NoError(t, err)
	repository := strings.TrimSuffix(image.ref, ":1.0")
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return nil })
	patcher := patchPlatformImage
	patchPlatformImage = func(ctx context.Context, opts *types.Options, p types.PatchPlatform, multi bool, ch chan<- *client.SolveStatus,
		updates *unversioned.UpdateManifest, source, locator string, annotations map[string]string, root digest.Digest,
	) (*types.PatchResult, error) {
		named := *opts
		named.Image = image.ref
		return patcher(ctx, &named, p, multi, ch, updates, source, locator, annotations, root)
	}
	opts := outcomeOptions(repository + "@" + descriptor.Digest.String())
	opts.PatchedTag, opts.Platforms = "patched", []string{"linux/amd64"}
	output := captureStderr(t, func() { err = Patch(t.Context(), opts) })
	require.NoError(t, err)
	assert.Contains(t, output, " "+repository+"@"+image.digests["linux/arm64"])
}

func TestNamedIndexPreservesUnsupportedPlatforms(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, outcomeWindows, v1.Platform{OS: "linux", Architecture: "mips64le"}, v1.Platform{OS: "linux", Architecture: "amd64", Variant: "v2"})
	attempted := make(chan string, 4)
	stubPlatformPatcher(t, func(p *types.PatchPlatform) error {
		attempted <- p.String()
		return nil
	})
	opts := outcomeOptions(image.ref)
	opts.Push = true
	require.NoError(t, Patch(t.Context(), opts))
	close(attempted)
	var got []string
	for platform := range attempted {
		got = append(got, platform)
	}
	assert.ElementsMatch(t, []string{"linux/amd64", "linux/amd64/v2"}, got)
	published := publishedIndex(t, image.ref+"-patched")
	require.Len(t, published, 4)
	for _, platform := range []string{outcomeWindows.String(), "linux/mips64le"} {
		assert.Equal(t, image.digests[platform], published[platform])
	}

	opts = outcomeOptions(image.ref)
	output := captureStderr(t, func() {
		attempted = make(chan string, 4)
		require.NoError(t, Patch(t.Context(), opts))
	})
	assert.Contains(t, output, image.ref+"@"+image.digests[outcomeWindows.String()], "the printed command must keep Windows")

	opts = outcomeOptions(image.ref)
	opts.Platforms = []string{"windows/amd64"}
	require.ErrorContains(t, Patch(t.Context(), opts), `unsupported platform "windows/amd64"`)
}

func TestWindowsOnlyImageIsRejected(t *testing.T) {
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return errors.New("must not patch Windows") })
	single := pushOutcomeIndex(t, outcomeWindows)
	require.ErrorContains(t, Patch(t.Context(), outcomeOptions(single.ref)), "unsupported platform windows/amd64")
	other := outcomeWindows
	other.OSVersion = "10.0.26100.1"
	multiple := pushOutcomeIndex(t, outcomeWindows, other)
	err := Patch(t.Context(), outcomeOptions(multiple.ref))
	require.ErrorIs(t, err, errNothingExamined)
	require.ErrorContains(t, err, "Unsupported patch platform")
}

func TestReportDirectoryOutcomes(t *testing.T) {
	const (
		languageAMD64  = `{"ImageConfig":{"os":"linux","architecture":"amd64"}}`
		languageNoArch = `{}`
		alpineARM64    = `{"OS":{"Family":"alpine","Name":"3.20"},"ImageConfig":{"os":"linux","architecture":"arm64"}}`
		alpineAMD64    = `{"OS":{"Family":"alpine","Name":"3.20"},"ImageConfig":{"os":"linux","architecture":"amd64"}}`
		debianAMD64    = `{"OS":{"Family":"debian","Name":"12"},"ImageConfig":{"os":"linux","architecture":"amd64"}}` // without a result for its packages
		windowsAMD64   = `{"ImageConfig":{"os":"windows","architecture":"amd64"}}`
	)
	index := []v1.Platform{outcomeAMD64, outcomeARM64}
	for _, tc := range []struct {
		name      string
		platforms []v1.Platform
		reports   []string
		pkgTypes  string
		wantErr   string
		examined  bool // the report's platform reached the patcher
	}{
		{name: "no reports", platforms: index, pkgTypes: "os", wantErr: "linux/arm64 (No scan report for platform)"},
		{name: "report for another platform", platforms: []v1.Platform{outcomeAMD64}, reports: []string{alpineARM64}, pkgTypes: "os", wantErr: "linux/amd64 (No scan report for platform)"},
		{name: "report for Windows", platforms: index, reports: []string{windowsAMD64}, pkgTypes: "library", wantErr: "linux/amd64 (No scan report for platform)"},
		{name: "language-only report", platforms: index, reports: []string{languageAMD64}, pkgTypes: "os,library", examined: true},
		{name: "language-only report for OS packages", platforms: index, reports: []string{languageAMD64}, pkgTypes: "os", wantErr: "linux/amd64 (Scan report has no results for OS packages)"},
		{name: "OS packages not scanned", platforms: index, reports: []string{debianAMD64}, pkgTypes: "os", wantErr: "linux/amd64 (Scan report has no results for OS packages)"},
		{name: "unplaced report", platforms: index, reports: []string{languageNoArch}, pkgTypes: "library", wantErr: "does not state its architecture"},
		{name: "unplaced report for a single platform", platforms: []v1.Platform{outcomeAMD64}, reports: []string{languageNoArch}, pkgTypes: "library", examined: true},
		{name: "current image", platforms: index, reports: []string{alpineAMD64}, pkgTypes: "os", examined: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := pushOutcomeIndex(t, tc.platforms...)
			examined := false
			stubPlatformPatcher(t, func(p *types.PatchPlatform) error {
				examined = true
				assert.Equal(t, "linux/amd64", p.String())
				return types.ErrNoUpdatesFound
			})
			opts := outcomeOptions(image.ref)
			opts.Report, opts.PkgTypes, opts.OCIDir = t.TempDir(), tc.pkgTypes, filepath.Join(t.TempDir(), "layout")
			for _, report := range tc.reports {
				outcomeReport(t, opts.Report, "report.json", report)
			}
			err := Patch(t.Context(), opts)
			assert.Equal(t, tc.examined, examined)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.NotErrorIs(t, err, types.ErrNoUpdatesFound, "an unexamined image must not be reported as up to date")
				assert.NoDirExists(t, opts.OCIDir)
				return
			}
			require.ErrorIs(t, err, types.ErrNoUpdatesFound)
			assert.Equal(t, image.digests, layoutDigests(t, opts.OCIDir))
		})
	}
}

// Children that differ only in OS version would share one output tag.
func TestSamePlatformChildrenFailBeforePatching(t *testing.T) {
	first, second := outcomeAMD64, outcomeAMD64
	first.OSVersion, second.OSVersion = "1", "2"
	image := pushOutcomeIndex(t, first, second)
	stubPlatformPatcher(t, func(*types.PatchPlatform) error {
		t.Error("no platform may be patched")
		return nil
	})
	require.ErrorContains(t, Patch(t.Context(), outcomeOptions(image.ref)), "multiple descriptors for platform linux/amd64")
}

func TestUnsupportedArchitectureOnlyImageIsRejected(t *testing.T) {
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return errors.New("must not patch mips64le") })
	image := pushOutcomeIndex(t, v1.Platform{OS: "linux", Architecture: "mips64le"})
	require.ErrorContains(t, Patch(t.Context(), outcomeOptions(image.ref)), "unsupported platform linux/mips64le")
}

func TestLanguageOnlyReportFileWithOSPackages(t *testing.T) {
	builder := bkNewClient
	t.Cleanup(func() { bkNewClient = builder })
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) { return nil, errors.New("not needed") }
	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{"SchemaVersion":2,"ArtifactName":"app","Metadata":{"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[]}`), 0o600))
	opts := outcomeOptions(pushOutcomeIndex(t, outcomeAMD64).ref)
	opts.Report = report
	opts.PkgTypes = "os"
	err := Patch(t.Context(), opts)
	require.ErrorIs(t, err, errNothingExamined)
	require.NotErrorIs(t, err, types.ErrNoUpdatesFound)
}

func TestEmptyPkgTypesMeansOSPackages(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
	var updates int
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return types.ErrNoUpdatesFound })
	patcher := patchPlatformImage
	patchPlatformImage = func(ctx context.Context, opts *types.Options, p types.PatchPlatform, multi bool, ch chan<- *client.SolveStatus,
		manifest *unversioned.UpdateManifest, source, locator string, annotations map[string]string, root digest.Digest,
	) (*types.PatchResult, error) {
		updates = len(manifest.OSUpdates)
		return patcher(ctx, opts, p, multi, ch, manifest, source, locator, annotations, root)
	}
	opts := outcomeOptions(image.ref)
	opts.PkgTypes, opts.Report = "", filepath.Dir(originTestReport(t, "amd64"))
	require.ErrorIs(t, Patch(t.Context(), opts), types.ErrNoUpdatesFound)
	assert.Positive(t, updates)
}

func TestCurrentIndexIsNotPushedAgain(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return types.ErrNoUpdatesFound })
	opts := outcomeOptions(image.ref)
	opts.Push = true
	require.ErrorIs(t, Patch(t.Context(), opts), types.ErrNoUpdatesFound)
	patched, err := name.ParseReference(image.ref + "-patched")
	require.NoError(t, err)
	_, err = remote.Head(patched)
	require.Error(t, err, "a current image must not get a patched tag")
}

func TestInvalidOutputTagIsRejected(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
	stubPlatformPatcher(t, func(*types.PatchPlatform) error {
		t.Error("no platform may be patched")
		return nil
	})
	opts := outcomeOptions(image.ref)
	opts.PatchedTag = "example.com/team/app"
	require.ErrorContains(t, Patch(t.Context(), opts), `"example.com/team/app" is not a valid tag`)
}

func TestFilterPlatformsMatchesLikeOCILayouts(t *testing.T) {
	platform := func(arch, variant string) types.PatchPlatform {
		return types.PatchPlatform{Platform: platformSpec("linux", arch, variant)}
	}
	for _, tc := range []struct {
		name       string
		discovered []types.PatchPlatform
		target     string
		want       []types.PatchPlatform
	}{
		{name: "arm without variant", discovered: []types.PatchPlatform{platform("arm", ""), platform("arm", "v6")}, target: "linux/arm", want: []types.PatchPlatform{platform("arm", "")}},
		{name: "arm v7 selects arm without variant", discovered: []types.PatchPlatform{platform("arm", "")}, target: "linux/arm/v7", want: []types.PatchPlatform{platform("arm", "")}},
		{name: "arm selects v7", discovered: []types.PatchPlatform{platform("arm", "v6"), platform("arm", "v7")}, target: "linux/arm", want: []types.PatchPlatform{platform("arm", "v7")}},
		{name: "arm does not select v5 or v6", discovered: []types.PatchPlatform{platform("arm", "v5"), platform("arm", "v6")}, target: "linux/arm"},
		{name: "arm v6 does not select arm without variant", discovered: []types.PatchPlatform{platform("arm", "")}, target: "linux/arm/v6"},
		{name: "x86_64 alias", discovered: []types.PatchPlatform{platform("amd64", ""), platform("386", "")}, target: "linux/x86_64", want: []types.PatchPlatform{platform("amd64", "")}},
		{name: "amd64 v1 entry", discovered: []types.PatchPlatform{platform("amd64", "v1")}, target: "linux/amd64", want: []types.PatchPlatform{platform("amd64", "v1")}},
		{name: "amd64 does not select v2", discovered: []types.PatchPlatform{platform("amd64", "v2")}, target: "linux/amd64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := filterPlatforms(tc.discovered, []string{tc.target, tc.target})
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, got)
			layout, err := filterOCIPlatforms(tc.discovered, []string{tc.target})
			assert.Equal(t, len(tc.want) == 0, err != nil)
			assert.ElementsMatch(t, tc.want, layout)
		})
	}
	_, err := filterPlatforms([]types.PatchPlatform{platform("amd64", "")}, []string{"windows/amd64"})
	require.ErrorContains(t, err, "unsupported platform")
}

// An index entry without an ARM variant is selected and patched by --platform.
func TestPlatformFlagSelectsARMWithoutVariant(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64, v1.Platform{OS: "linux", Architecture: "arm"})
	discovered, err := buildkit.DiscoverPlatformsFromReferenceWithContext(t.Context(), image.ref)
	require.NoError(t, err)
	require.Len(t, discovered, 2)
	stubPlatformPatcher(t, func(*types.PatchPlatform) error { return nil })
	opts := outcomeOptions(image.ref)
	opts.Platforms, opts.Push = []string{"linux/arm"}, true
	require.NoError(t, Patch(t.Context(), opts))
	published := publishedIndex(t, image.ref+"-patched")
	assert.Equal(t, image.digests["linux/amd64"], published["linux/amd64"])
	assert.Len(t, published, 2)
	assert.NotContains(t, []string{published["linux/arm"], published["linux/arm/v7"]}, image.digests["linux/arm"])
}

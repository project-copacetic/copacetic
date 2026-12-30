package bulk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/solver/pb"
	"github.com/moby/buildkit/sourcepolicy"
	policytypes "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/helm"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildTargetRepository(t *testing.T) {
	tests := []struct {
		name           string
		sourceImage    string
		targetRegistry string
		expected       string
		expectError    bool
	}{
		{
			name:           "empty target registry uses source",
			sourceImage:    "quay.io/opstree/redis",
			targetRegistry: "",
			expected:       "quay.io/opstree/redis",
			expectError:    false,
		},
		{
			name:           "target registry with namespace",
			sourceImage:    "quay.io/opstree/redis",
			targetRegistry: "ghcr.io/myorg",
			expected:       "ghcr.io/myorg/redis",
			expectError:    false,
		},
		{
			name:           "docker.io library image",
			sourceImage:    "docker.io/library/nginx",
			targetRegistry: "ghcr.io/myorg",
			expected:       "ghcr.io/myorg/nginx",
			expectError:    false,
		},
		{
			name:           "short form image",
			sourceImage:    "nginx",
			targetRegistry: "ghcr.io/myorg",
			expected:       "ghcr.io/myorg/nginx",
			expectError:    false,
		},
		{
			name:           "multi-level namespace",
			sourceImage:    "registry.io/team/project/redis",
			targetRegistry: "ghcr.io/myorg",
			expected:       "ghcr.io/myorg/redis",
			expectError:    false,
		},
		{
			name:           "target registry with trailing slash",
			sourceImage:    "quay.io/opstree/redis",
			targetRegistry: "ghcr.io/myorg/",
			expected:       "ghcr.io/myorg/redis",
			expectError:    false,
		},
		{
			name:           "registry with port",
			sourceImage:    "registry.io:5000/team/redis",
			targetRegistry: "ghcr.io/myorg",
			expected:       "ghcr.io/myorg/redis",
			expectError:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := buildTargetRepository(tt.sourceImage, tt.targetRegistry)

			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

func TestMergeTarget(t *testing.T) {
	tests := []struct {
		name         string
		globalTarget TargetSpec
		imageTarget  TargetSpec
		expected     TargetSpec
	}{
		{
			name:         "both empty",
			globalTarget: TargetSpec{},
			imageTarget:  TargetSpec{},
			expected:     TargetSpec{},
		},
		{
			name: "only global target",
			globalTarget: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-patched",
			},
			imageTarget: TargetSpec{},
			expected: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-patched",
			},
		},
		{
			name:         "only image target",
			globalTarget: TargetSpec{},
			imageTarget: TargetSpec{
				Registry: "ghcr.io/image",
				Tag:      "{{ .SourceTag }}-fixed",
			},
			expected: TargetSpec{
				Registry: "ghcr.io/image",
				Tag:      "{{ .SourceTag }}-fixed",
			},
		},
		{
			name: "image target overrides global registry",
			globalTarget: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-patched",
			},
			imageTarget: TargetSpec{
				Registry: "quay.io/override",
			},
			expected: TargetSpec{
				Registry: "quay.io/override",
				Tag:      "{{ .SourceTag }}-patched",
			},
		},
		{
			name: "image target overrides global tag",
			globalTarget: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-patched",
			},
			imageTarget: TargetSpec{
				Tag: "{{ .SourceTag }}-fixed",
			},
			expected: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-fixed",
			},
		},
		{
			name: "image target overrides both",
			globalTarget: TargetSpec{
				Registry: "ghcr.io/global",
				Tag:      "{{ .SourceTag }}-patched",
			},
			imageTarget: TargetSpec{
				Registry: "quay.io/override",
				Tag:      "{{ .SourceTag }}-fixed",
			},
			expected: TargetSpec{
				Registry: "quay.io/override",
				Tag:      "{{ .SourceTag }}-fixed",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := mergeTarget(tt.globalTarget, tt.imageTarget)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestResolveChiselRelease(t *testing.T) {
	tests := []struct {
		name           string
		defaultRelease string
		imageRelease   string
		expected       string
	}{
		{name: "both omitted use inference"},
		{name: "bulk default", defaultRelease: "ubuntu-24.04", expected: "ubuntu-24.04"},
		{name: "image release without default", imageRelease: "/releases/ubuntu-24.04", expected: "/releases/ubuntu-24.04"},
		{name: "image release overrides bulk default", defaultRelease: "ubuntu-24.04", imageRelease: "https://example.com/releases.git#abc123", expected: "https://example.com/releases.git#abc123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, resolveChiselRelease(tt.defaultRelease, tt.imageRelease))
		})
	}
}

func TestResolveChartImagesWithCharts_RespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := resolveChartImagesWithCharts(ctx, []ChartSpec{{Name: "chart", Version: "1.0.0", Repository: "oci://example.com/charts"}}, nil)
	require.ErrorIs(t, err, context.Canceled)
}

func TestMergeImageSpecsPreservesDiscoveredTags(t *testing.T) {
	config := PatchConfig{Images: []ImageSpec{{
		Name: "redis", Image: "redis", Tags: TagStrategy{Strategy: StrategyList, List: []string{"7.0"}},
	}}}
	merged := mergeImageSpecs(&config, []ImageSpec{
		{Name: "redis", Image: "redis", Tags: TagStrategy{Strategy: StrategyList, List: []string{"7.2"}}},
		{Name: "redis", Image: "redis", Tags: TagStrategy{Strategy: StrategyList, List: []string{"7.0"}}},
	})
	require.Len(t, merged.Images, 1)
	assert.Equal(t, []string{"7.0", "7.2"}, merged.Images[0].Tags.List)
}

func TestPatchFromConfigRequiresExperimentalModeForCharts(t *testing.T) {
	t.Setenv("COPA_EXPERIMENTAL", "")
	path := filepath.Join(t.TempDir(), "config.yaml")
	err := os.WriteFile(path, []byte(`
apiVersion: copa.sh/v1alpha1
kind: PatchConfig
charts:
  - name: app
    version: "1.0.0"
    repository: oci://example.com/charts
`), 0o600)
	require.NoError(t, err)
	err = PatchFromConfig(context.Background(), path, &types.Options{})
	require.ErrorContains(t, err, "COPA_EXPERIMENTAL=1")
}

func TestGenerateAndPushPatchedChartsRejectsFailedChartImage(t *testing.T) {
	resolution := chartResolution{
		Spec:  ChartSpec{Name: "app", Version: "1.0.0", Repository: "oci://example.com/charts"},
		Chart: &helm.Chart{Metadata: helm.Metadata{Name: "app", Version: "1.0.0"}},
		Images: []helm.ChartImage{
			{Repository: "nginx", Tag: "1.0"},
			{Repository: "redis", Tag: "7.0"},
		},
	}
	mappings := []ChartImageMapping{{OriginalRepo: "nginx", OriginalTag: "1.0", PatchedRepo: "nginx", PatchedTag: "1.0-patched"}}
	config := PatchConfig{ChartTarget: &ChartTargetSpec{Registry: "oci://example.com/patched"}}

	err := generateAndPushPatchedCharts(context.Background(), []chartResolution{resolution}, mappings, map[string]struct{}{"redis:7.0": {}}, &config)
	require.ErrorContains(t, err, "not publishing wrapper")
}

func TestPatchFromConfigCannotIgnoreLifecyclePolicy(t *testing.T) {
	oldList, oldPatch := listAllTags, patchImage
	t.Cleanup(func() { listAllTags, patchImage = oldList, oldPatch })
	listAllTags = func(name.Repository) ([]string, error) { return nil, nil }
	file := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(file, []byte(`apiVersion: copa.sh/v1alpha1
kind: PatchConfig
images:
  - name: app
    image: example.org/app
    tags: {strategy: list, list: [old, current]}
`), 0o600))
	for _, ignore := range []bool{true, false} {
		patchImage = func(_ context.Context, opts *types.Options) error {
			if opts.Image == "example.org/app:old" {
				return fmt.Errorf("%s: %w", opts.Image, types.ErrLifecyclePolicy)
			}
			return types.ErrNoUpdatesFound
		}
		err := PatchFromConfig(t.Context(), file, &types.Options{IgnoreError: ignore, ExitOnEOL: true})
		require.ErrorIs(t, err, types.ErrLifecyclePolicy)
		require.ErrorContains(t, err, "example.org/app:old")
	}
	patchImage = func(context.Context, *types.Options) error {
		return fmt.Errorf("pinned input changed: %w", buildkit.ErrOriginIntegrity)
	}
	require.ErrorIs(t, PatchFromConfig(t.Context(), file, &types.Options{IgnoreError: true, ExitOnEOL: true}), buildkit.ErrOriginIntegrity)
	require.NoError(t, PatchFromConfig(t.Context(), file, &types.Options{IgnoreError: true}))
	patchImage = func(context.Context, *types.Options) error { return assert.AnError }
	require.NoError(t, PatchFromConfig(t.Context(), file, &types.Options{IgnoreError: true, ExitOnEOL: true}))
}

func TestBulkCleanTagChecksExistingImageBeforeReuse(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-fixture-unavailable.sock")
	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer reg.Close()
	repo := reg.Listener.Addr().String() + "/output"
	tag, err := name.NewTag(repo+"/app:v1-patched-2", name.Insecure)
	require.NoError(t, err)
	image, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: "linux", Architecture: "amd64"})
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, image, remote.WithContext(t.Context())))
	id, err := image.ConfigName()
	require.NoError(t, err)
	var checks, patches atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		if r.URL.Path != "/ubuntu/releases/20.04" {
			t.Errorf("unexpected lookup %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer mirror.Close()
	oldList, oldPatch := listAllTags, patchImage
	t.Cleanup(func() { listAllTags, patchImage = oldList, oldPatch })
	listAllTags = func(name.Repository) ([]string, error) { return []string{"v1-patched", "v1-patched-2"}, nil }
	patchImage = func(context.Context, *types.Options) error { patches.Add(1); return nil }
	dir := t.TempDir()
	config := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(config, []byte(fmt.Sprintf(`apiVersion: copa.sh/v1alpha1
kind: PatchConfig
target: {registry: %q}
images:
  - name: app
    image: example.invalid/original/app
    tags: {strategy: list, list: [v1]}
`, repo)), 0o600))
	// Fail client construction: only the actual versioned output tag can
	// authenticate the clean report, never the input or an earlier output.
	opts := &types.Options{
		Report: dir, Scanner: "trivy", PkgTypes: "os", IgnoreError: true, Timeout: time.Minute, EOLAPIBaseURL: mirror.URL,
		BkAddr: "tcp://127.0.0.1:1", BkCACertPath: filepath.Join(dir, "missing-ca"),
	}
	for _, tc := range []struct {
		enforce bool
		config  string
		block   bool
	}{
		{false, id.String(), false}, {true, "stale", false}, {true, id.String(), true},
	} {
		report := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":%q,"Metadata":{"ImageID":%q,"OS":{"Family":"ubuntu","Name":"20.04"},
  "ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":[]}`, tag.Name(), tc.config)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte(report), 0o600))
		opts.ExitOnEOL = tc.enforce
		err := PatchFromConfig(t.Context(), config, opts)
		if tc.block {
			require.ErrorIs(t, err, types.ErrLifecyclePolicy)
			require.ErrorContains(t, err, tag.Name())
			require.EqualValues(t, 1, checks.Load())
		} else {
			require.NoError(t, err)
			require.Zero(t, checks.Load())
		}
		require.Zero(t, patches.Load())
	}
	manifest, err := image.Digest()
	require.NoError(t, err)
	// A clean report need not have an ImageID. Policy must be checked
	// independently of whether its OS metadata can be verified.
	clean := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":%q,"Results":[]}`, tag.Name())
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte(clean), 0o600))
	t.Run("unreadable policy", func(t *testing.T) {
		t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", filepath.Join(dir, "missing-policy.json"))
		opts.ExitOnEOL, opts.IgnoreError = true, true
		err := PatchFromConfig(t.Context(), config, opts)
		require.ErrorIs(t, err, buildkit.ErrOriginIntegrity)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	child := tag.Context().Digest(manifest.String()).Name()
	replacement := &policytypes.Update{Identifier: "docker-image://" + repo + "/app:other"}
	for _, tc := range []struct {
		name, ref string
		update    *policytypes.Update
		want      error
	}{
		{"tag conversion", tag.Name(), replacement, types.ErrImageReuseConversion},
		{"digest conversion", child, replacement, types.ErrImageReuseConversion},
		{"digest layer limit", child, &policytypes.Update{Attrs: map[string]string{pb.AttrImageLayerLimit: "1"}}, types.ErrImageReuseConversion},
		{"tag pull denied", tag.Name(), nil, sourcepolicy.ErrSourceDenied},
		{"digest pull denied", child, nil, sourcepolicy.ErrSourceDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := &policytypes.Rule{Selector: &policytypes.Selector{Identifier: "docker-image://" + tc.ref}}
			if tc.update == nil {
				rule.Action = policytypes.PolicyAction_DENY
				rule.Selector.Constraints = []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: pb.AttrImageResolveModeForcePull}}
			} else {
				rule.Action = policytypes.PolicyAction_CONVERT
				rule.Updates = tc.update
			}
			policy, err := json.Marshal(&policytypes.Policy{Rules: []*policytypes.Rule{rule}})
			require.NoError(t, err)
			file := filepath.Join(t.TempDir(), "source-policy.json")
			require.NoError(t, os.WriteFile(file, policy, 0o600))
			t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", file)
			checks.Store(0)
			opts.ExitOnEOL = false
			require.NoError(t, PatchFromConfig(t.Context(), config, opts))
			opts.ExitOnEOL = true
			for _, ignore := range []bool{false, true} {
				opts.IgnoreError = ignore
				err := PatchFromConfig(t.Context(), config, opts)
				require.ErrorIs(t, err, tc.want)
				require.ErrorContains(t, err, tag.Name())
				require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
			}
			require.Zero(t, checks.Load())
			require.Zero(t, patches.Load())
		})
	}
}

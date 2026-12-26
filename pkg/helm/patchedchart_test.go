package helm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- ResolveImageValuePaths tests ---

func TestResolveImageValuePaths_SimpleImage(t *testing.T) {
	values := map[string]interface{}{
		"image": map[string]interface{}{
			"repository": "nginx",
			"tag":        "1.25.0",
		},
	}
	images := []ChartImage{{Repository: "nginx", Tag: "1.25.0"}}

	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.NoError(t, err)

	require.Len(t, paths, 1)
	assert.Equal(t, "nginx", paths[0].ImageRepo)
	assert.Equal(t, "image.repository", paths[0].RepositoryPath)
	assert.Equal(t, "image.tag", paths[0].TagPath)
}

func TestResolveImageValuePaths_RegistryPrefix(t *testing.T) {
	// Chart discovers "docker.io/library/nginx" but values.yaml has just "nginx"
	values := map[string]interface{}{
		"image": map[string]interface{}{
			"repository": "nginx",
			"tag":        "1.25.0",
		},
	}
	images := []ChartImage{{Repository: "docker.io/library/nginx", Tag: "1.25.0"}}

	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.NoError(t, err)

	require.Len(t, paths, 1)
	assert.Equal(t, "docker.io/library/nginx", paths[0].ImageRepo)
	assert.Equal(t, "image.repository", paths[0].RepositoryPath)
}

func TestResolveImageValuePaths_MultiComponent(t *testing.T) {
	values := map[string]interface{}{
		"controller": map[string]interface{}{
			"image": map[string]interface{}{
				"repository": "ingress-nginx/controller",
				"tag":        "v1.9.0",
			},
		},
		"backend": map[string]interface{}{
			"image": map[string]interface{}{
				"repository": "defaultbackend-amd64",
				"tag":        "1.5",
			},
		},
	}
	images := []ChartImage{
		{Repository: "ingress-nginx/controller", Tag: "v1.9.0"},
		{Repository: "defaultbackend-amd64", Tag: "1.5"},
	}

	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.NoError(t, err)

	require.Len(t, paths, 2)

	// Build a lookup for easier assertion
	pathMap := make(map[string]ValuePathMapping)
	for _, p := range paths {
		pathMap[p.ImageRepo] = p
	}

	assert.Equal(t, "controller.image.repository", pathMap["ingress-nginx/controller"].RepositoryPath)
	assert.Equal(t, "controller.image.tag", pathMap["ingress-nginx/controller"].TagPath)
	assert.Equal(t, "backend.image.repository", pathMap["defaultbackend-amd64"].RepositoryPath)
	assert.Equal(t, "backend.image.tag", pathMap["defaultbackend-amd64"].TagPath)
}

func TestResolveImageValuePaths_ExplicitOverride(t *testing.T) {
	values := map[string]interface{}{
		"customKey": map[string]interface{}{
			"repo": "myimage", // Non-standard key name — auto-detection won't find this
		},
	}
	images := []ChartImage{{Repository: "myimage", Tag: "1.0.0"}}
	explicit := map[string]string{
		"myimage": "customKey.repo-parent", // User provides the path
	}

	paths, err := ResolveImageValuePaths(values, images, images, explicit)
	require.NoError(t, err)

	require.Len(t, paths, 1)
	assert.Equal(t, "customKey.repo-parent.repository", paths[0].RepositoryPath)
	assert.Equal(t, "customKey.repo-parent.tag", paths[0].TagPath)
}

func TestResolveImageValuePaths_ExplicitAddsToDetected(t *testing.T) {
	values := map[string]interface{}{
		"image": map[string]interface{}{
			"repository": "nginx",
			"tag":        "1.25.0",
		},
	}
	images := []ChartImage{{Repository: "nginx", Tag: "1.25.0"}}
	explicit := map[string]string{
		"nginx": "custom.path",
	}

	paths, err := ResolveImageValuePaths(values, images, images, explicit)
	require.NoError(t, err)

	// The explicit path is added; the detected one still holds the image.
	assert.Equal(t, []string{"image.repository", "custom.path.repository"}, repositoryPaths(paths))
}

func TestResolveImageValuePaths_NoMatch(t *testing.T) {
	values := map[string]interface{}{
		"config": map[string]interface{}{
			"setting": "value",
		},
	}
	images := []ChartImage{{Repository: "unknown-image", Tag: "1.0.0"}}

	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.Error(t, err)
	assert.Nil(t, paths)
}

func TestResolveImageValuePaths_RepositoryWithoutTag(t *testing.T) {
	values := map[string]interface{}{
		"image": map[string]interface{}{
			"repository": "nginx",
			// No "tag" key
		},
	}
	images := []ChartImage{{Repository: "nginx", Tag: "1.25.0"}}
	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.NoError(t, err)

	require.Len(t, paths, 1)
	assert.Equal(t, "image.repository", paths[0].RepositoryPath)
	assert.Equal(t, "", paths[0].TagPath) // No tag path detected
}

func TestResolveImageValuePaths_ReversePrefix(t *testing.T) {
	// values.yaml has full registry, but chart discovers short form
	values := map[string]interface{}{
		"image": map[string]interface{}{
			"repository": "docker.io/timberio/vector",
			"tag":        "0.53.0",
		},
	}
	images := []ChartImage{{Repository: "timberio/vector", Tag: "0.53.0"}}

	paths, err := ResolveImageValuePaths(values, images, images, nil)
	require.NoError(t, err)

	require.Len(t, paths, 1)
	assert.Equal(t, "timberio/vector", paths[0].ImageRepo)
	assert.Equal(t, "image.repository", paths[0].RepositoryPath)
}

// --- BuildPatchedChart tests ---

func TestBuildPatchedChart_Basic(t *testing.T) {
	original := &Chart{Metadata: Metadata{
		APIVersion: "v2",
		Name:       "vector",
		Version:    "0.53.0",
	}}
	spec := ChartSourceSpec{
		Name:       "vector",
		Version:    "0.53.0",
		Repository: "oci://ghcr.io/vectordotdev/helm",
	}
	mappings := []ImageMapping{
		{
			OriginalRepo: "docker.io/timberio/vector",
			OriginalTag:  "0.53.0-distroless-libc",
			PatchedRepo:  "ghcr.io/myorg/vector",
			PatchedTag:   "0.53.0-debian-patched",
		},
	}
	valuePaths := []ValuePathMapping{
		{
			ImageRepo:      "docker.io/timberio/vector",
			ImageTag:       "0.53.0-distroless-libc",
			RepositoryPath: "image.repository",
			TagPath:        "image.tag",
		},
	}

	ch, err := BuildPatchedChart(original, spec, mappings, valuePaths)
	require.NoError(t, err)

	assert.Equal(t, "vector-patched", ch.Metadata.Name)
	assert.True(t, strings.HasPrefix(ch.Metadata.Version, "0.53.0-patched."))
	assert.NotEqual(t, "0.53.0-patched.1", ch.Metadata.Version)
	assert.Equal(t, "v2", ch.Metadata.APIVersion)
	assert.Equal(t, "application", ch.Metadata.Type)
	assert.Contains(t, ch.Metadata.Description, "Copa-patched version of vector")

	// Check annotations
	assert.Equal(t, "vector", ch.Metadata.Annotations["copa.sh/source-chart"])
	assert.Equal(t, "0.53.0", ch.Metadata.Annotations["copa.sh/source-version"])
	assert.NotContains(t, ch.Metadata.Annotations, "copa.sh/patched-at")

	// Check dependency
	require.Len(t, ch.Metadata.Dependencies, 1)
	dep := ch.Metadata.Dependencies[0]
	assert.Equal(t, "vector", dep.Name)
	assert.Equal(t, "0.53.0", dep.Version)
	assert.Equal(t, "oci://ghcr.io/vectordotdev/helm", dep.Repository)

	// Check values override
	vectorVals, ok := ch.Values["vector"].(map[string]interface{})
	require.True(t, ok, "expected 'vector' key in values")
	imageVals, ok := vectorVals["image"].(map[string]interface{})
	require.True(t, ok, "expected 'image' key under 'vector'")
	assert.Equal(t, "ghcr.io/myorg/vector", imageVals["repository"])
	assert.Equal(t, "0.53.0-debian-patched", imageVals["tag"])
}

func TestBuildPatchedChart_MultipleImages(t *testing.T) {
	original := &Chart{Metadata: Metadata{
		APIVersion: "v2",
		Name:       "myapp",
		Version:    "2.0.0",
	}}
	spec := ChartSourceSpec{
		Name:       "myapp",
		Version:    "2.0.0",
		Repository: "oci://ghcr.io/charts",
	}
	mappings := []ImageMapping{
		{OriginalRepo: "nginx", OriginalTag: "1.25.0", PatchedRepo: "ghcr.io/org/nginx", PatchedTag: "1.25.0-patched"},
		{OriginalRepo: "redis", OriginalTag: "7.2.0", PatchedRepo: "ghcr.io/org/redis", PatchedTag: "7.2.0-patched"},
	}
	valuePaths := []ValuePathMapping{
		{ImageRepo: "nginx", ImageTag: "1.25.0", RepositoryPath: "web.image.repository", TagPath: "web.image.tag"},
		{ImageRepo: "redis", ImageTag: "7.2.0", RepositoryPath: "cache.image.repository", TagPath: "cache.image.tag"},
	}

	ch, err := BuildPatchedChart(original, spec, mappings, valuePaths)
	require.NoError(t, err)

	appValsAny, ok := ch.Values["myapp"]
	require.True(t, ok)
	appVals, ok := appValsAny.(map[string]interface{})
	require.True(t, ok)

	webValsAny, ok := appVals["web"]
	require.True(t, ok)
	webVals, ok := webValsAny.(map[string]interface{})
	require.True(t, ok)
	webImageAny, ok := webVals["image"]
	require.True(t, ok)
	webImage, ok := webImageAny.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ghcr.io/org/nginx", webImage["repository"])
	assert.Equal(t, "1.25.0-patched", webImage["tag"])

	cacheValsAny, ok := appVals["cache"]
	require.True(t, ok)
	cacheVals, ok := cacheValsAny.(map[string]interface{})
	require.True(t, ok)
	cacheImageAny, ok := cacheVals["image"]
	require.True(t, ok)
	cacheImage, ok := cacheImageAny.(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ghcr.io/org/redis", cacheImage["repository"])
	assert.Equal(t, "7.2.0-patched", cacheImage["tag"])
}

func TestBuildPatchedChart_NilChart(t *testing.T) {
	_, err := BuildPatchedChart(nil, ChartSourceSpec{}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
}

func TestBuildPatchedChart_NoMatchingMappings(t *testing.T) {
	original := &Chart{Metadata: Metadata{
		APIVersion: "v2",
		Name:       "myapp",
		Version:    "1.0.0",
	}}
	spec := ChartSourceSpec{Name: "myapp", Version: "1.0.0", Repository: "oci://example.com/charts"}

	// Value paths exist but no matching mappings
	valuePaths := []ValuePathMapping{
		{ImageRepo: "orphan-image", RepositoryPath: "image.repository", TagPath: "image.tag"},
	}

	_, err := BuildPatchedChart(original, spec, nil, valuePaths)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no patched mapping")
}

func TestBuildPatchedChart_RejectsMissingTagPath(t *testing.T) {
	original := &Chart{Metadata: Metadata{APIVersion: "v2", Name: "app", Version: "1.0.0"}}
	_, err := BuildPatchedChart(original, ChartSourceSpec{Repository: "oci://example.com/charts"}, []ImageMapping{{
		OriginalRepo: "nginx", OriginalTag: "1.0.0", PatchedRepo: "nginx", PatchedTag: "1.0.0-patched",
	}}, []ValuePathMapping{{ImageRepo: "nginx", ImageTag: "1.0.0", RepositoryPath: "image.repository"}})
	require.ErrorContains(t, err, "no writable tag path")
}

func TestBuildPatchedChart_SanitizesSourceRepository(t *testing.T) {
	original := &Chart{Metadata: Metadata{APIVersion: "v2", Name: "app", Version: "1.0.0"}}
	repository := "https://" + "user:" + "token@" + "example.test/charts?signature=" + "secret#fragment"
	chart, err := BuildPatchedChart(original, ChartSourceSpec{Repository: repository}, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "https://example.test/charts", chart.Metadata.Annotations["copa.sh/source-repository"])
	assert.Equal(t, "https://example.test/charts", chart.Metadata.Dependencies[0].Repository)
}

func TestPatchedChartVersionChangesWithMappings(t *testing.T) {
	original := &Chart{Metadata: Metadata{Version: "1.0.0"}, Archive: []byte("chart")}
	repository := "https://charts.example.com"
	version := func(original *Chart, patchedTag, valuesKey string) string {
		result, err := patchedChartVersion(original, repository, []ImageMapping{{OriginalRepo: "nginx", OriginalTag: "1", PatchedRepo: "nginx", PatchedTag: patchedTag}},
			map[string]interface{}{valuesKey: patchedTag})
		require.NoError(t, err)
		return result
	}
	first := version(original, "1-patched", "image")
	assert.Equal(t, first, version(original, "1-patched", "image"))
	assert.NotEqual(t, first, version(original, "2-patched", "image"))
	assert.NotEqual(t, first, version(original, "1-patched", "other"))
	assert.NotEqual(t, first, version(&Chart{Metadata: original.Metadata, Archive: []byte("rebuilt chart")}, "1-patched", "image"))
	repository = "https://mirror.example.com"
	assert.NotEqual(t, first, version(original, "1-patched", "image"), "the wrapper names the repository")
}

// --- Helper function tests ---

func TestMatchRepositoryPattern(t *testing.T) {
	tests := []struct {
		imageRepo string
		valueRepo string
		want      bool
	}{
		{"nginx", "nginx", true},
		{"docker.io/library/nginx", "nginx", true},
		{"nginx", "docker.io/library/nginx", true},
		{"docker.io/timberio/vector", "timberio/vector", true},
		{"timberio/vector", "docker.io/timberio/vector", true},
		{"nginx", "redis", false},
		{"nginx", "my-nginx", false},
		{"quay.io/acme/nginx", "acme/nginx", true},
		{"quay.io/acme/nginx", "nginx", false},
		{"nginx", "quay.io/acme/nginx", false},
		{"quay.io/acme/nginx", "docker.io/acme/nginx", false},
		{"", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.imageRepo+"_vs_"+tt.valueRepo, func(t *testing.T) {
			assert.Equal(t, tt.want, MatchRepositoryPattern(tt.imageRepo, tt.valueRepo))
		})
	}
}

func TestSetNestedValue(t *testing.T) {
	m := make(map[string]interface{})
	setNestedValue(m, "a.b.c", "value")

	a, ok := m["a"].(map[string]interface{})
	require.True(t, ok)
	b, ok := a["b"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "value", b["c"])
}

func TestSetNestedValue_SingleLevel(t *testing.T) {
	m := make(map[string]interface{})
	setNestedValue(m, "key", "value")
	assert.Equal(t, "value", m["key"])
}

func TestFindRepositoryPaths_DeepNesting(t *testing.T) {
	values := map[string]interface{}{
		"global": map[string]interface{}{
			"image": map[string]interface{}{
				"registry": "docker.io", // Not a "repository" key — should be ignored
			},
		},
		"app": map[string]interface{}{
			"deployment": map[string]interface{}{
				"image": map[string]interface{}{
					"repository": "myapp",
					"tag":        "v1",
				},
			},
		},
	}

	candidates := findRepositoryPaths(values, "")
	require.Len(t, candidates, 1)
	assert.Equal(t, "app.deployment.image.repository", candidates[0].path)
	assert.Equal(t, "app.deployment.image.tag", candidates[0].tagPath)
	assert.Equal(t, "myapp", candidates[0].value)
}

func TestResolveImageValuePaths_NameSchema(t *testing.T) {
	values := map[string]interface{}{
		"reloader": map[string]interface{}{"image": map[string]interface{}{
			"name": "ghcr.io/stakater/reloader", "tag": "v1.2.1",
		}},
	}
	paths, err := ResolveImageValuePaths(values, []ChartImage{{Repository: "ghcr.io/stakater/reloader", Tag: "v1.2.1"}}, nil, nil)
	require.NoError(t, err)
	require.Len(t, paths, 1)
	assert.Equal(t, "reloader.image.name", paths[0].RepositoryPath)
}

func TestBuildPatchedChart_RegistryRepositorySchema(t *testing.T) {
	original := &Chart{Metadata: Metadata{APIVersion: "v2", Name: "nginx", Version: "1.0.0"}}
	images := []ChartImage{{Repository: "docker.io/bitnami/nginx", Tag: "1.0.0"}}
	paths, err := ResolveImageValuePaths(map[string]interface{}{"image": map[string]interface{}{
		"registry": "docker.io", "repository": "bitnami/nginx", "tag": "1.0.0",
	}}, images, images, nil)
	require.NoError(t, err)

	patched, err := BuildPatchedChart(original, ChartSourceSpec{Repository: "oci://example.com/charts"}, []ImageMapping{{
		OriginalRepo: "docker.io/bitnami/nginx", OriginalTag: "1.0.0",
		PatchedRepo: "ghcr.io/acme/nginx", PatchedTag: "1.0.0-patched",
	}}, paths)
	require.NoError(t, err)
	nginxValues, ok := patched.Values["nginx"].(map[string]interface{})
	require.True(t, ok)
	image, ok := nginxValues["image"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ghcr.io", image["registry"])
	assert.Equal(t, "acme/nginx", image["repository"])
	assert.Equal(t, "1.0.0-patched", image["tag"])
	require.Len(t, patched.Metadata.Dependencies, 1)
	assert.Equal(t, "nginx", patched.Metadata.Dependencies[0].Name)
}

func TestResolveImageValuePaths_UsesTagToDisambiguate(t *testing.T) {
	values := map[string]interface{}{
		"first":  map[string]interface{}{"image": map[string]interface{}{"repository": "example/app", "tag": "v1"}},
		"second": map[string]interface{}{"image": map[string]interface{}{"repository": "example/app", "tag": "v2"}},
	}
	paths, err := ResolveImageValuePaths(values, []ChartImage{{Repository: "example/app", Tag: "v2"}}, nil, nil)
	require.NoError(t, err)
	require.Len(t, paths, 1)
	assert.Equal(t, "second.image.repository", paths[0].RepositoryPath)
}

func repositoryPaths(mappings []ValuePathMapping) []string {
	paths := make([]string, len(mappings))
	for i := range mappings {
		paths[i] = mappings[i].RepositoryPath
	}
	return paths
}

func TestResolveImageValuePaths_Locations(t *testing.T) {
	type values = map[string]interface{}
	tests := []struct {
		name     string
		values   values
		images   []ChartImage
		explicit map[string]string
		want     []string
		wantErr  string
	}{
		{
			name:   "same image in two places",
			values: values{"a": values{"repository": "nginx", "tag": "1.0"}, "b": values{"repository": "docker.io/library/nginx", "tag": "1.0"}},
			images: []ChartImage{{Repository: "nginx", Tag: "1.0"}},
			want:   []string{"a.repository", "b.repository"},
		},
		{
			name:     "explicit path does not hide the other place",
			values:   values{"a": values{"repository": "nginx", "tag": "1.0"}, "b": values{"repository": "nginx", "tag": "1.0"}},
			images:   []ChartImage{{Repository: "nginx", Tag: "1.0"}},
			explicit: map[string]string{"nginx": "a"},
			want:     []string{"a.repository", "b.repository"},
		},
		{
			name:     "explicit path belongs to the tag it holds",
			values:   values{"a": values{"repository": "vector", "tag": "0.53"}, "b": values{"repository": "vector", "tag": "0.52"}},
			images:   []ChartImage{{Repository: "vector", Tag: "0.52"}, {Repository: "vector", Tag: "0.53"}},
			explicit: map[string]string{"vector": "a"},
			want:     []string{"b.repository", "a.repository"},
		},
		{
			name:   "default tag in two places",
			values: values{"a": values{"repository": "app", "tag": ""}, "b": values{"repository": "app", "tag": ""}},
			images: []ChartImage{{Repository: "app", Tag: "v2"}},
			want:   []string{"a.repository", "b.repository"},
		},
		{
			name:    "places with different unknown tags",
			values:  values{"a": values{"repository": "app", "tag": ""}, "b": values{"repository": "app", "tag": "1"}},
			images:  []ChartImage{{Repository: "app", Tag: "v2"}},
			wantErr: "ambiguous values paths",
		},
		{
			name:    "one place for two tags",
			values:  values{"a": values{"repository": "app", "tag": ""}},
			images:  []ChartImage{{Repository: "app", Tag: "v1"}, {Repository: "app", Tag: "v2"}},
			wantErr: "it would be set for both",
		},
		{
			name:    "same name in another namespace",
			values:  values{"image": values{"repository": "nginx", "tag": "1.0"}},
			images:  []ChartImage{{Repository: "quay.io/acme/nginx", Tag: "1.0"}},
			wantErr: "could not detect values path",
		},
		{
			name:    "complete reference with another tag",
			values:  values{"image": "nginx:1.1"},
			images:  []ChartImage{{Repository: "nginx", Tag: "1.0"}},
			wantErr: "could not detect values path",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths, err := ResolveImageValuePaths(tt.values, tt.images, tt.images, tt.explicit)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, repositoryPaths(paths))
		})
	}
}

func TestBuildPatchedChart_ValueShapes(t *testing.T) {
	type values = map[string]interface{}
	tests := []struct {
		name     string
		values   values
		rendered string
		patched  string
		want     values
	}{
		{
			name:   "image with separate tag",
			values: values{"image": "nginx", "imageTag": "1.0"}, rendered: "nginx", patched: "nginx",
			want: values{"image": "nginx", "imageTag": "1.0-patched"},
		},
		{
			name:   "registry, image and tag",
			values: values{"registry": "quay.io", "image": "acme/app", "tag": "1.0"}, rendered: "quay.io/acme/app", patched: "quay.io/acme/app",
			want: values{"registry": "quay.io", "image": "acme/app", "tag": "1.0-patched"},
		},
		{
			name:     "registry is never empty",
			values:   values{"image": values{"registry": "docker.io", "repository": "library/nginx", "tag": "1.0"}},
			rendered: "docker.io/library/nginx", patched: "nginx",
			want: values{"image": values{"registry": "docker.io", "repository": "library/nginx", "tag": "1.0-patched"}},
		},
		{
			name:     "registry set elsewhere is not repeated",
			values:   values{"image": values{"repository": "acme/app", "tag": "1.0"}},
			rendered: "quay.io/acme/app", patched: "quay.io/acme/app",
			want: values{"image": values{"repository": "acme/app", "tag": "1.0-patched"}},
		},
		{
			name:     "registry set elsewhere is replaced by a full name",
			values:   values{"image": values{"repository": "acme/app", "tag": "1.0"}},
			rendered: "quay.io/acme/app", patched: "ghcr.io/me/app",
			want: values{"image": values{"repository": "ghcr.io/me/app", "tag": "1.0-patched"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths, err := ResolveImageValuePaths(tt.values, []ChartImage{{Repository: tt.rendered, Tag: "1.0"}}, nil, nil)
			require.NoError(t, err)
			chart, err := BuildPatchedChart(&Chart{Metadata: Metadata{Name: "app", Version: "1"}}, ChartSourceSpec{Repository: "oci://example.com/charts"},
				[]ImageMapping{{OriginalRepo: tt.rendered, OriginalTag: "1.0", PatchedRepo: tt.patched, PatchedTag: "1.0-patched"}}, paths)
			require.NoError(t, err)
			assert.Equal(t, values{"app": tt.want}, chart.Values)
		})
	}
}

func TestVerifyWrapperImages(t *testing.T) {
	orig := RunHelm
	t.Cleanup(func() { RunHelm = orig })
	RunHelm = func(_ context.Context, args ...string) ([]byte, error) {
		require.Equal(t, "template", args[0])
		require.FileExists(t, filepath.Join(args[2], "charts", "app-1.tgz"))
		return []byte("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - image: nginx:1.0-patched\n  - image: redis:7.0\n"), nil
	}
	wrapper, err := BuildPatchedChart(&Chart{Metadata: Metadata{Name: "app", Version: "1"}}, ChartSourceSpec{Repository: "oci://example.com/charts"}, nil, nil)
	require.NoError(t, err)

	require.NoError(t, VerifyWrapperImages(context.Background(), wrapper, []ChartImage{
		{Repository: "redis", Tag: "7.0"}, {Repository: "docker.io/library/nginx", Tag: "1.0-patched"},
	}))
	err = VerifyWrapperImages(context.Background(), wrapper, []ChartImage{
		{Repository: "redis", Tag: "7.0-patched"}, {Repository: "nginx", Tag: "1.0-patched"},
	})
	require.ErrorContains(t, err, "do not reach every image")
}

func TestBuildPatchedChart_ScalarImageSchema(t *testing.T) {
	original := &Chart{Metadata: Metadata{APIVersion: "v2", Name: "app", Version: "1.0.0"}}
	images := []ChartImage{{Repository: "ghcr.io/acme/app", Tag: "v1"}}
	paths, err := ResolveImageValuePaths(map[string]interface{}{"workload": map[string]interface{}{"image": "ghcr.io/acme/app:v1"}}, images, images, nil)
	require.NoError(t, err)
	patched, err := BuildPatchedChart(original, ChartSourceSpec{Repository: "oci://example.com/charts"}, []ImageMapping{{
		OriginalRepo: "ghcr.io/acme/app", OriginalTag: "v1", PatchedRepo: "ghcr.io/acme/app", PatchedTag: "v1-patched",
	}}, paths)
	require.NoError(t, err)
	appValues, ok := patched.Values["app"].(map[string]interface{})
	require.True(t, ok)
	workload, ok := appValues["workload"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ghcr.io/acme/app:v1-patched", workload["image"])
}

func TestWriteChartDirectoryEmbedsOriginalDependency(t *testing.T) {
	originalArchive := testChartArchive(t, "app", "1.0.0", "")
	original := &Chart{Metadata: Metadata{APIVersion: "v2", Name: "app", Version: "1.0.0"}, Archive: originalArchive}
	patched, err := BuildPatchedChart(original, ChartSourceSpec{Repository: "oci://example.com/charts"}, nil, nil)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, writeChartDirectory(dir, patched))
	archive, err := os.ReadFile(filepath.Join(dir, "charts", "app-1.0.0.tgz"))
	require.NoError(t, err)
	assert.Equal(t, originalArchive, archive)
}

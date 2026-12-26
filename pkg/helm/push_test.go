package helm

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageAndPushUsesHelmCLI(t *testing.T) {
	chart := &Chart{Metadata: Metadata{Name: "app", Version: "1.0.0", Dependencies: []Dependency{{Name: "source", Version: "1.0.0"}}}, Archive: testChartArchive(t, "source", "1.0.0", "")}
	orig, origExists := RunHelm, chartExists
	t.Cleanup(func() { RunHelm, chartExists = orig, origExists })
	published := false
	chartExists = func(context.Context, string) bool { return published }
	var pushed string
	RunHelm = func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case "package":
			return nil, os.WriteFile(filepath.Join(args[3], "app-1.0.0.tgz"), []byte("packaged"), 0o600)
		case "push":
			pushed = args[2]
			return nil, nil
		default:
			t.Fatalf("unexpected helm command %v", args)
			return nil, nil
		}
	}
	ref, err := PackageAndPush(context.Background(), chart, "oci://example.com/charts/app:1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "oci://example.com/charts/app:1.0.0", ref)
	assert.Equal(t, "oci://example.com/charts", pushed)

	published, pushed = true, ""
	_, err = PackageAndPush(context.Background(), chart, "oci://example.com/charts/app:1.0.0")
	require.NoError(t, err)
	assert.Empty(t, pushed, "a published chart version must not be replaced")
}

// Helm stores version 1.0.0+build under the tag 1.0.0_build.
func TestChartExistsWithBuildMetadata(t *testing.T) {
	server := httptest.NewServer(registry.New())
	defer server.Close()
	repository := strings.TrimPrefix(server.URL, "http://") + "/charts/app"
	ref, err := name.ParseReference(repository + ":1.0.0_build-patched.0123")
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, empty.Image))
	assert.True(t, chartExists(t.Context(), "oci://"+repository+":1.0.0+build-patched.0123"))
	assert.False(t, chartExists(t.Context(), "oci://"+repository+":1.0.0+other-patched.0123"))
}

func TestWriteChartDirectoryEmbedsDependency(t *testing.T) {
	dir := t.TempDir()
	archive := []byte("source chart")
	chart := &Chart{Metadata: Metadata{Name: "app", Version: "1", Dependencies: []Dependency{{Name: "source", Version: "1"}}}, Archive: archive}
	require.NoError(t, writeChartDirectory(dir, chart))
	data, err := os.ReadFile(filepath.Join(dir, "charts", "source-1.tgz"))
	require.NoError(t, err)
	assert.Equal(t, archive, data)
}

package bulk

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An index can contain another index, and leave out the platform of an image.
func TestRecordedBaseImagesOfIndex(t *testing.T) {
	server := httptest.NewServer(registry.New())
	defer server.Close()
	child := func(base string, platform *v1.Platform) mutate.IndexAddendum {
		img, err := mutate.Config(empty.Image, v1.Config{Labels: map[string]string{"BaseImage": base}})
		require.NoError(t, err)
		return mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: platform}}
	}
	index := mutate.AppendManifests(empty.Index,
		child("team-a/redis:7.0", &v1.Platform{OS: "linux", Architecture: "amd64"}),
		child("team-b/redis:7.0", nil),
		child("team-c/redis:7.0", &v1.Platform{Architecture: "arm64"}),
		mutate.IndexAddendum{Add: mutate.AppendManifests(empty.Index, child("team-d/redis:7.0", nil))},
		child("an attestation", &v1.Platform{OS: "unknown", Architecture: "unknown"}),
	)
	image := strings.TrimPrefix(server.URL, "http://") + "/me/redis:7.0-patched"
	ref, err := name.ParseReference(image)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, index))

	recorded, err := recordedBaseImages(t.Context(), image)
	require.NoError(t, err)
	assert.Equal(t, []string{"team-a/redis:7.0", "team-b/redis:7.0", "team-c/redis:7.0", "team-d/redis:7.0"}, recorded)
}

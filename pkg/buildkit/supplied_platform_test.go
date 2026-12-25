package buildkit

import (
	"context"
	"testing"

	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifySuppliedPlatform(t *testing.T) {
	original := readSuppliedImageRoot
	t.Cleanup(func() { readSuppliedImageRoot = original })
	const pinned = "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	armV6 := &specs.Platform{OS: linux, Architecture: "arm", Variant: "v6"}
	armV7 := &specs.Platform{OS: linux, Architecture: "arm", Variant: "v7"}
	index := func(mediaType string, platforms ...*specs.Platform) *specs.Index {
		index := &specs.Index{Manifests: []specs.Descriptor{}}
		for _, platform := range platforms {
			index.Manifests = append(index.Manifests, specs.Descriptor{
				Digest: digest.FromString(platform.Variant), MediaType: mediaType, Platform: platform,
			})
		}
		return index
	}
	var root *specs.Index
	var resolveErr error
	var resolved []string
	readSuppliedImageRoot = func(_ context.Context, _ gwclient.Client, image string, _ *specs.Platform) (*specs.Index, error) {
		resolved = append(resolved, image)
		return root, resolveErr
	}
	verify := func(config string, platform *specs.Platform) error {
		return VerifySuppliedPlatform(t.Context(), nil, &Config{ConfigData: []byte(config), SuppliedImage: pinned}, platform, "app")
	}
	const noVariant = `{"os":"linux","architecture":"arm"}`

	// An index child whose config omits its variant was selected by its descriptor.
	root = index(specs.MediaTypeImageManifest, armV6, armV7)
	require.NoError(t, verify(noVariant, armV6))
	require.NoError(t, verify(noVariant, armV7))
	assert.Equal(t, []string{pinned, pinned}, resolved, "the image is checked at the digest that was read")
	// BuildKit matches a nested index's children again, so its descriptor
	// does not establish the variant of the image it selects.
	root = index(specs.MediaTypeImageIndex, armV7)
	require.ErrorContains(t, verify(noVariant, armV7), "nested index")
	// BuildKit matches a v6-only index for a v7 request.
	root = index(specs.MediaTypeImageManifest, armV6)
	require.ErrorContains(t, verify(noVariant, armV7), "has no linux/arm/v7 image")
	// A single manifest keeps the normalized default.
	root = nil
	require.ErrorContains(t, verify(noVariant, armV6), "has no linux/arm/v6 image")
	require.NoError(t, verify(noVariant, armV7))
	// A failed lookup is reported as such, and an unreadable root is not
	// taken for a single manifest.
	resolveErr = context.Canceled
	require.ErrorIs(t, verify(noVariant, armV7), context.Canceled)
	resolveErr = ErrImageRootUnavailable
	require.ErrorContains(t, verify(noVariant, armV7), "cannot read its manifest")
	resolveErr = nil
	require.ErrorContains(t, VerifySuppliedPlatform(t.Context(), nil, &Config{ConfigData: []byte(noVariant)}, armV7, "app"), "has no digest")

	resolved = nil
	require.NoError(t, verify(`{"os":"linux","architecture":"arm","variant":"v6"}`, armV6))
	require.ErrorContains(t, verify(`{"os":"linux","architecture":"arm","variant":"v7"}`, armV6), "it is linux/arm/v7")
	require.NoError(t, verify(`{"os":"linux","architecture":"arm64"}`, &specs.Platform{OS: linux, Architecture: "arm64", Variant: "v8"}))
	require.ErrorContains(t, verify(`{"os":"linux","architecture":"amd64"}`, &specs.Platform{OS: linux, Architecture: "arm64"}), "has no linux/arm64")
	require.NoError(t, verify(`{"config":{}}`, armV6), "an undeclared platform is not contradicted")
	assert.Empty(t, resolved, "a declared variant needs no lookup")
}

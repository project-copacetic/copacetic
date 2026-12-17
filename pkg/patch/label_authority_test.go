package patch

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// The original index an index records comes from annotations anyone who can
// push the index chooses. It is read with the caller's authority only in the
// index's own repository, and anonymously from any other.
func TestRecordedIndexInAnotherRepositoryIsReadAnonymously(t *testing.T) {
	originalResolve, originalRead := resolveImageSource, readIndexChildMetadata
	originalAnonymousResolve, originalAnonymousRead := resolveImageSourceAnonymously, readIndexChildMetadataAnonymously
	t.Cleanup(func() {
		resolveImageSource, readIndexChildMetadata = originalResolve, originalRead
		resolveImageSourceAnonymously, readIndexChildMetadataAnonymously = originalAnonymousResolve, originalAnonymousRead
	})
	platform := specs.Platform{OS: "linux", Architecture: "amd64"}
	indexDigest, childDigest := digest.FromString("original index"), digest.FromString("original child")
	const input = "registry.example.com/app:patched"
	const originName = "registry.example.com/secret:original"
	recorded := &types.SourceLineage{Kind: types.PatchOriginImage, Name: originName, Digest: indexDigest}
	current := &buildkit.ImageSource{Name: input, Index: &specs.Index{Annotations: recorded.Annotations(), Manifests: []specs.Descriptor{{
		Digest: digest.FromString("patched child"), MediaType: specs.MediaTypeImageManifest, Platform: &platform,
	}}}}
	base := &buildkit.ImageSource{Name: originName, Descriptor: specs.Descriptor{Digest: indexDigest}, Index: &specs.Index{Manifests: []specs.Descriptor{{
		Digest: childDigest, MediaType: specs.MediaTypeImageManifest, Platform: &platform,
	}}}}
	resolveImageSource = func(_ context.Context, image string) (*buildkit.ImageSource, error) {
		require.Equal(t, input, image, "only the index's own repository is read with the caller's authority")
		return current, nil
	}
	readIndexChildMetadata = func(_ context.Context, _ localSource, _, image string, _ *specs.Platform) (map[string]string, map[string]string, error) {
		require.Equal(t, fmt.Sprintf("registry.example.com/app@%s", current.Index.Manifests[0].Digest), image)
		return nil, map[string]string{"BaseImage": originName}, nil
	}

	t.Run("not publicly readable", func(t *testing.T) {
		resolveImageSourceAnonymously = func(_ context.Context, image string) (*buildkit.ImageSource, error) {
			require.Equal(t, fmt.Sprintf("registry.example.com/secret@%s", indexDigest), image)
			return nil, fmt.Errorf("lookup: %w", buildkit.ErrAnonymousLookup)
		}
		source, err := captureMultiPlatformSource(t.Context(), input)
		require.NoError(t, err)
		assert.Same(t, current, source.Current)
		assert.Nil(t, source.Base, "no original is recovered")
		assert.Nil(t, source.IndexLineage, "no common origin is claimed")
		assert.Nil(t, commonBaseIndexLineage(t.Context(), source, []types.PatchResult{{}}))
	})

	t.Run("public", func(t *testing.T) {
		resolveImageSourceAnonymously = func(_ context.Context, image string) (*buildkit.ImageSource, error) {
			require.Equal(t, fmt.Sprintf("registry.example.com/secret@%s", indexDigest), image)
			return base, nil
		}
		reads := 0
		readIndexChildMetadataAnonymously = func(_ context.Context, _ localSource, _, image string, _ *specs.Platform) (map[string]string, map[string]string, error) {
			reads++
			require.Equal(t, fmt.Sprintf("registry.example.com/secret@%s", childDigest), image)
			return nil, nil, nil
		}
		source, err := captureMultiPlatformSource(t.Context(), input)
		require.NoError(t, err)
		assert.Same(t, base, source.Base)
		assert.Equal(t, recorded, source.IndexLineage)
		assert.Nil(t, source.baseLocal, "the other repository is never read from the local image store")
		// An unchanged platform is checked against the original through the
		// same anonymous reader.
		require.True(t, unpatchedIndexChild(t.Context(), source.baseLocal, source.Base, &base.Index.Manifests[0], source.baseRead))
		assert.Equal(t, 1, reads)
	})

	t.Run("other lookup errors still fail", func(t *testing.T) {
		resolveImageSourceAnonymously = func(context.Context, string) (*buildkit.ImageSource, error) {
			return nil, errors.New("registry descriptor does not match immutable reference")
		}
		_, err := captureMultiPlatformSource(t.Context(), input)
		require.ErrorIs(t, err, errRecordedIndexOrigin)
	})
}

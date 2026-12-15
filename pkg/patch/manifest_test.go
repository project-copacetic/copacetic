package patch

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/distribution/reference"
	"github.com/docker/buildx/util/imagetools"
	"github.com/docker/cli/cli/config/configfile"
	gcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/session/auth/authprovider"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultiPlatformIndexAnnotationsLineagePrecedence(t *testing.T) {
	imageName, err := reference.ParseNormalizedNamed("registry.example.com/team/app:1.0-patched")
	require.NoError(t, err)
	tagged, ok := imageName.(reference.NamedTagged)
	require.True(t, ok)

	original := map[string]string{
		ispec.AnnotationVersion:           "1.0",
		types.AnnotationPatchOriginKind:   types.PatchOriginImage,
		types.AnnotationPatchOriginName:   "registry.example.com/stale:latest",
		types.AnnotationPatchOriginDigest: digest.FromString("stale").String(),
		"com.example.preserved":           "value",
	}
	lineage := &types.SourceLineage{
		Kind:   types.PatchOriginImage,
		Name:   "registry.example.com/team/app:1.0",
		Digest: digest.FromString("source-index"),
	}
	created := time.Date(2026, time.August, 26, 8, 30, 0, 0, time.UTC)

	annotations := multiPlatformIndexAnnotations(tagged, original, lineage, created)

	assert.Equal(t, lineage.Name, annotations[types.AnnotationPatchOriginName])
	assert.Equal(t, lineage.Digest.String(), annotations[types.AnnotationPatchOriginDigest])
	assert.Equal(t, created.Format(time.RFC3339), annotations[ispec.AnnotationCreated])
	assert.Equal(t, created.Format(time.RFC3339), annotations[copaAnnotationKeyPrefix+".patched"])
	assert.Equal(t, "1.0-patched", annotations[ispec.AnnotationVersion])
	assert.Equal(t, "value", annotations["com.example.preserved"])
	assert.Equal(t, "registry.example.com/stale:latest", original[types.AnnotationPatchOriginName], "source annotations must not be mutated")
}

func TestMultiPlatformIndexAnnotationsOmitUnknownLineage(t *testing.T) {
	imageName, err := reference.ParseNormalizedNamed("registry.example.com/team/app:patched")
	require.NoError(t, err)
	tagged, ok := imageName.(reference.NamedTagged)
	require.True(t, ok)

	annotations := multiPlatformIndexAnnotations(tagged, map[string]string{
		types.AnnotationPatchOriginKind:   types.PatchOriginImage,
		types.AnnotationPatchOriginName:   "registry.example.com/stale:latest",
		types.AnnotationPatchOriginDigest: digest.FromString("stale").String(),
	}, nil, time.Unix(0, 0))

	assert.NotContains(t, annotations, types.AnnotationPatchOriginName)
	assert.NotContains(t, annotations, types.AnnotationPatchOriginDigest)
}

func TestCopyPreservedSources(t *testing.T) {
	srcServer := httptest.NewServer(registry.New())
	t.Cleanup(srcServer.Close)
	dstServer := httptest.NewServer(registry.New())
	t.Cleanup(dstServer.Close)
	srcHost := strings.TrimPrefix(srcServer.URL, "http://")
	dstHost := strings.TrimPrefix(dstServer.URL, "http://")

	img, err := random.Image(1024, 1)
	require.NoError(t, err)
	srcRef, err := gcrname.ParseReference(srcHost + "/lib/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(srcRef, img))
	imgDigest, err := img.Digest()
	require.NoError(t, err)
	imgSize, err := img.Size()
	require.NoError(t, err)
	mediaType, err := img.MediaType()
	require.NoError(t, err)
	desc := ispec.Descriptor{MediaType: string(mediaType), Digest: digest.Digest(imgDigest.String()), Size: imgSize}

	resolver := imagetools.New(imagetools.Opt{Auth: authprovider.LoadAuthConfig(configfile.New(""))})
	newSource := func(ref string) *imagetools.Source {
		loc, err := imagetools.ParseLocation(ref)
		require.NoError(t, err)
		return &imagetools.Source{Ref: loc, Desc: desc}
	}
	target, err := imagetools.ParseLocation(dstHost + "/team/app:patched")
	require.NoError(t, err)

	t.Run("copies sources from another repository", func(t *testing.T) {
		dstDigest, err := gcrname.NewDigest(dstHost + "/team/app@" + imgDigest.String())
		require.NoError(t, err)
		_, err = remote.Head(dstDigest)
		require.Error(t, err, "child must be absent before the copy")

		require.NoError(t, copyPreservedSources(context.Background(), resolver, []*imagetools.Source{newSource(srcHost + "/lib/app:1")}, target))

		_, err = remote.Head(dstDigest)
		assert.NoError(t, err, "child must exist in the target repository after the copy")
	})

	t.Run("skips sources already in the target repository", func(t *testing.T) {
		// This reference does not exist; copying it would fail.
		missing := newSource(dstHost + "/team/app:patched-arm64")
		assert.NoError(t, copyPreservedSources(context.Background(), resolver, []*imagetools.Source{missing}, target))
	})

	t.Run("reports copy failures", func(t *testing.T) {
		missing := newSource(srcHost + "/lib/does-not-exist:1")
		err := copyPreservedSources(context.Background(), resolver, []*imagetools.Source{missing}, target)
		assert.ErrorContains(t, err, "failed to copy preserved platform")
	})
}

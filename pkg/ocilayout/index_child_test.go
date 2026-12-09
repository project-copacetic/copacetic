package ocilayout

import (
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newIndexBlob(t *testing.T, root string, annotations map[string]string, children ...ocispec.Descriptor) ocispec.Descriptor {
	t.Helper()
	desc := writeBlob(t, root, ocispec.MediaTypeImageIndex, marshalJSON(t, ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: ocispec.MediaTypeImageIndex,
		Manifests: children,
	}))
	desc.Annotations = annotations
	return desc
}

func TestOpenSelectsPlatformManifestInsideIndex(t *testing.T) {
	root := t.TempDir()
	amd64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "amd64"}, nil, nil)
	arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
	index := newIndexBlob(t, root, map[string]string{
		annotationImageName:       "registry.example.com/acme/app:1.0",
		ocispec.AnnotationRefName: "1.0",
	}, amd64, arm64)
	fixture := newLayoutAt(t, root, []ocispec.Descriptor{index})

	for _, selector := range []string{arm64.Digest.String(), "registry.invalid/acme/app@" + arm64.Digest.String()} {
		t.Run(selector, func(t *testing.T) {
			source, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), selector)
			require.NoError(t, err)
			assert.Equal(t, arm64.Digest, source.Descriptor.Digest)
			assert.Equal(t, ocispec.MediaTypeImageManifest, source.Descriptor.MediaType)
			require.NotNil(t, source.Reference)
			assert.Equal(t, "registry.example.com/acme/app:1.0", source.Reference.String())

			found, err := source.Platforms(t.Context())
			require.NoError(t, err)
			assert.Equal(t, []ocispec.Platform{{OS: "linux", Architecture: "arm64"}}, found)
		})
	}
}

func TestPlatformManifestInsideIndexDropsIndexDigestFromName(t *testing.T) {
	root := t.TempDir()
	arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
	index := newIndexBlob(t, root, nil, arm64)
	index.Annotations = map[string]string{annotationImageName: "registry.example.com/acme/app:1.0@" + index.Digest.String()}
	fixture := newLayoutAt(t, root, []ocispec.Descriptor{index})

	source, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
	require.NoError(t, err)
	require.NotNil(t, source.Reference)
	assert.Equal(t, "registry.example.com/acme/app:1.0", source.Reference.String())
}

func TestPlatformManifestInsideIndexes(t *testing.T) {
	t.Run("listed by two different indexes has no inherited name", func(t *testing.T) {
		root := t.TempDir()
		amd64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "amd64"}, nil, nil)
		arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
		first := newIndexBlob(t, root, map[string]string{annotationImageName: "registry.example.com/acme/one:1"}, amd64, arm64)
		second := newIndexBlob(t, root, map[string]string{annotationImageName: "registry.example.com/acme/two:1"}, arm64)
		fixture := newLayoutAt(t, root, []ocispec.Descriptor{first, second})

		source, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
		require.NoError(t, err)
		assert.Equal(t, arm64.Digest, source.Descriptor.Digest)
		assert.Nil(t, source.Reference)
	})

	t.Run("conflicting platform declarations are rejected", func(t *testing.T) {
		root := t.TempDir()
		arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
		mislabeled := arm64
		mislabeled.Platform = &ocispec.Platform{OS: "linux", Architecture: "amd64"}
		first := newIndexBlob(t, root, map[string]string{ocispec.AnnotationRefName: "one"}, arm64)
		second := newIndexBlob(t, root, map[string]string{ocispec.AnnotationRefName: "two"}, mislabeled)
		fixture := newLayoutAt(t, root, []ocispec.Descriptor{first, second})

		_, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
		require.ErrorContains(t, err, "2 descriptors matching digest "+arm64.Digest.String())
	})

	t.Run("declared platform must match the image config", func(t *testing.T) {
		root := t.TempDir()
		arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
		mislabeled := arm64
		mislabeled.Platform = &ocispec.Platform{OS: "linux", Architecture: "amd64"}
		fixture := newLayoutAt(t, root, []ocispec.Descriptor{newIndexBlob(t, root, nil, mislabeled)})

		_, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
		require.ErrorContains(t, err, "conflicts with image config platform")
	})

	t.Run("contradictory alias in the listing index is rejected", func(t *testing.T) {
		for name, mutate := range map[string]func(*ocispec.Descriptor){
			"media type":    func(desc *ocispec.Descriptor) { desc.MediaType = ocispec.MediaTypeImageIndex },
			"artifact type": func(desc *ocispec.Descriptor) { desc.ArtifactType = "application/vnd.example.artifact" },
		} {
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
				alias := arm64
				mutate(&alias)
				fixture := newLayoutAt(t, root, []ocispec.Descriptor{newIndexBlob(t, root, nil, arm64, alias)})

				_, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
				require.ErrorContains(t, err, "2 descriptors matching digest "+arm64.Digest.String())
			})
		}
	})

	t.Run("listing index header must be valid", func(t *testing.T) {
		for name, test := range map[string]struct {
			index ocispec.Index
			err   string
		}{
			"schema version": {
				index: ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 1}, MediaType: ocispec.MediaTypeImageIndex},
				err:   "schemaVersion 1",
			},
			"body media type": {
				index: ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: dockerMediaTypeIndex},
				err:   "has mediaType \"" + dockerMediaTypeIndex + "\"",
			},
		} {
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
				test.index.Manifests = []ocispec.Descriptor{arm64}
				index := writeBlob(t, root, ocispec.MediaTypeImageIndex, marshalJSON(t, test.index))
				fixture := newLayoutAt(t, root, []ocispec.Descriptor{index})

				_, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), arm64.Digest.String())
				require.ErrorContains(t, err, test.err)
			})
		}
	})

	t.Run("unknown digest still lists top-level images", func(t *testing.T) {
		root := t.TempDir()
		arm64 := newImageManifest(t, root, &ocispec.Platform{OS: "linux", Architecture: "arm64"}, nil, nil)
		index := newIndexBlob(t, root, nil, arm64)
		fixture := newLayoutAt(t, root, []ocispec.Descriptor{index})

		missing := "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		_, err := Open(t.Context(), fixture.path, filepath.Join(t.TempDir(), "output"), missing)
		require.ErrorContains(t, err, "no descriptor matching digest "+missing)
		assert.ErrorContains(t, err, index.Digest.String())
	})
}

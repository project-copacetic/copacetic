package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
)

var localManifestAnnotations = buildkit.LocalImageManifestAnnotations

type localManifestLookup func(context.Context, string, digest.Digest) (map[string]string, error)

// localSource serves one patch operation's local manifest lookups from a
// single read of the captured source's archive.
type localSource interface {
	ManifestAnnotations(context.Context, string, digest.Digest) (map[string]string, error)
	Metadata(context.Context, string, digest.Digest) (*remote.Descriptor, []byte, error)
}

var newLocalSource = func(image string, root digest.Digest) localSource {
	return buildkit.NewLocalSourceArchive(image, root)
}

// Validate the selected manifest before combining its raw annotations.
// A daemon can name only an index even though all of its children are present.
// Read local metadata through that locator and verify the captured selection;
// requiring the synthesized child name to exist would spuriously go remote.
func captureSourceAnnotations(ctx context.Context, image, child string, descriptor *specs.Descriptor, platform *specs.Platform) (map[string]string, error) {
	return captureSourceAnnotationsWith(ctx, image, child, descriptor, platform, localManifestAnnotations)
}

func captureSourceAnnotationsWith(
	ctx context.Context, image, child string, descriptor *specs.Descriptor, platform *specs.Platform, readLocal localManifestLookup,
) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	named, err := reference.ParseNormalizedNamed(child)
	if err != nil {
		return nil, err
	}
	pinned, ok := named.(reference.Digested)
	if !ok {
		return nil, fmt.Errorf("source child is not immutable")
	}
	if descriptor == nil || descriptor.Digest != pinned.Digest() {
		return nil, fmt.Errorf("source child does not match captured descriptor")
	}
	annotations := maps.Clone(descriptor.Annotations)
	if annotations == nil {
		annotations = map[string]string{}
	}
	local, found, err := localPlatformDescriptor(ctx, image, platform)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if found {
		if err != nil {
			return nil, err
		}
		if local == nil {
			// Older Docker APIs cannot expose per-platform descriptors. Recheck
			// the captured identity through the same local-first resolver instead
			// of treating unavailable metadata as evidence of source movement.
			source, err := resolveImageSource(ctx, image)
			if err != nil {
				return nil, fmt.Errorf("recheck local source identity: %w", err)
			}
			if source != nil && source.Registry {
				// A classic Docker image store keeps no manifests; the builder
				// reads this source from its registry, so read it there too.
				found = false
			} else if source != nil {
				local = &source.Descriptor
				if source.Index != nil {
					local, err = source.PlatformDescriptor(platform)
					if err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if found {
		if local == nil || local.Digest != pinned.Digest() {
			return nil, fmt.Errorf("local source platform changed after capture")
		}
		manifestAnnotations, err := readLocal(ctx, image, pinned.Digest())
		if err != nil {
			return nil, fmt.Errorf("read captured local manifest annotations: %w", err)
		}
		return buildkit.MergeImageSourceAnnotations(annotations, manifestAnnotations)
	}
	manifest, _, err := readCapturedManifest(ctx, child, descriptor)
	if err != nil {
		return nil, err
	}
	return buildkit.MergeImageSourceAnnotations(annotations, manifest.Annotations)
}

// registryOutputManifests resolves the published tag directly. A standalone
// manifest has no parent descriptor to supply its platform, so read its config.
func registryOutputManifests(ctx context.Context, ref name.Reference) ([]specs.Descriptor, error) {
	root, err := remote.Get(ref, remote.WithAuthFromKeychain(authn.DefaultKeychain), remote.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	if root.MediaType.IsIndex() {
		var index specs.Index
		if err := json.Unmarshal(root.Manifest, &index); err != nil {
			return nil, err
		}
		return index.Manifests, nil
	}
	var manifest specs.Manifest
	if err := json.Unmarshal(root.Manifest, &manifest); err != nil {
		return nil, err
	}
	platform, err := registryConfigPlatform(root, &manifest.Config)
	if err != nil {
		return nil, err
	}
	return []specs.Descriptor{{MediaType: string(root.MediaType), Digest: digest.Digest(root.Digest.String()), Size: root.Size, Platform: platform}}, nil
}

// OCI indexes need not specify a platform on every child. Never infer one
// from the report or the client's default platform.
func registryChildPlatform(ctx context.Context, child string, desc *specs.Descriptor) (*specs.Platform, error) {
	manifest, fetched, err := readCapturedManifest(ctx, child, desc)
	if err != nil {
		return nil, err
	}
	return registryConfigPlatform(fetched, &manifest.Config)
}

func registryConfigPlatform(fetched *remote.Descriptor, cfg *specs.Descriptor) (*specs.Platform, error) {
	data, err := registryImageConfig(fetched, cfg)
	if err != nil {
		return nil, err
	}
	var platform specs.Platform
	if err := json.Unmarshal(data, &platform); err != nil {
		return nil, err
	}
	return &platform, nil
}

func registryImageConfig(fetched *remote.Descriptor, cfg *specs.Descriptor) ([]byte, error) {
	const maxConfigSize = 4 << 20
	if !fetched.MediaType.IsImage() || !v1types.MediaType(cfg.MediaType).IsConfig() || cfg.Size <= 0 || cfg.Size > maxConfigSize || cfg.Digest.Validate() != nil {
		return nil, fmt.Errorf("invalid image config descriptor for %s", fetched.Digest)
	}
	img, err := fetched.Image()
	if err != nil {
		return nil, err
	}
	data, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != cfg.Size || cfg.Digest.Algorithm().FromBytes(data) != cfg.Digest {
		return nil, fmt.Errorf("image config does not match registry manifest %s", fetched.Digest)
	}
	return data, nil
}

func readCapturedManifest(ctx context.Context, child string, descriptor *specs.Descriptor) (*specs.Manifest, *remote.Descriptor, error) {
	ref, err := name.NewDigest(child)
	if err != nil {
		return nil, nil, err
	}
	fetched, err := remote.Get(ref, remote.WithAuthFromKeychain(authn.DefaultKeychain), remote.WithContext(ctx))
	if err != nil {
		return nil, nil, fmt.Errorf("read captured source manifest: %w", err)
	}
	expected := descriptor.Digest
	if expected.Validate() != nil || !expected.Algorithm().Available() || !v1types.MediaType(descriptor.MediaType).IsImage() ||
		fetched == nil || fetched.Digest.String() != expected.String() || fetched.Size != descriptor.Size ||
		int64(len(fetched.Manifest)) != descriptor.Size || expected.Algorithm().FromBytes(fetched.Manifest) != expected {
		return nil, nil, fmt.Errorf("source manifest does not match captured descriptor")
	}
	var manifest specs.Manifest
	if err := json.Unmarshal(fetched.Manifest, &manifest); err != nil || manifest.SchemaVersion != 2 ||
		(manifest.MediaType != "" && manifest.MediaType != descriptor.MediaType) {
		return nil, nil, fmt.Errorf("source manifest media type does not match captured descriptor")
	}
	return &manifest, fetched, nil
}

// Existing origin metadata is a recovery claim, including partial tuples.
// Check it before exporters replace the tuple with the recovered source.
func validateSourceOriginAnnotations(annotations map[string]string, expected *types.SourceLineage) error {
	_, kind := annotations[types.AnnotationPatchOriginKind]
	_, name := annotations[types.AnnotationPatchOriginName]
	_, dgst := annotations[types.AnnotationPatchOriginDigest]
	if !kind && !name && !dgst {
		return nil
	}
	recorded := types.SourceLineageFromAnnotations(annotations)
	if !recorded.Valid() || !expected.Valid() || recorded.Kind != expected.Kind || recorded.Digest != expected.Digest {
		return fmt.Errorf("source manifest origin contradicts the recovered config origin")
	}
	namesMatch := recorded.Name == expected.Name
	if recorded.Kind == types.PatchOriginImage {
		namesMatch = sameOriginRepository(recorded.Name, expected.Name)
	}
	if !namesMatch {
		return fmt.Errorf("source manifest origin repository contradicts the recovered config origin")
	}
	return nil
}

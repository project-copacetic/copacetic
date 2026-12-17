package buildkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
)

// Image labels and annotations are written by whoever pushed the image. A
// reference read from them must not reach content with more authority than
// pushing the image already implies. Anyone who can push to a repository can
// read it, so references into the patched image's own repository keep the
// caller's credentials and local image store. References into any other
// repository are resolved anonymously from their registry, so they can only
// reach content that is public anyway.

// ErrAnonymousLookup replaces registry errors from anonymous lookups so that
// what a registry says about a non-public repository, such as whether it
// exists, does not reach logs or errors.
var ErrAnonymousLookup = errors.New("image is not publicly readable")

// SameRepository reports whether two image references name the same
// normalized repository, including its registry host. References that cannot
// be parsed name no repository.
func SameRepository(left, right string) bool {
	a, err := reference.ParseNormalizedNamed(left)
	if err != nil {
		return false
	}
	b, err := reference.ParseNormalizedNamed(right)
	return err == nil && a.Name() == b.Name()
}

// labelResolver resolves references read from the labels of image. It is the
// only resolver re-patching uses for them.
type labelResolver struct {
	trusted sourceresolver.ImageMetaResolver
	image   string
	// platform selects an index child for anonymous lookups made without a
	// requested platform, as BuildKit selects its default platform.
	platform *specs.Platform
}

func newLabelResolver(trusted sourceresolver.ImageMetaResolver, image string, configData []byte) *labelResolver {
	resolver := &labelResolver{trusted: trusted, image: image}
	var declared specs.Platform
	if err := json.Unmarshal(configData, &declared); err == nil && declared.OS != "" && declared.Architecture != "" {
		resolver.platform = &declared
	}
	return resolver
}

// trusts reports whether ref may be resolved with the caller's authority.
func (r *labelResolver) trusts(ref string) bool {
	return SameRepository(ref, r.image)
}

func (r *labelResolver) ResolveImageConfig(ctx context.Context, ref string, opt sourceresolver.Opt) (string, digest.Digest, []byte, error) {
	if r.trusts(ref) {
		return r.trusted.ResolveImageConfig(ctx, ref, opt)
	}
	platform := r.platform
	if opt.ImageOpt != nil && opt.ImageOpt.Platform != nil {
		platform = opt.ImageOpt.Platform
	}
	root, config, err := resolveAnonymousImageConfig(ctx, ref, platform)
	if err != nil {
		return "", "", nil, err
	}
	return ref, root, config, nil
}

// resolveSourceIndex lets resolveOriginIndex read an original index through
// the same authority rules as image configs.
func (r *labelResolver) resolveSourceIndex(ctx context.Context, ref string) (*ImageSource, error) {
	if r.trusts(ref) {
		return resolveOriginIndex(ctx, r.trusted, ref)
	}
	source, err := ResolveImageSourceAnonymously(ctx, ref)
	if err != nil {
		return nil, err
	}
	if source.Index == nil {
		return nil, errors.New("original index reference does not name an image index")
	}
	return source, nil
}

// ResolveImageSourceAnonymously resolves imageRef from its registry without
// credentials and without consulting a local image store.
func ResolveImageSourceAnonymously(ctx context.Context, imageRef string) (*ImageSource, error) {
	named, ref, err := parseAnonymousReference(imageRef)
	if err != nil {
		return nil, err
	}
	descriptor, err := anonymousDescriptor(ctx, ref)
	if err != nil {
		return nil, err
	}
	source, err := imageSourceFromRemoteDescriptor(named.String(), descriptor)
	if err != nil {
		return nil, err
	}
	source.Registry = true
	return source, nil
}

// ReadImageMetadataAnonymously returns the manifest annotations and config
// labels of the image manifest that the digest reference image names, read
// from its registry without credentials.
func ReadImageMetadataAnonymously(ctx context.Context, image string) (map[string]string, map[string]string, error) {
	_, ref, err := parseAnonymousReference(image)
	if err != nil {
		return nil, nil, err
	}
	if _, ok := ref.(name.Digest); !ok {
		return nil, nil, errors.New("image metadata reference must contain a digest")
	}
	descriptor, err := anonymousDescriptor(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	if !descriptor.MediaType.IsImage() {
		return nil, nil, errors.New("image metadata reference does not name an image manifest")
	}
	var manifest specs.Manifest
	if err := json.Unmarshal(descriptor.Manifest, &manifest); err != nil {
		return nil, nil, fmt.Errorf("parse image manifest: %w", err)
	}
	config, err := anonymousImageConfig(descriptor)
	if err != nil {
		return nil, nil, err
	}
	var cfg specs.Image
	if err := json.Unmarshal(config, &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse image config: %w", err)
	}
	return manifest.Annotations, cfg.Config.Labels, nil
}

// resolveAnonymousImageConfig returns the digest of the descriptor ref names,
// which is an index digest for an index as BuildKit returns it, with the
// config of the image manifest selected for platform.
func resolveAnonymousImageConfig(ctx context.Context, imageRef string, platform *specs.Platform) (digest.Digest, []byte, error) {
	_, ref, err := parseAnonymousReference(imageRef)
	if err != nil {
		return "", nil, err
	}
	image, err := anonymousDescriptor(ctx, ref)
	if err != nil {
		return "", nil, err
	}
	root := digest.Digest(image.Digest.String())
	if image.MediaType.IsIndex() {
		index, err := image.ImageIndex()
		if err != nil {
			return "", nil, ErrAnonymousLookup
		}
		manifest, err := index.IndexManifest()
		if err != nil {
			return "", nil, ErrAnonymousLookup
		}
		target := platforms.Normalize(platforms.DefaultSpec())
		if platform != nil {
			target = platforms.Normalize(*platform)
		}
		child, err := anonymousPlatformDescriptor(manifest, &target)
		if err != nil {
			return "", nil, err
		}
		if image, err = anonymousDescriptor(ctx, ref.Context().Digest(child.Digest.String())); err != nil {
			return "", nil, err
		}
	}
	if !image.MediaType.IsImage() {
		return "", nil, errors.New("reference does not name an image")
	}
	config, err := anonymousImageConfig(image)
	if err != nil {
		return "", nil, err
	}
	return root, config, nil
}

func anonymousImageConfig(descriptor *remote.Descriptor) ([]byte, error) {
	img, err := descriptor.Image()
	if err != nil {
		return nil, ErrAnonymousLookup
	}
	config, err := img.RawConfigFile()
	if err != nil {
		return nil, ErrAnonymousLookup
	}
	var manifest specs.Manifest
	if err := json.Unmarshal(descriptor.Manifest, &manifest); err != nil {
		return nil, fmt.Errorf("parse image manifest: %w", err)
	}
	if manifest.Config.Digest.Validate() != nil || manifest.Config.Digest.Algorithm().FromBytes(config) != manifest.Config.Digest {
		return nil, errors.New("image config does not match its manifest")
	}
	return config, nil
}

// anonymousPlatformDescriptor selects the one index child for target,
// comparing only the fields that select a root filesystem, as a requested
// platform may omit identity details such as a Windows os.version.
func anonymousPlatformDescriptor(manifest *v1.IndexManifest, target *specs.Platform) (*v1.Descriptor, error) {
	var match *v1.Descriptor
	for i := range manifest.Manifests {
		descriptor := &manifest.Manifests[i]
		if descriptor.Platform == nil || !descriptor.MediaType.IsImage() {
			continue
		}
		candidate := platforms.Normalize(imagePlatformSpec(descriptor.Platform))
		if candidate.OS != target.OS || candidate.Architecture != target.Architecture || candidate.Variant != target.Variant {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("image index contains multiple descriptors for platform %s", platforms.Format(*target))
		}
		match = descriptor
	}
	if match == nil {
		return nil, fmt.Errorf("image index contains no descriptor for platform %s", platforms.Format(*target))
	}
	return match, nil
}

func parseAnonymousReference(imageRef string) (reference.Named, name.Reference, error) {
	named, err := reference.ParseNormalizedNamed(imageRef)
	if err != nil {
		return nil, nil, fmt.Errorf("parse image reference: %w", err)
	}
	named = reference.TagNameOnly(named)
	ref, err := name.ParseReference(named.String())
	if err != nil {
		return nil, nil, fmt.Errorf("parse image reference: %w", err)
	}
	return named, ref, nil
}

// anonymousDescriptor reads the descriptor ref names from its registry without
// credentials, over connections to public addresses only, and checks it
// against its digest.
func anonymousDescriptor(ctx context.Context, ref name.Reference) (*remote.Descriptor, error) {
	descriptor, err := remote.Get(ref, remote.WithAuth(authn.Anonymous), remote.WithTransport(anonymousTransport()), remote.WithContext(ctx))
	if err != nil || descriptor.Digest.Algorithm == "" || descriptor.Digest.Hex == "" {
		return nil, ErrAnonymousLookup
	}
	if pinned, ok := ref.(name.Digest); ok && descriptor.Digest.String() != pinned.DigestStr() {
		return nil, errors.New("registry descriptor does not match immutable reference")
	}
	expected := digest.Digest(descriptor.Digest.String())
	if expected.Validate() != nil || !expected.Algorithm().Available() || expected.Algorithm().FromBytes(descriptor.Manifest) != expected {
		return nil, errors.New("registry descriptor does not match its digest")
	}
	return descriptor, nil
}

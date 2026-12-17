package patch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// indexMetadataReader reads a child image through its parent. Local reads of
// the parent go through local when it is not nil.
type indexMetadataReader func(ctx context.Context, local localSource, parent, image string, platform *specs.Platform) (map[string]string, map[string]string, error)

var readIndexChildMetadata indexMetadataReader = readImmutableImageMetadata

// Origins recorded in another repository than the image being patched are
// resolved and read without credentials and without the local image store.
var (
	resolveImageSourceAnonymously                         = buildkit.ResolveImageSourceAnonymously
	readIndexChildMetadataAnonymously indexMetadataReader = func(ctx context.Context, _ localSource, _, image string, _ *specs.Platform) (map[string]string, map[string]string, error) {
		return buildkit.ReadImageMetadataAnonymously(ctx, image)
	}
)

// A recorded parent claim must not contradict any child's recorded origin.
// This is a preflight: platform patchers may export before final index assembly.
// Missing child claims remain unverified and may still omit the output tuple.
func validateRecordedIndexChildren(ctx context.Context, source *multiPlatformSource) error {
	return validateRecordedIndexChildrenWithReader(ctx, source, readIndexChildMetadata)
}

func validateRecordedIndexChildrenWithReader(ctx context.Context, source *multiPlatformSource, read indexMetadataReader) error {
	for i := range source.Current.Index.Manifests {
		child := &source.Current.Index.Manifests[i]
		if child.Platform == nil || child.Platform.OS == "unknown" || child.Platform.Architecture == "unknown" {
			continue
		}
		expected, expectedErr := source.Base.PlatformDescriptor(child.Platform)
		check := func(values map[string]string) error {
			_, kind := values[types.AnnotationPatchOriginKind]
			_, name := values[types.AnnotationPatchOriginName]
			_, dgst := values[types.AnnotationPatchOriginDigest]
			if !kind && !name && !dgst {
				return nil
			}
			lineage := sourceLineageFromAnnotations(values)
			if expectedErr != nil || !lineage.Valid() || lineage.Kind != source.IndexLineage.Kind ||
				!sameOriginRepository(lineage.Name, source.IndexLineage.Name) || (lineage.Digest != expected.Digest && lineage.Digest != source.IndexLineage.Digest) {
				return fmt.Errorf("platform %s origin contradicts the recorded original index", buildkit.FormatPlatform(*child.Platform))
			}
			return nil
		}
		if err := check(child.Annotations); err != nil {
			return err
		}
		ref, err := platformSourceReference(source.Current, child.Platform)
		if err != nil {
			return err
		}
		manifest, labels, err := read(ctx, source.local, source.Current.Name, ref, child.Platform)
		if err != nil {
			return fmt.Errorf("inspect platform %s origin: %w", buildkit.FormatPlatform(*child.Platform), err)
		}
		labels = withoutClearedOriginLabels(labels)
		// A parent may legitimately identify an index or a selected child,
		// but the three surfaces of one image must agree on that identity.
		combined, err := buildkit.MergeImageSourceAnnotations(child.Annotations, manifest)
		if err != nil {
			return fmt.Errorf("platform %s origin surfaces disagree: %w", buildkit.FormatPlatform(*child.Platform), err)
		}
		if _, err := buildkit.MergeImageSourceAnnotations(combined, labels); err != nil {
			return fmt.Errorf("platform %s origin surfaces disagree: %w", buildkit.FormatPlatform(*child.Platform), err)
		}
		if err := check(manifest); err != nil {
			return err
		}
		if err := check(labels); err != nil {
			return err
		}
		// An exact original child needs no BaseImage label, but its recorded
		// metadata above must still agree. A different manifest cannot
		// satisfy a recorded index claim merely by having no origin labels.
		// Legacy patched children still have an unverified BaseImage locator.
		if labels["BaseImage"] == "" && (expectedErr != nil || child.Digest != expected.Digest) {
			return fmt.Errorf("platform %s unpatched manifest contradicts the recorded original index", buildkit.FormatPlatform(*child.Platform))
		}
	}
	return nil
}

// withoutClearedOriginLabels returns config labels without empty origin labels.
// A Dockerfile can clear an inherited label but not remove it, so an empty
// origin label counts as absent, as it does when the image itself is patched.
func withoutClearedOriginLabels(labels map[string]string) map[string]string {
	cleaned := make(map[string]string, len(labels))
	for key, value := range labels {
		switch key {
		case types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest:
			if value == "" {
				continue
			}
		}
		cleaned[key] = value
	}
	return cleaned
}

// Read only an immutable manifest/config pair. A daemon reconstruction may not
// reproduce the source manifest bytes; fallback is safe only at the same digest.
func readImmutableImageMetadata(ctx context.Context, shared localSource, parent, image string, _ *specs.Platform) (map[string]string, map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ref, err := name.NewDigest(image)
	if err != nil {
		return nil, nil, err
	}
	expected := digest.Digest(ref.DigestStr())
	inspect := func(img v1.Image) (map[string]string, map[string]string, error) {
		raw, err := img.RawManifest()
		if err != nil {
			return nil, nil, &indexLookupError{error: err}
		}
		if digest.FromBytes(raw) != expected {
			return nil, nil, fmt.Errorf("manifest does not match immutable reference %s", image)
		}
		var manifest specs.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return nil, nil, err
		}
		config, err := img.RawConfigFile()
		if err != nil {
			return nil, nil, &indexLookupError{error: err}
		}
		if digest.FromBytes(config) != manifest.Config.Digest {
			return nil, nil, fmt.Errorf("config does not match immutable manifest %s", image)
		}
		var cfg specs.Image
		if err := json.Unmarshal(config, &cfg); err != nil {
			return nil, nil, err
		}
		return manifest.Annotations, cfg.Config.Labels, nil
	}
	// Read the child's original blobs through the local parent. daemon.Image
	// reconstructs a Docker manifest and cannot prove the captured OCI identity.
	readLocal := buildkit.LocalImageMetadata
	if shared != nil {
		readLocal = shared.Metadata
	}
	local, config, err := readLocal(ctx, parent, expected)
	if err != nil {
		return nil, nil, err
	}
	if local != nil {
		if digest.FromBytes(local.Manifest) != expected {
			return nil, nil, fmt.Errorf("local manifest does not match immutable reference %s", image)
		}
		var manifest specs.Manifest
		if err := json.Unmarshal(local.Manifest, &manifest); err != nil {
			return nil, nil, err
		}
		if manifest.Config.Digest != digest.FromBytes(config) {
			return nil, nil, fmt.Errorf("local config does not match immutable manifest %s", image)
		}
		var cfg specs.Image
		if err := json.Unmarshal(config, &cfg); err != nil {
			return nil, nil, err
		}
		return manifest.Annotations, cfg.Config.Labels, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	img, err := remote.Image(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return nil, nil, &indexLookupError{error: err}
	}
	return inspect(img)
}

// Descriptor equality only proves unchanged content. Docker lists can lose
// index annotations, and legacy children retain their patch marker in config.
// Unavailable metadata leaves this optional common-origin claim unverified.
func unpatchedIndexChild(ctx context.Context, local localSource, source *buildkit.ImageSource, child *specs.Descriptor, read indexMetadataReader) bool {
	if read == nil {
		read = readIndexChildMetadata
	}
	ref, err := platformSourceReference(source, child.Platform)
	if err != nil {
		return false
	}
	manifest, labels, err := read(ctx, local, source.Name, ref, child.Platform)
	if err != nil {
		return false
	}
	for _, values := range []map[string]string{child.Annotations, manifest, labels} {
		for _, key := range []string{
			"BaseImage", types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest,
			copaAnnotationKeyPrefix + ".patched", copaAnnotationKeyPrefix + ".image.patched",
		} {
			if _, present := values[key]; present {
				return false
			}
		}
	}
	return true
}

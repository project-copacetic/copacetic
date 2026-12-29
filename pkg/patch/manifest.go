package patch

import (
	"context"
	"fmt"
	"maps"
	"os"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/docker/buildx/util/imagetools"
	"github.com/docker/cli/cli/config"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	"github.com/moby/buildkit/session/auth/authprovider"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"

	"github.com/project-copacetic/copacetic/pkg/types"
)

const (
	copaAnnotationKeyPrefix = "sh.copa"
)

// createMultiPlatformManifest assembles a multi-platform manifest list and pushes it
// via Buildx's imagetools helper (equivalent to
// `docker buildx imagetools create --tag … img@sha256:d1 img@sha256:d2 …`).
func createMultiPlatformManifest(
	ctx context.Context,
	imageName reference.NamedTagged,
	items []types.PatchResult,
	originalAnnotations map[string]string,
	indexLineage *types.SourceLineage,
) error {
	resolver := imagetools.New(imagetools.Opt{
		Auth: authprovider.LoadAuthConfig(config.LoadDefaultConfigFile(os.Stderr)),
	})

	indexAnnotations := multiPlatformIndexAnnotations(imageName, originalAnnotations, indexLineage, time.Now().UTC())
	annotations := make(map[exptypes.AnnotationKey]string, len(indexAnnotations))
	for key, value := range indexAnnotations {
		annotations[exptypes.AnnotationKey{Type: exptypes.AnnotationIndex, Key: key}] = value
	}

	// add manifest descriptor level annotations for each platform
	for _, it := range items {
		if it.PatchedDesc != nil && it.PatchedDesc.Platform != nil {
			// use annotations that are already preserved in PatchedDesc.Annotations
			// this works for both patched and pass-through platforms
			if len(it.PatchedDesc.Annotations) > 0 {
				// add each annotation as a manifest-descriptor annotation
				for k, v := range it.PatchedDesc.Annotations {
					ak := exptypes.AnnotationKey{
						Type:     exptypes.AnnotationManifestDescriptor,
						Platform: it.PatchedDesc.Platform,
						Key:      k,
					}
					// for patched platforms, update creation timestamp to reflect patching
					// for other platforms, preserve original timestamps
					if k == "org.opencontainers.image.created" && it.PatchedRef != it.OriginalRef {
						// this is a patched platform, update the timestamp
						annotations[ak] = time.Now().UTC().Format(time.RFC3339)
					} else {
						// this is a platform with preserved or non-timestamp annotation
						annotations[ak] = v
					}
				}
				log.Infof("Added %d manifest-descriptor annotations for platform %s", len(it.PatchedDesc.Annotations), fmt.Sprintf("%s/%s", it.PatchedDesc.Platform.OS, it.PatchedDesc.Platform.Architecture))
				for k, v := range it.PatchedDesc.Annotations {
					log.Debugf("Platform %s annotation: %s = %s", fmt.Sprintf("%s/%s", it.PatchedDesc.Platform.OS, it.PatchedDesc.Platform.Architecture), k, v)
				}
			}
		}
	}

	// Source references (repo@sha256:digest) – one per architecture.
	srcRefs := make([]*imagetools.Source, 0, len(items))
	for _, it := range items {
		if it.PatchedDesc == nil {
			return fmt.Errorf("patched descriptor is nil for %s", it.OriginalRef.String())
		}

		srcLoc, err := imagetools.ParseLocation(it.PatchedRef.String())
		if err != nil {
			return fmt.Errorf("invalid patched reference %s: %w", it.PatchedRef.String(), err)
		}
		srcRefs = append(srcRefs, &imagetools.Source{
			Ref:  srcLoc,
			Desc: *it.PatchedDesc,
		})
	}

	// Docker manifest lists cannot carry annotations, and Buildx rejects them.
	if len(annotations) > 0 && allDockerManifests(srcRefs) {
		log.Infof("Not adding annotations to %s: all platforms use Docker media types, and Docker manifest lists do not support annotations", imageName.String())
		annotations = nil
	}

	log.Infof("Creating manifest list with %d annotations and %d sources", len(annotations), len(srcRefs))
	for ak, v := range annotations {
		log.Debugf("Index annotation: %s = %s", ak.Key, v)
	}

	// Prefer an index so a single platform without annotations still gets one.
	idxBytes, desc, _, err := resolver.Combine(ctx, srcRefs, annotations, true, nil)
	if err != nil {
		return fmt.Errorf("failed to combine sources into manifest list: %w", err)
	}

	log.Infof("Successfully created manifest list, pushing to %s", imageName.String())
	target, err := imagetools.ParseLocation(imageName.String())
	if err != nil {
		return fmt.Errorf("invalid target reference %s: %w", imageName.String(), err)
	}

	// Preserved platforms still point at the source repository. Registries reject
	// an index whose child manifests are not present in the target repository
	// ("blob unknown"), so copy those children (with their blobs) first. Patched
	// platforms were already pushed to the target repository by BuildKit.
	if err := copyPreservedSources(ctx, resolver, srcRefs, target); err != nil {
		return err
	}

	err = resolver.Push(ctx, target, desc, idxBytes)
	if err != nil {
		return fmt.Errorf("failed to push multi-platform manifest list: %w", err)
	}

	log.Infof("Successfully pushed multi-platform manifest list to %s", imageName.String())
	return nil
}

// allDockerManifests reports whether every source uses a Docker media type, the
// case in which Buildx creates a Docker manifest list instead of an OCI index.
func allDockerManifests(srcs []*imagetools.Source) bool {
	for _, src := range srcs {
		if !strings.HasPrefix(src.Desc.MediaType, "application/vnd.docker.") {
			return false
		}
	}
	return true
}

// copyPreservedSources copies every source that lives outside the target
// repository into it, so the pushed index only references content the target
// registry already has.
func copyPreservedSources(ctx context.Context, resolver *imagetools.Resolver, srcs []*imagetools.Source, target *imagetools.Location) error {
	if !target.IsRegistry() {
		return nil
	}
	for _, src := range srcs {
		if !src.Ref.IsRegistry() || src.Ref.Named().Name() == target.Named().Name() {
			continue
		}
		log.Infof("Copying preserved platform %s to %s", src.Ref.String(), target.Named().Name())
		if err := resolver.Copy(ctx, src, target); err != nil {
			return fmt.Errorf("failed to copy preserved platform %s to %s: %w", src.Ref.String(), target.Named().Name(), err)
		}
	}
	return nil
}

func multiPlatformIndexAnnotations(
	imageName reference.NamedTagged,
	originalAnnotations map[string]string,
	indexLineage *types.SourceLineage,
	created time.Time,
) map[string]string {
	annotations := maps.Clone(originalAnnotations)
	if annotations == nil {
		annotations = make(map[string]string)
	}

	// Replace only Copa-owned origin metadata; preserve application base.*.
	annotations = withoutSourceLineageAnnotations(annotations)
	maps.Copy(annotations, sourceLineageAnnotations(indexLineage))

	now := created.UTC().Format(time.RFC3339)
	annotations[ispec.AnnotationCreated] = now
	annotations[copaAnnotationKeyPrefix+".patched"] = now
	if version, ok := annotations[ispec.AnnotationVersion]; ok {
		annotations[ispec.AnnotationVersion] = rewriteVersionAnnotation(version, imageName.Tag())
	}
	return annotations
}

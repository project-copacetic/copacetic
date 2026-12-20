package ocilayout

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	continuityfs "github.com/containerd/continuity/fs"
	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	annotationImageName      = "io.containerd.image.name"
	architectureARM64        = "arm64"
	dockerMediaTypeIndex     = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerMediaTypeManifest  = "application/vnd.docker.distribution.manifest.v2+json"
	dockerMediaTypeConfig    = "application/vnd.docker.container.image.v1+json"
	dockerMediaTypeLayer     = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	dockerMediaTypeLayerRaw  = "application/vnd.docker.image.rootfs.diff.tar"
	dockerMediaTypeForeign   = "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
	dockerMediaTypeForeignZs = "application/vnd.docker.image.rootfs.foreign.diff.tar.zstd"
	ociMediaTypeForeign      = "application/vnd.oci.image.layer.nondistributable.v1.tar"
	ociMediaTypeForeignGzip  = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
	ociMediaTypeForeignZstd  = "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
	unknownPlatformField     = "unknown"
	maxContextReadSize       = 32 * 1024
)

// Source is one validated, immutable image selected from an OCI Image Layout.
// Store is intentionally exposed only through methods that attach it to a
// BuildKit session; callers should use the metadata helpers for local reads.
type Source struct {
	Path       string
	StoreID    string
	Reference  reference.Named
	Descriptor ocispec.Descriptor

	store content.Store
}

// Open validates an OCI Image Layout, resolves the logical image selector, and
// opens its blobs as a client-side BuildKit content store.
func Open(ctx context.Context, inputPath, outputPath, selector string) (*Source, error) {
	input, err := canonicalExistingDirectory(inputPath)
	if err != nil {
		return nil, fmt.Errorf("invalid OCI layout input %q: %w", inputPath, err)
	}
	if outputPath != "" {
		output, err := canonicalTargetPath(outputPath)
		if err != nil {
			return nil, fmt.Errorf("resolve OCI layout output %q: %w", outputPath, err)
		}
		if PathsOverlap(input, output) {
			return nil, fmt.Errorf("OCI layout input %q and output %q must be distinct, non-overlapping directories", input, output)
		}
	}

	layoutData, err := readLayoutMetadata(ctx, input, ocispec.ImageLayoutFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ocispec.ImageLayoutFile, err)
	}
	var layout ocispec.ImageLayout
	if err := json.Unmarshal(layoutData, &layout); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ocispec.ImageLayoutFile, err)
	}
	if layout.Version != ocispec.ImageLayoutVersion {
		return nil, fmt.Errorf("unsupported OCI image layout version %q in %s (expected %q)", layout.Version, ocispec.ImageLayoutFile, ocispec.ImageLayoutVersion)
	}

	indexData, err := readLayoutMetadata(ctx, input, ocispec.ImageIndexFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ocispec.ImageIndexFile, err)
	}
	var index ocispec.Index
	if err := json.Unmarshal(indexData, &index); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ocispec.ImageIndexFile, err)
	}
	if index.SchemaVersion != 2 {
		return nil, fmt.Errorf("invalid %s schemaVersion %d (expected 2)", ocispec.ImageIndexFile, index.SchemaVersion)
	}
	if index.MediaType != "" && index.MediaType != ocispec.MediaTypeImageIndex {
		return nil, fmt.Errorf("invalid %s mediaType %q (expected %q)", ocispec.ImageIndexFile, index.MediaType, ocispec.MediaTypeImageIndex)
	}
	if len(index.Manifests) == 0 {
		return nil, fmt.Errorf("%s contains no image descriptors", ocispec.ImageIndexFile)
	}

	// A selector may be an image name, tag, digest, or absent. It is not
	// required to be a registry reference in order to identify local content.
	var named reference.Named
	if selector != "" {
		named, _ = reference.ParseNormalizedNamed(selector)
	}
	source := &Source{Path: input, store: newReadOnlyStore(input)}
	desc, child, err := source.selectDescriptor(ctx, index.Manifests, selector, named)
	if err != nil {
		return nil, err
	}
	// Validate every alias of the selected content, including aliases with a
	// different name or filtered media/artifact type. Selection must not hide
	// contradictory declarations by choosing the first descriptor. A platform
	// manifest selected inside an index is aliased by that index's entries.
	aliasScope := index.Manifests
	if child != nil {
		aliasScope = child.entries
	}
	aliases := descriptorsMatching(aliasScope, func(alias ocispec.Descriptor) bool { return alias.Digest == desc.Digest })
	compatible, err := requireUniqueSelection(aliases, "digest "+desc.Digest.String(), aliasScope)
	if err != nil {
		return nil, err
	}
	if desc.Platform == nil {
		desc.Platform = compatible.Platform
	}
	if !isImageManifest(desc.MediaType) && !isImageIndex(desc.MediaType) {
		return nil, fmt.Errorf("selected descriptor %s has unsupported image mediaType %q", desc.Digest, desc.MediaType)
	}

	pathSum := sha256.Sum256([]byte(input + "\x00" + desc.Digest.String()))
	source.StoreID = "copa-oci-" + hex.EncodeToString(pathSum[:8])
	source.Reference = sourceReference(index.Manifests, desc.Digest)
	if child != nil {
		source.Reference = child.reference()
	}
	source.Descriptor = desc
	if err := source.validateReachableImage(ctx, &desc); err != nil {
		return nil, fmt.Errorf("validate selected OCI image %s: %w", desc.Digest, err)
	}
	return source, nil
}

// ValidateWritePath keeps auxiliary outputs and work directories outside the
// immutable source, including paths reached through symlinks.
func (s *Source) ValidateWritePath(path string) error {
	if path == "" {
		return nil
	}
	target, err := canonicalTargetPath(path)
	if err != nil {
		return fmt.Errorf("resolve write path %q: %w", path, err)
	}
	if PathsOverlap(s.Path, target) {
		return fmt.Errorf("write path %q must not overlap OCI layout input %q", path, s.Path)
	}
	return nil
}

// ValidateNotInputFile rejects an existing write target that is the same file
// as a regular file in the input layout, such as a hard link to a blob or to
// index.json. Path containment cannot see hard links, and writing an existing
// file truncates the shared inode. The target's symlinks are followed.
func (s *Source) ValidateNotInputFile(path string) error {
	if path == "" {
		return nil
	}
	target, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat write path %q: %w", path, err)
	}
	if !target.Mode().IsRegular() {
		return nil
	}
	return filepath.WalkDir(s.Path, func(inputPath string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if os.SameFile(info, target) {
			return fmt.Errorf("write path %q is the same file as OCI layout input file %q; choose a new path", path, inputPath)
		}
		return nil
	})
}

// ValidateOutputWritePath keeps auxiliary writes outside an exported layout.
// Working directories inside it create the destination before atomic export;
// VEX files inside it could overwrite the completed graph. Ancestor work roots
// remain valid because they do not create the destination itself.
func ValidateOutputWritePath(outputPath, path string) error {
	if path == "" {
		return nil
	}
	output, err := canonicalTargetPath(outputPath)
	if err != nil {
		return fmt.Errorf("resolve OCI layout output %q: %w", outputPath, err)
	}
	target, err := canonicalTargetPath(path)
	if err != nil {
		return fmt.Errorf("resolve write path %q: %w", path, err)
	}
	if pathWithin(output, target) {
		return fmt.Errorf("write path %q must not be inside OCI layout output %q", path, outputPath)
	}
	return nil
}

// ValidateTempDir checks a shared temporary root without rejecting an ancestor
// of the source: exclusive temporary allocations alongside the input are safe.
func (s *Source) ValidateTempDir(path string) error {
	target, err := canonicalTargetPath(path)
	if err != nil {
		return fmt.Errorf("resolve temporary directory %q: %w", path, err)
	}
	if pathWithin(s.Path, target) {
		return fmt.Errorf("temporary directory %q must not be inside OCI layout input %q; set TMPDIR outside the input", path, s.Path)
	}
	return nil
}

func readLayoutMetadata(ctx context.Context, root, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(contextReader{ctx: ctx, reader: file})
}

func canonicalExistingDirectory(path string) (string, error) {
	// Resolve links before applying "..": link/.. names the link target's
	// parent, which lexical cleaning would replace with the link's parent.
	resolved, err := canonicalTargetPath(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path is not a directory")
	}
	return filepath.Clean(resolved), nil
}

// CanonicalNewPath resolves the parent of a path that a caller is about to
// create, following existing links before applying "..". The final component
// is kept as given, so the caller can still detect an existing link there.
// Staging files beside the result therefore lands where the kernel would
// create the path itself.
func CanonicalNewPath(path string) (string, error) {
	trimmed := strings.TrimRight(path, string(filepath.Separator))
	dir, base := filepath.Split(trimmed)
	if base == "" || base == "." || base == ".." {
		return "", fmt.Errorf("path %q must name a new file or directory", path)
	}
	if dir == "" {
		dir = "."
	}
	parent, err := canonicalTargetPath(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, base), nil
}

// ValidateOutputDirectory checks a directory that an OCI layout is to be
// written to. It must name a directory, not "." or "..", and must not resolve,
// following links, to the current directory or one of its parents, since an
// export writes its blobs, oci-layout and index.json there.
func ValidateOutputDirectory(path string) error {
	if _, err := CanonicalNewPath(path); err != nil {
		return fmt.Errorf("invalid OCI layout output directory: %w", err)
	}
	output, err := canonicalTargetPath(path)
	if err != nil {
		return fmt.Errorf("resolve OCI layout output directory %q: %w", path, err)
	}
	cwd, err := canonicalTargetPath(".")
	if err != nil {
		return fmt.Errorf("resolve current directory: %w", err)
	}
	if pathWithin(output, cwd) {
		return fmt.Errorf("invalid OCI layout output directory: %q is the current directory or one of its parents; choose a directory of its own", path)
	}
	return nil
}

// ReportFile resolves final symlinks as well as parents and verifies that
// a VEX or lifecycle report can be staged next to its destination.
func ReportFile(name, kind string) (string, error) {
	target, err := ResolveWritePath(name)
	if err != nil {
		return "", fmt.Errorf("resolve %s output %q: %w", kind, name, err)
	}
	info, err := os.Stat(target)
	switch {
	case os.IsNotExist(err):
		if _, err = os.Stat(filepath.Dir(target)); err != nil {
			return "", fmt.Errorf("%s output %q: parent directory: %w", kind, name, err)
		}
	case err != nil:
		return "", err
	case !info.Mode().IsRegular():
		return "", fmt.Errorf("%s output %q exists and is not a regular file", kind, name)
	}
	return target, nil
}

// ResolveWritePath returns the absolute path that a write to path reaches,
// following every link in it, including a final link whose target does not
// exist yet.
func ResolveWritePath(path string) (string, error) {
	return canonicalTargetPath(path)
}

func canonicalTargetPath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		// Do not clean before resolving links: link/.. follows the target's
		// parent, which can differ from the link's lexical parent.
		path = cwd + string(filepath.Separator) + path
	}
	// RootPath follows existing links even when their final target is missing.
	// The filesystem root bounds absolute links without changing their meaning.
	return continuityfs.RootPath(string(filepath.Separator), path)
}

// PathsOverlap reports whether two canonical paths are equal or either
// contains the other. Resolve both with ResolveWritePath before comparing.
func PathsOverlap(left, right string) bool {
	return pathWithin(left, right) || pathWithin(right, left)
}

// pathWithin reports whether target is root or a path below it. Both paths
// must already be canonical (see canonicalTargetPath). A lexical comparison
// alone misses aliases that name the same directory with different bytes:
// case or Unicode-normalization variants on case-insensitive filesystems such
// as the default macOS APFS volume, and bind mounts. So when root exists, the
// existing ancestors of target are also compared with root by file identity.
func pathWithin(root, target string) bool {
	if lexicallyWithin(root, target) {
		return true
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return false
	}
	if !rootInfo.IsDir() {
		info, err := os.Stat(target)
		return err == nil && os.SameFile(rootInfo, info)
	}
	for dir := filepath.Clean(target); ; {
		// Missing components cannot be root; keep walking to their parents.
		if info, err := os.Stat(dir); err == nil && os.SameFile(rootInfo, info) {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

func lexicallyWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

func (s *Source) selectDescriptor(ctx context.Context, descriptors []ocispec.Descriptor, rawSelector string, named reference.Named) (ocispec.Descriptor, *indexChild, error) {
	var candidates []ocispec.Descriptor
	for _, desc := range descriptors {
		if err := ctx.Err(); err != nil {
			return ocispec.Descriptor{}, nil, err
		}
		if isArtifactDescriptor(&desc) || (!isImageManifest(desc.MediaType) && !isImageIndex(desc.MediaType)) {
			continue
		}
		var body struct {
			ArtifactType string `json:"artifactType"`
			Config       struct {
				MediaType string `json:"mediaType"`
			} `json:"config"`
		}
		err := s.readJSONBlob(ctx, &desc, &body)
		if contextErr := ctx.Err(); contextErr != nil {
			return ocispec.Descriptor{}, nil, contextErr
		}
		// Only a verified body can establish an artifact. Keep unreadable or
		// corrupt descriptors as candidates so their validation remains scoped
		// to selection and cannot silently hide an ambiguous image. A manifest
		// whose config is not an image config is a pre-OCI 1.1 artifact.
		if err == nil && (body.ArtifactType != "" || (isImageManifest(desc.MediaType) &&
			body.Config.MediaType != "" && !isImageConfig(body.Config.MediaType))) {
			continue
		}
		candidates = append(candidates, desc)
	}
	if rawSelector == "" {
		unique := make(map[digest.Digest]bool)
		var images []ocispec.Descriptor
		for _, desc := range candidates {
			if !unique[desc.Digest] {
				unique[desc.Digest] = true
				images = append(images, desc)
			}
		}
		if len(images) == 1 {
			desc, err := requireUniqueSelection(candidates, "implicit image", candidates)
			return desc, nil, err
		}
		return ocispec.Descriptor{}, nil, fmt.Errorf("OCI layout contains %d top-level images; use --image to select one of: %s", len(images), availableDescriptors(images))
	}

	var selectedDigest digest.Digest
	if parsed, err := digest.Parse(rawSelector); err == nil {
		selectedDigest = parsed
	} else if digested, ok := named.(reference.Digested); ok {
		selectedDigest = digested.Digest()
	}
	if selectedDigest != "" {
		matches := descriptorsMatching(descriptors, func(desc ocispec.Descriptor) bool { return desc.Digest == selectedDigest })
		if len(matches) == 0 {
			child, err := s.selectIndexChild(ctx, candidates, selectedDigest)
			if err != nil {
				return ocispec.Descriptor{}, nil, err
			}
			if child != nil {
				desc, err := requireUniqueSelection(child.entries, "digest "+selectedDigest.String(), child.entries)
				return desc, child, err
			}
		}
		desc, err := requireUniqueSelection(matches, "digest "+selectedDigest.String(), candidates)
		return desc, nil, err
	}

	names := []string{rawSelector}
	if named != nil {
		names = append(names, named.String(), reference.FamiliarString(named))
	}
	var tag string
	if tagged, ok := named.(reference.Tagged); ok {
		tag = tagged.Tag()
	}
	matches := descriptorsMatching(candidates, func(desc ocispec.Descriptor) bool {
		imageName := desc.Annotations[annotationImageName]
		refName := desc.Annotations[ocispec.AnnotationRefName]
		// Count exact matches across both annotation keys, but do not let a
		// bare ref-name tag select a different explicitly named repository.
		if (imageName != "" && slices.Contains(names, imageName)) ||
			(refName != "" && slices.Contains(names, refName)) {
			return true
		}
		if tag == "" || refName != tag {
			return false
		}
		if imageName == "" {
			return true
		}
		imageRef, err := reference.ParseNormalizedNamed(imageName)
		return err == nil && named != nil && imageRef.Name() == named.Name()
	})
	if len(matches) > 0 {
		desc, err := requireUniqueSelection(matches, "selector "+rawSelector, candidates)
		return desc, nil, err
	}
	return ocispec.Descriptor{}, nil, fmt.Errorf("OCI layout selector %q is ambiguous or unavailable; choose one of: %s", rawSelector, availableDescriptors(candidates))
}

// indexChild is a platform manifest selected by digest from inside one or more
// top-level image indexes.
type indexChild struct {
	entries []ocispec.Descriptor // index entries listing the selected digest
	parents []ocispec.Descriptor // top-level descriptors of those indexes
}

// selectIndexChild finds a platform manifest by digest one level below the
// top-level image indexes, as a registry resolves a platform digest. Index
// bodies are digest-verified, and an unreadable index fails the selection
// instead of hiding a match. A listing index must have a valid header, and
// every entry with the selected digest is kept for alias validation, even one
// that is not itself selectable.
func (s *Source) selectIndexChild(ctx context.Context, candidates []ocispec.Descriptor, selected digest.Digest) (*indexChild, error) {
	var child indexChild
	selectable := false
	for _, parent := range candidates {
		if !isImageIndex(parent.MediaType) {
			continue
		}
		var index ocispec.Index
		if err := s.readJSONBlob(ctx, &parent, &index); err != nil {
			return nil, fmt.Errorf("read image index %s: %w", parent.Digest, err)
		}
		if index.ArtifactType != "" {
			continue
		}
		entries := descriptorsMatching(index.Manifests, func(entry ocispec.Descriptor) bool { return entry.Digest == selected })
		if len(entries) == 0 {
			continue
		}
		if index.MediaType != "" && index.MediaType != parent.MediaType {
			return nil, fmt.Errorf("image index %s has mediaType %q (expected %q)", parent.Digest, index.MediaType, parent.MediaType)
		}
		if index.SchemaVersion != 2 {
			return nil, fmt.Errorf("image index %s has schemaVersion %d (expected 2)", parent.Digest, index.SchemaVersion)
		}
		for i := range entries {
			if isImageManifest(entries[i].MediaType) && !isArtifactDescriptor(&entries[i]) {
				selectable = true
			}
		}
		child.entries = append(child.entries, entries...)
		child.parents = append(child.parents, parent)
	}
	if !selectable {
		return nil, nil
	}
	return &child, nil
}

// reference names the selected platform manifest after the index that lists
// it, without the index digest. Indexes with different digests give no name.
func (c *indexChild) reference() reference.Named {
	for _, parent := range c.parents {
		if parent.Digest != c.parents[0].Digest {
			return nil
		}
	}
	named := sourceReference(c.parents, c.parents[0].Digest)
	if _, digested := named.(reference.Digested); !digested {
		return named
	}
	trimmed := reference.TrimNamed(named)
	if tagged, ok := named.(reference.Tagged); ok {
		if withTag, err := reference.WithTag(trimmed, tagged.Tag()); err == nil {
			return withTag
		}
	}
	return trimmed
}

// sourceReference derives a portable name from producer metadata, independently
// of the selector. A bare ref-name tag supplies no repository identity.
func sourceReference(descriptors []ocispec.Descriptor, selected digest.Digest) reference.Named {
	var result reference.Named
	for _, desc := range descriptors {
		if desc.Digest != selected || isArtifactDescriptor(&desc) {
			continue
		}
		for _, key := range []string{annotationImageName, ocispec.AnnotationRefName} {
			for _, value := range strings.Split(desc.Annotations[key], ",") {
				value = strings.TrimSpace(value)
				if value == "" || (key == ocispec.AnnotationRefName && !strings.ContainsAny(value, "/:@")) {
					continue
				}
				named, err := reference.ParseNormalizedNamed(value)
				if err != nil {
					continue
				}
				if digested, ok := named.(reference.Digested); ok && digested.Digest() != selected {
					continue
				}
				if result != nil && result.String() != named.String() {
					return nil
				}
				result = named
			}
		}
	}
	return result
}

func descriptorsMatching(descriptors []ocispec.Descriptor, match func(ocispec.Descriptor) bool) []ocispec.Descriptor {
	var matches []ocispec.Descriptor
	for _, desc := range descriptors {
		if match(desc) {
			matches = append(matches, desc)
		}
	}
	return matches
}

func requireUniqueSelection(matches []ocispec.Descriptor, selector string, all []ocispec.Descriptor) (ocispec.Descriptor, error) {
	var declared *ocispec.Platform
	compatible := len(matches) > 0
	for _, desc := range matches {
		first := matches[0]
		if desc.Digest != first.Digest || desc.MediaType != first.MediaType ||
			desc.ArtifactType != first.ArtifactType || desc.Size != first.Size {
			compatible = false
		}
		if desc.Platform != nil {
			if declared != nil && !platformEqual(declared, desc.Platform) {
				compatible = false
			}
			declared = desc.Platform
		}
	}
	if compatible {
		// All declared platforms agree. Carry one through config validation
		// even when the first alias supplies only annotations.
		selected := matches[0]
		if selected.Platform == nil {
			selected.Platform = declared
		}
		return selected, nil
	}
	if len(matches) == 0 {
		return ocispec.Descriptor{}, fmt.Errorf("OCI layout contains no descriptor matching %s; available descriptors: %s", selector, availableDescriptors(all))
	}
	return ocispec.Descriptor{}, fmt.Errorf("OCI layout contains %d descriptors matching %s; available descriptors: %s", len(matches), selector, availableDescriptors(matches))
}

func availableDescriptors(descriptors []ocispec.Descriptor) string {
	available := make([]string, 0, len(descriptors))
	for _, desc := range descriptors {
		parts := []string{"digest=" + desc.Digest.String()}
		if name := desc.Annotations[annotationImageName]; name != "" {
			parts = append(parts, "name="+name)
		}
		if tag := desc.Annotations[ocispec.AnnotationRefName]; tag != "" {
			parts = append(parts, "tag="+tag)
		}
		available = append(available, strings.Join(parts, ","))
	}
	sort.Strings(available)
	return strings.Join(available, "; ")
}

func isImageIndex(mediaType string) bool {
	return mediaType == ocispec.MediaTypeImageIndex || mediaType == dockerMediaTypeIndex
}

func isImageManifest(mediaType string) bool {
	return mediaType == ocispec.MediaTypeImageManifest || mediaType == dockerMediaTypeManifest
}

func isImageConfig(mediaType string) bool {
	return mediaType == ocispec.MediaTypeImageConfig || mediaType == dockerMediaTypeConfig
}

// OCI descriptors may use artifactType to repeat a runnable image's config
// media type. The referenced manifest must still pass full image validation.
func isArtifactDescriptor(desc *ocispec.Descriptor) bool {
	return desc.ArtifactType != "" && (!isImageManifest(desc.MediaType) || !isImageConfig(desc.ArtifactType))
}

func isImageLayer(mediaType string) bool {
	switch mediaType {
	case ocispec.MediaTypeImageLayer,
		ocispec.MediaTypeImageLayerGzip,
		ocispec.MediaTypeImageLayerZstd,
		ociMediaTypeForeign,
		ociMediaTypeForeignGzip,
		ociMediaTypeForeignZstd,
		dockerMediaTypeLayer,
		dockerMediaTypeLayerRaw,
		dockerMediaTypeForeign,
		dockerMediaTypeForeignZs:
		return true
	default:
		return false
	}
}

func (s *Source) validateReachableImage(ctx context.Context, desc *ocispec.Descriptor) error {
	if isArtifactDescriptor(desc) {
		return fmt.Errorf("descriptor %s is an unsupported artifact of type %q", desc.Digest, desc.ArtifactType)
	}
	switch {
	case isImageIndex(desc.MediaType):
		var index ocispec.Index
		if err := s.readJSONBlob(ctx, desc, &index); err != nil {
			return fmt.Errorf("read image index: %w", err)
		}
		if index.MediaType != "" && index.MediaType != desc.MediaType {
			return fmt.Errorf("image index %s has mediaType %q (expected %q)", desc.Digest, index.MediaType, desc.MediaType)
		}
		if index.SchemaVersion != 2 {
			return fmt.Errorf("image index %s has schemaVersion %d (expected 2)", desc.Digest, index.SchemaVersion)
		}
		if index.ArtifactType != "" {
			return fmt.Errorf("image index %s is an unsupported artifact of type %q", desc.Digest, index.ArtifactType)
		}
		for _, child := range index.Manifests {
			if isArtifactDescriptor(&child) {
				continue
			}
			if isImageIndex(child.MediaType) {
				var nested ocispec.Index
				if err := s.readJSONBlob(ctx, &child, &nested); err != nil {
					return err
				}
				if nested.ArtifactType != "" {
					continue
				}
				return fmt.Errorf("nested child image index %s (%s) is not supported; select a top-level index containing platform manifests", child.Digest, child.MediaType)
			}
			platform, err := s.imagePlatform(ctx, &child)
			if err != nil {
				return err
			}
			if platform == nil {
				continue
			}
			if err := s.validateReachableImage(ctx, &child); err != nil {
				return fmt.Errorf("descriptor %s: %w", child.Digest, err)
			}
		}
		return nil
	case isImageManifest(desc.MediaType):
		var manifest ocispec.Manifest
		if err := s.readJSONBlob(ctx, desc, &manifest); err != nil {
			return fmt.Errorf("read image manifest: %w", err)
		}
		if manifest.MediaType != "" && manifest.MediaType != desc.MediaType {
			return fmt.Errorf("image manifest %s has mediaType %q (expected %q)", desc.Digest, manifest.MediaType, desc.MediaType)
		}
		if manifest.SchemaVersion != 2 {
			return fmt.Errorf("image manifest %s has schemaVersion %d (expected 2)", desc.Digest, manifest.SchemaVersion)
		}
		if manifest.ArtifactType != "" {
			return fmt.Errorf("image manifest %s is an unsupported artifact of type %q", desc.Digest, manifest.ArtifactType)
		}
		if desc.ArtifactType != "" && desc.ArtifactType != manifest.Config.MediaType {
			return fmt.Errorf("image descriptor %s artifactType %q conflicts with config mediaType %q", desc.Digest, desc.ArtifactType, manifest.Config.MediaType)
		}
		if !isImageConfig(manifest.Config.MediaType) {
			return fmt.Errorf("image manifest %s has unsupported config mediaType %q", desc.Digest, manifest.Config.MediaType)
		}
		var image ocispec.Image
		if err := s.readJSONBlob(ctx, &manifest.Config, &image); err != nil {
			return fmt.Errorf("config %s: %w", manifest.Config.Digest, err)
		}
		actual := platforms.Normalize(image.Platform)
		if actual.OS == "" || actual.Architecture == "" {
			return fmt.Errorf("image config %s does not declare os and architecture", manifest.Config.Digest)
		}
		if desc.Platform != nil {
			declared := platforms.Normalize(*desc.Platform)
			if !platformEqual(&declared, &actual) {
				return fmt.Errorf("descriptor %s platform %+v conflicts with image config platform %+v", desc.Digest, declared, actual)
			}
		}
		for i := range manifest.Layers {
			layer := &manifest.Layers[i]
			if !isImageLayer(layer.MediaType) {
				return fmt.Errorf("image manifest %s has unsupported layer mediaType %q", desc.Digest, layer.MediaType)
			}
			if err := s.validateBlob(ctx, layer); err != nil {
				return fmt.Errorf("layer %s: %w", layer.Digest, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported image mediaType %q", desc.MediaType)
	}
}

// imagePlatform applies identical artifact filtering in validation, discovery,
// and lookup. Missing platform metadata is resolved from the image config,
// without changing the descriptor that will be copied for a preserved image.
func (s *Source) imagePlatform(ctx context.Context, desc *ocispec.Descriptor) (*ocispec.Platform, error) {
	if !isImageManifest(desc.MediaType) || isArtifactDescriptor(desc) {
		return nil, nil
	}
	platform := desc.Platform
	if platform != nil {
		if platform.OS == unknownPlatformField || platform.Architecture == unknownPlatformField {
			return nil, nil
		}
		// The image spec requires both fields when platform is present. Treating
		// a partial platform as unknown would drop the image from the output.
		if platform.OS == "" || platform.Architecture == "" {
			return nil, fmt.Errorf("descriptor %s platform %+v must declare both os and architecture", desc.Digest, *platform)
		}
	}
	manifest, err := s.selectedManifest(ctx, desc)
	if err != nil {
		return nil, err
	}
	if manifest.ArtifactType != "" {
		return nil, nil
	}
	if platform == nil {
		// Without a declared platform, only an image config can supply one. A
		// manifest with another config type is an artifact in the pre-OCI 1.1
		// style and is skipped, as it was before platform inference.
		if !isImageConfig(manifest.Config.MediaType) {
			return nil, nil
		}
		resolved, err := s.configPlatform(ctx, &manifest.Config)
		if err != nil {
			return nil, err
		}
		if resolved.OS == unknownPlatformField || resolved.Architecture == unknownPlatformField {
			return nil, nil
		}
		platform = &resolved
	}
	return platform, nil
}

// contextReader checks cancellation around each bounded copy read, including
// the final read, because the filesystem content store does not enforce it.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > maxContextReadSize {
		p = p[:maxContextReadSize]
	}
	n, err := r.reader.Read(p)
	if contextErr := r.ctx.Err(); contextErr != nil {
		return n, contextErr
	}
	return n, err
}

func (s *Source) validateBlob(ctx context.Context, desc *ocispec.Descriptor) error {
	ra, err := s.openBlob(ctx, desc)
	if err != nil {
		return err
	}
	defer ra.Close()
	return copyVerifiedBlob(ctx, io.Discard, ra, desc)
}

// openBlob checks a descriptor and opens its blob. Callers verify the bytes
// they read from this reader with copyVerifiedBlob rather than opening the blob
// again: a second open can return different content if the input changes.
func (s *Source) openBlob(ctx context.Context, desc *ocispec.Descriptor) (content.ReaderAt, error) {
	if err := desc.Digest.Validate(); err != nil {
		return nil, fmt.Errorf("invalid digest %q: %w", desc.Digest, err)
	}
	if desc.Size < 0 {
		return nil, fmt.Errorf("invalid negative size %d", desc.Size)
	}
	if err := s.validateBlobPath(desc.Digest); err != nil {
		return nil, err
	}
	ra, err := s.store.ReaderAt(ctx, *desc)
	if err != nil {
		return nil, fmt.Errorf("open blob: %w", err)
	}
	if ra.Size() != desc.Size {
		ra.Close()
		return nil, fmt.Errorf("size mismatch: descriptor declares %d bytes, blob contains %d", desc.Size, ra.Size())
	}
	return ra, nil
}

// copyVerifiedBlob copies at most desc.Size bytes of the blob to w and checks
// their digest, which also rejects a short read. The bytes written to w are the
// bytes that were verified, so w must not be used unless this returns nil.
func copyVerifiedBlob(ctx context.Context, w io.Writer, ra content.ReaderAt, desc *ocispec.Descriptor) error {
	verifier := desc.Digest.Verifier()
	if _, err := io.Copy(io.MultiWriter(w, verifier), io.LimitReader(contextReader{ctx: ctx, reader: content.NewReader(ra)}, desc.Size)); err != nil {
		return fmt.Errorf("read blob: %w", err)
	}
	if !verifier.Verified() {
		return fmt.Errorf("digest mismatch: blob content does not match %s", desc.Digest)
	}
	return nil
}

func (s *Source) validateBlobPath(dgst digest.Digest) error {
	_, err := resolveLayoutBlob(s.Path, dgst)
	return err
}

func (s *Source) readJSONBlob(ctx context.Context, desc *ocispec.Descriptor, target any) error {
	ra, err := s.openBlob(ctx, desc)
	if err != nil {
		return err
	}
	defer ra.Close()
	var data bytes.Buffer
	if err := copyVerifiedBlob(ctx, &data, ra, desc); err != nil {
		return err
	}
	if err := json.Unmarshal(data.Bytes(), target); err != nil {
		return fmt.Errorf("parse %s: %w", desc.Digest, err)
	}
	return nil
}

// ResolveReference returns the store-local address consumed by BuildKit's OCI
// resolver. The store identifier is a transport locator, never an image name or
// provenance claim; the verified descriptor digest identifies the content.
// The path component is required by BuildKit's containerd reference parser.
func (s *Source) ResolveReference() (string, error) {
	if err := s.Descriptor.Digest.Validate(); err != nil {
		return "", fmt.Errorf("invalid selected OCI digest: %w", err)
	}
	return s.StoreID + "/image@" + s.Descriptor.Digest.String(), nil
}

// ResolveImageConfig resolves an image config through the client-side OCI
// store, including platform selection for a selected image index.
func (s *Source) ResolveImageConfig(ctx context.Context, gateway interface {
	ResolveImageConfig(context.Context, string, sourceresolver.Opt) (string, digest.Digest, []byte, error)
}, platform *ocispec.Platform,
) ([]byte, error) {
	ref, err := s.platformReference(ctx, platform)
	if err != nil {
		return nil, err
	}
	_, _, config, err := gateway.ResolveImageConfig(ctx, ref, sourceresolver.Opt{
		OCILayoutOpt: &sourceresolver.ResolveOCILayoutOpt{
			Platform: platform,
			Store: sourceresolver.ResolveImageConfigOptStore{
				StoreID: s.StoreID,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("resolve OCI layout image config for %s: %w", ref, err)
	}
	return config, nil
}

// State returns an LLB source state bound to this client-side OCI store.
func (s *Source) State(ctx context.Context, platform *ocispec.Platform, config []byte) (llb.State, error) {
	ref, err := s.platformReference(ctx, platform)
	if err != nil {
		return llb.State{}, err
	}
	opts := []llb.OCILayoutOption{llb.OCIStore("", s.StoreID)}
	if platform != nil {
		opts = append(opts, llb.Platform(*platform))
	}
	return llb.OCILayout(ref, opts...).WithImageConfig(config)
}

// Bind BuildKit to the exact manifest selected locally. BuildKit's platform
// compatibility matcher must not reinterpret a fully resolved OCI identity.
func (s *Source) platformReference(ctx context.Context, platform *ocispec.Platform) (string, error) {
	desc, err := s.PlatformDescriptor(ctx, platform)
	if err != nil {
		return "", err
	}
	return s.StoreID + "/image@" + desc.Digest.String(), nil
}

// AddToSolveOpt exposes the layout content store through the BuildKit session.
// This is what allows a remote BuildKit daemon to consume a client-local path.
func (s *Source) AddToSolveOpt(opt *client.SolveOpt) {
	if s == nil || opt == nil {
		return
	}
	if opt.OCIStores == nil {
		opt.OCIStores = make(map[string]content.Store)
	}
	opt.OCIStores[s.StoreID] = s.store
}

// Platforms discovers patchable platforms without any daemon or registry
// lookup. Non-image and unknown/unknown index entries are ignored.
func (s *Source) Platforms(ctx context.Context) ([]ocispec.Platform, error) {
	if isImageIndex(s.Descriptor.MediaType) {
		index, err := s.selectedIndex(ctx)
		if err != nil {
			return nil, err
		}
		var found []ocispec.Platform
		for _, desc := range index.Manifests {
			resolved, err := s.imagePlatform(ctx, &desc)
			if err != nil {
				return nil, err
			}
			if resolved == nil {
				continue
			}
			platform := platforms.Normalize(*resolved)
			if platform.Architecture == architectureARM64 && platform.Variant == "v8" {
				platform.Variant = ""
			}
			for i := range found {
				if platformEqual(&found[i], &platform) {
					return nil, fmt.Errorf("selected OCI image index contains multiple descriptors for platform %+v", platform)
				}
			}
			found = append(found, platform)
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("selected OCI image index %s contains no patchable platform manifests", s.Descriptor.Digest)
		}
		return found, nil
	}

	manifest, err := s.selectedManifest(ctx, &s.Descriptor)
	if err != nil {
		return nil, err
	}
	platform, err := s.configPlatform(ctx, &manifest.Config)
	if err != nil {
		return nil, err
	}
	return []ocispec.Platform{platform}, nil
}

func (s *Source) configPlatform(ctx context.Context, config *ocispec.Descriptor) (ocispec.Platform, error) {
	var image ocispec.Image
	if err := s.readJSONBlob(ctx, config, &image); err != nil {
		return ocispec.Platform{}, fmt.Errorf("read image config platform: %w", err)
	}
	platform := platforms.Normalize(image.Platform)
	if platform.OS == "" || platform.Architecture == "" {
		return ocispec.Platform{}, fmt.Errorf("selected image config %s does not declare os and architecture", config.Digest)
	}
	if platform.Architecture == architectureARM64 && platform.Variant == "v8" {
		platform.Variant = ""
	}
	return platform, nil
}

func (s *Source) selectedIndex(ctx context.Context) (*ocispec.Index, error) {
	if !isImageIndex(s.Descriptor.MediaType) {
		return nil, fmt.Errorf("selected OCI descriptor %s is not an image index", s.Descriptor.Digest)
	}
	var index ocispec.Index
	if err := s.readJSONBlob(ctx, &s.Descriptor, &index); err != nil {
		return nil, err
	}
	return &index, nil
}

// Manifests returns every descriptor the selected image index lists,
// including artifacts and other entries that Open and PlatformDescriptor skip
// without reading.
func (s *Source) Manifests(ctx context.Context) ([]ocispec.Descriptor, error) {
	index, err := s.selectedIndex(ctx)
	if err != nil {
		return nil, err
	}
	return index.Manifests, nil
}

func (s *Source) selectedManifest(ctx context.Context, desc *ocispec.Descriptor) (*ocispec.Manifest, error) {
	if !isImageManifest(desc.MediaType) {
		return nil, fmt.Errorf("descriptor %s is not an image manifest", desc.Digest)
	}
	var manifest ocispec.Manifest
	if err := s.readJSONBlob(ctx, desc, &manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// PlatformDescriptor returns the exact selected manifest descriptor for a
// platform, preserving its digest, media type, size, annotations, and platform.
// For index children, inferred platforms are used only for matching; the
// returned descriptor retains an omitted platform field unchanged.
func (s *Source) PlatformDescriptor(ctx context.Context, target *ocispec.Platform) (*ocispec.Descriptor, error) {
	if !isImageIndex(s.Descriptor.MediaType) {
		found, err := s.Platforms(ctx)
		if err != nil {
			return nil, err
		}
		actual := found[0]
		if target != nil && !platformEqual(&actual, target) {
			return nil, fmt.Errorf("selected OCI image platform %+v does not match requested platform %+v", actual, *target)
		}
		desc := s.Descriptor
		if desc.Platform != nil && !platformEqual(desc.Platform, &actual) {
			return nil, fmt.Errorf("selected OCI descriptor platform does not match its image config platform %+v", actual)
		}
		desc.Platform = &actual
		return &desc, nil
	}
	if target == nil {
		return nil, fmt.Errorf("a target platform is required for an OCI image index")
	}
	index, err := s.selectedIndex(ctx)
	if err != nil {
		return nil, err
	}
	var match *ocispec.Descriptor
	for i := range index.Manifests {
		desc := &index.Manifests[i]
		platform, err := s.imagePlatform(ctx, desc)
		if err != nil {
			return nil, err
		}
		if platform == nil {
			continue
		}
		if platformEqual(platform, target) {
			if match != nil {
				return nil, fmt.Errorf("selected OCI image index contains multiple descriptors for platform %s", platforms.Format(*target))
			}
			copy := *desc
			match = &copy
		}
	}
	if match == nil {
		return nil, fmt.Errorf("selected OCI image index contains no descriptor for platform %s", platforms.Format(*target))
	}
	return match, nil
}

func platformEqual(leftPlatform, rightPlatform *ocispec.Platform) bool {
	left := platforms.Normalize(*leftPlatform)
	right := platforms.Normalize(*rightPlatform)
	if left.Architecture == architectureARM64 && left.Variant == "v8" {
		left.Variant = ""
	}
	if right.Architecture == architectureARM64 && right.Variant == "v8" {
		right.Variant = ""
	}
	return left.OS == right.OS && left.Architecture == right.Architecture && left.Variant == right.Variant &&
		left.OSVersion == right.OSVersion && slices.Equal(left.OSFeatures, right.OSFeatures)
}

// PlatformConfigDigest identifies the image configuration even if BuildKit
// is unavailable to inspect the filesystem of an otherwise empty report.
func (s *Source) PlatformConfigDigest(ctx context.Context, target *ocispec.Platform) (digest.Digest, error) {
	desc, err := s.PlatformDescriptor(ctx, target)
	if err != nil {
		return "", err
	}
	manifest, err := s.selectedManifest(ctx, desc)
	if err != nil {
		return "", err
	}
	return manifest.Config.Digest, nil
}

// PlatformAnnotations returns only manifest-body annotations for the selected
// platform. Descriptor annotations remain on PlatformDescriptor.
func (s *Source) PlatformAnnotations(ctx context.Context, target *ocispec.Platform) (map[string]string, error) {
	desc, err := s.PlatformDescriptor(ctx, target)
	if err != nil {
		return nil, err
	}
	manifest, err := s.selectedManifest(ctx, desc)
	if err != nil {
		return nil, err
	}
	return maps.Clone(manifest.Annotations), nil
}

// IndexAnnotations returns annotations from the selected image-index body.
func (s *Source) IndexAnnotations(ctx context.Context) (map[string]string, error) {
	if !isImageIndex(s.Descriptor.MediaType) {
		return nil, nil
	}
	index, err := s.selectedIndex(ctx)
	if err != nil {
		return nil, err
	}
	return maps.Clone(index.Annotations), nil
}

// CopyPlatform copies one platform manifest and its config/layers byte-for-byte
// into an output layout and returns the unchanged manifest descriptor.
func (s *Source) CopyPlatform(ctx context.Context, outputDir string, target *ocispec.Platform, copied map[string]bool) (*ocispec.Descriptor, error) {
	desc, err := s.PlatformDescriptor(ctx, target)
	if err != nil {
		return nil, err
	}
	manifest, err := s.selectedManifest(ctx, desc)
	if err != nil {
		return nil, err
	}
	for _, blob := range append([]ocispec.Descriptor{*desc, manifest.Config}, manifest.Layers...) {
		if err := s.copyBlob(ctx, outputDir, &blob, copied); err != nil {
			return nil, err
		}
	}
	return desc, nil
}

func (s *Source) copyBlob(ctx context.Context, outputDir string, desc *ocispec.Descriptor, copied map[string]bool) error {
	rel := filepath.Join(desc.Digest.Algorithm().String(), desc.Digest.Encoded())
	if copied[rel] {
		return nil
	}
	ra, err := s.openBlob(ctx, desc)
	if err != nil {
		return fmt.Errorf("copy blob %s: %w", desc.Digest, err)
	}
	defer ra.Close()
	destination := filepath.Join(outputDir, "blobs", rel)
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(destination), ".copa-blob-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	// Verify the bytes as they are copied. Validating one open and copying
	// another could copy content that does not match the digest.
	if err := copyVerifiedBlob(ctx, temp, ra, desc); err != nil {
		temp.Close()
		return fmt.Errorf("copy blob %s: %w", desc.Digest, err)
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tempName, destination); err != nil {
		return err
	}
	copied[rel] = true
	return nil
}

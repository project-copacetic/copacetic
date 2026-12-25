package patch

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/docker/cli/cli/config"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/auth/authprovider"
	sourcepolicy "github.com/moby/buildkit/sourcepolicy/pb"
)

const (
	attrValueTrue = "true"

	// DefaultLocalExportCompression is the BuildKit compression used for newly
	// created patch layers when loading patched images locally.
	DefaultLocalExportCompression = "uncompressed"
)

// BuildConfig holds configuration for building and exporting images.
type BuildConfig struct {
	SolveOpt        client.SolveOpt
	ShouldExportOCI bool
	PipeWriter      io.WriteCloser
}

func authenticatedSolveOpt() client.SolveOpt {
	dockerConfig := config.LoadDefaultConfigFile(os.Stderr)
	authConfig := authprovider.DockerAuthProviderConfig{AuthConfigProvider: authprovider.LoadAuthConfig(dockerConfig)}
	return client.SolveOpt{
		Frontend: "",
		Session:  []session.Attachable{authprovider.NewDockerAuthProvider(authConfig)},
	}
}

// createBuildConfig creates the build configuration for patching.
// originalAnnotations is the set of manifest-level annotations captured from the
// source image before patching; they are forwarded to the BuildKit exporter via
// `annotation.<key>` attrs so that single-platform pushes (and Docker-format
// loads) preserve metadata such as org.opencontainers.image.{source,revision,
// version,title}. Without this, the exporter would write a manifest carrying
// only Copa's own annotations and silently drop everything else. patchedTag is
// the final tag of the patched image, used to rewrite
// org.opencontainers.image.version so the patched manifest does not advertise
// the unpatched version (matches the index-level rewrite in
// pkg/patch/manifest.go).
//
// Note: BuildKit's Docker exporter (--load and Docker schema 2 push) uses a
// format that does not standardize `annotations`; consumers may discard them
// even when an exporter includes them. Portable manifest annotations are
// guaranteed only on OCI exports, including the existing
// sh.copa.image.patched annotation.
func createBuildConfig(
	patchedImageName string,
	shouldExportOCI bool,
	push bool,
	pipeW io.WriteCloser,
	originalAnnotations map[string]string,
	patchedTag string,
	compression string,
	forceCompression bool,
) (*BuildConfig, error) {
	// create solve options based on whether we're pushing to registry or loading to docker
	solveOpt := authenticatedSolveOpt()

	// determine which attributes to set for the export
	attrs := map[string]string{
		"name": patchedImageName,
	}
	// Forward original manifest annotations into the exporter so the pushed/
	// loaded manifest preserves them. Copa's own annotations below always win
	// when their keys collide because we set them last.
	for k, v := range withoutSourceLineageAnnotations(originalAnnotations) {
		attrs["annotation."+k] = v
	}
	// Copa-specific annotations: bump the OCI created time and stamp our patched marker.
	now := time.Now().UTC().Format(time.RFC3339)
	attrs["annotation.org.opencontainers.image.created"] = now
	attrs["annotation."+copaAnnotationKeyPrefix+".image.patched"] = now
	// Rewrite org.opencontainers.image.version to reflect the patched tag so the
	// patched manifest does not advertise the unpatched version. Mirrors the
	// index-level rewrite in createMultiPlatformManifest.
	if origVersion, ok := originalAnnotations["org.opencontainers.image.version"]; ok && patchedTag != "" {
		attrs["annotation.org.opencontainers.image.version"] = rewriteVersionAnnotation(origVersion, patchedTag)
	}
	if shouldExportOCI {
		attrs["oci-mediatypes"] = attrValueTrue
	}

	if push {
		attrs["push"] = attrValueTrue
		solveOpt.Exports = []client.ExportEntry{
			{
				Type:  client.ExporterImage,
				Attrs: attrs,
			},
		}
	} else {
		// Local export compresses newly created patch layers with the selected
		// compression (default: uncompressed). Uncompressed keeps
		// diff_id == blob digest for the patch layer, which is what local
		// scanners such as Trivy expect. Without force-compression, BuildKit
		// applies the selected compression only to Copa's new patch layer and
		// passes existing base layers through in their original compression;
		// force-compression re-encodes every layer to the selected compression.
		if compression == "" {
			compression = DefaultLocalExportCompression
		}
		attrs["compression"] = compression
		if forceCompression {
			attrs["force-compression"] = attrValueTrue
		}

		solveOpt.Exports = []client.ExportEntry{
			{
				Type:  client.ExporterDocker,
				Attrs: attrs,
				Output: func(_ map[string]string) (io.WriteCloser, error) {
					return pipeW, nil
				},
			},
		}
	}

	// Set source policy
	sourcePolicy, err := readSourcePolicy()
	if err != nil {
		return nil, err
	}
	solveOpt.SourcePolicy = sourcePolicy

	if err := validateSourcePolicy(solveOpt.SourcePolicy); err != nil {
		return nil, err
	}

	return &BuildConfig{
		SolveOpt:        solveOpt,
		ShouldExportOCI: shouldExportOCI,
		PipeWriter:      pipeW,
	}, nil
}

// rewriteVersionAnnotation returns the value to write for
// org.opencontainers.image.version on a patched image. If the patched tag
// already contains the original version (e.g. "1.0.0" patched to
// "1.0.0-patched"), the full patched tag is used as the new version. Otherwise
// the patched tag is appended as a suffix (e.g. "1.0.0" + "patched"
// -> "1.0.0-patched") so the patched manifest does not advertise the
// unpatched version.
func rewriteVersionAnnotation(originalVersion, patchedTag string) string {
	if originalVersion == "" || patchedTag == "" {
		return originalVersion
	}
	if tagContainsVersionComponent(patchedTag, originalVersion) {
		return patchedTag
	}
	return originalVersion + "-" + patchedTag
}

func tagContainsVersionComponent(tag, version string) bool {
	for searchFrom := 0; searchFrom <= len(tag)-len(version); {
		relative := strings.Index(tag[searchFrom:], version)
		if relative < 0 {
			return false
		}
		start := searchFrom + relative
		end := start + len(version)
		beforeBoundary := start == 0 || isVersionTagSeparator(tag[start-1])
		if !beforeBoundary && (tag[start-1] == 'v' || tag[start-1] == 'V') {
			versionPrefix := start - 1
			beforeBoundary = versionPrefix == 0 || isVersionTagSeparator(tag[versionPrefix-1])
		}
		afterBoundary := end == len(tag) || isVersionTagSeparator(tag[end])
		if beforeBoundary && afterBoundary {
			return true
		}
		searchFrom = start + 1
	}
	return false
}

func isVersionTagSeparator(character byte) bool {
	return character == '-' || character == '_' || character == '.' || character == '+'
}

const sourcePolicyRedHat = "RedHat"

// validateSourcePolicy validates that the source policy doesn't contain unsupported distributions.
func validateSourcePolicy(sourcePolicy *sourcepolicy.Policy) error {
	for _, rule := range sourcePolicy.GetRules() {
		if rule == nil || rule.Updates == nil {
			continue
		}
		distro := sourcePolicyDistro(rule.Updates.Identifier)
		// Mirroring an image of the same distribution replaces nothing.
		if distro == "" || distro == selectorDistro(rule.GetSelector()) {
			continue
		}
		repos := distro
		if distro == sourcePolicyRedHat {
			repos = "RHEL"
		}
		return fmt.Errorf("%s is not supported via source policies due to BusyBox not being in the %s repos\n"+
			"Please use a different RPM-based image", distro, repos)
	}

	return nil
}

// selectorDistro returns the unsupported distribution that every image matched by
// selector belongs to, or "" if there is none or it cannot tell.
func selectorDistro(selector *sourcepolicy.Selector) string {
	identifier := selector.GetIdentifier()
	if selector.GetMatchType() != sourcepolicy.MatchType_REGEX {
		return sourcePolicyDistro(identifier)
	}
	// Accept only alternatives that spell the whole repository out, because a pattern in
	// it can match another one.
	distro := ""
	for i, alternative := range strings.Split(identifier, "|") {
		// Without the escapes and the anchor, it reads like an image reference.
		alternative = strings.TrimPrefix(strings.ReplaceAll(alternative, `\`, ""), "^")
		slash := strings.LastIndex(alternative, "/")
		repository, _, tagged := strings.Cut(alternative[slash+1:], ":")
		repository = alternative[:slash+1] + repository
		if !tagged || !strings.HasPrefix(repository, "docker-image://") || strings.ContainsAny(repository, "*+?()[]{}$^") {
			return ""
		}
		name := sourcePolicyDistro(alternative)
		if name == "" || (i > 0 && name != distro) {
			return ""
		}
		distro = name
	}
	return distro
}

// sourcePolicyDistro returns the unsupported distribution that an image's
// registry or repository path names, or "" if there is none.
func sourcePolicyDistro(identifier string) string {
	// Other sources, such as an HTTP mirror, do not name a distribution's image.
	repository, isImage := strings.CutPrefix(identifier, "docker-image://")
	if !isImage && strings.Contains(identifier, "://") {
		return ""
	}
	repository, _, _ = strings.Cut(repository, "@")
	if registry, path, found := strings.Cut(repository, "/"); found && strings.ContainsAny(registry, ".:") {
		registry, _, _ = strings.Cut(registry, ":")
		if strings.HasSuffix(registry, ".redhat.com") || strings.HasSuffix(registry, ".redhat.io") {
			return sourcePolicyRedHat
		}
		repository = path
	}
	repository, _, _ = strings.Cut(repository, ":")

	for _, component := range strings.Split(repository, "/") {
		switch {
		case strings.HasPrefix(component, "redhat"):
			return sourcePolicyRedHat
		case strings.HasPrefix(component, "rockylinux"):
			return "RockyLinux"
		case strings.HasPrefix(component, "almalinux"):
			return "AlmaLinux"
		}
	}
	return ""
}

// readSourcePolicy reads a BuildKit source policy from the file specified by
// EXPERIMENTAL_BUILDKIT_SOURCE_POLICY. Inlined from docker/buildx/build to
// avoid pulling in docker/docker as a transitive dependency.
func readSourcePolicy() (*sourcepolicy.Policy, error) {
	p := os.Getenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY")
	if p == "" {
		return nil, nil
	}

	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("failed to read source policy file: %w", err)
	}
	var pol sourcepolicy.Policy
	if err := json.Unmarshal(data, &pol); err != nil {
		return nil, fmt.Errorf("failed to parse source policy: %w", err)
	}
	return &pol, nil
}

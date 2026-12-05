package provenance

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/moby/buildkit/client/llb"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/gitauth"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// discoverAndBuildScript is a shell script that discovers the main package
// directory in a cloned Go repository and builds the binary from it.
// Arguments: $1=binary-name $2=output-path $3=explicit-main-pkg
// Reads the go build command prefix (without main pkg arg) from /tmp/copa_build_prefix.
const discoverAndBuildScript = `#!/bin/sh
BINARY_NAME="$1"
OUTPUT="$2"
EXPLICIT_PKG="$3"
BUILD_PREFIX="$(cat /tmp/copa_build_prefix)"

# If the build prefix has no -ldflags and OCI labels are available,
# scan Go source for version variables initialized to "UNKNOWN" and inject
# OCI label values via -ldflags -X.
inject_version_ldflags() {
    case "$BUILD_PREFIX" in *-ldflags*) return ;; esac
    [ -f /tmp/copa_oci_labels ] || return

    OCI_VERSION="" OCI_REVISION="" OCI_SOURCE=""
    while IFS='=' read -r key val; do
        case "$key" in
            OCI_VERSION)  OCI_VERSION="$val" ;;
            OCI_REVISION) OCI_REVISION="$val" ;;
            OCI_SOURCE)   OCI_SOURCE="$val" ;;
        esac
    done < /tmp/copa_oci_labels
    [ -n "$OCI_VERSION$OCI_REVISION$OCI_SOURCE" ] || return

    MOD_PATH=$(head -1 go.mod 2>/dev/null | awk '{print $2}')
    [ -n "$MOD_PATH" ] || return

    XFLAGS=""
    for gofile in $(grep -rl '"UNKNOWN"' --include="*.go" . 2>/dev/null | grep -v vendor | head -5); do
        dir=$(dirname "$gofile" | sed 's|^\./||')
        if [ "$dir" = "." ]; then
            pkg="$MOD_PATH"
        else
            pkg="$MOD_PATH/$dir"
        fi
        for varname in $(grep -oE '[A-Z_][A-Z_0-9]* *= *"UNKNOWN"' "$gofile" 2>/dev/null | sed 's/ *=.*//' | sort -u); do
            val=""
            lname=$(echo "$varname" | tr '[:upper:]' '[:lower:]')
            case "$lname" in
                release|version|tag)        val="$OCI_VERSION" ;;
                commit|build|gitcommit|sha|revision|gitsha|commit_sha) val="$OCI_REVISION" ;;
                repo|repository|source|url|repo_info) val="$OCI_SOURCE" ;;
            esac
            [ -n "$val" ] && XFLAGS="$XFLAGS -X $pkg.$varname=$val"
        done
    done

    if [ -n "$XFLAGS" ]; then
        echo "Copa: injecting version ldflags from OCI labels:$XFLAGS"
        BUILD_PREFIX="$BUILD_PREFIX '-ldflags=$XFLAGS'"
    fi
}

inject_version_ldflags

run_build() {
    echo "Copa: building from $1"
    eval "$BUILD_PREFIX $1"
}

# Strategy 1: Explicit main package path (from go version -m metadata)
if [ -n "$EXPLICIT_PKG" ] && [ "$EXPLICIT_PKG" != "." ]; then
    stripped=$(echo "$EXPLICIT_PKG" | sed 's|^\./||')
    if [ -d "$stripped" ]; then
        run_build "$EXPLICIT_PKG"
        exit $?
    fi
    echo "Copa: explicit path $EXPLICIT_PKG not found, trying discovery..."
fi

# Strategy 2: Root directory has Go source files
if ls *.go 1>/dev/null 2>&1; then
    run_build "."
    exit $?
fi

# Strategy 3: cmd/<binary-name>/
if [ -d "cmd/$BINARY_NAME" ]; then
    run_build "./cmd/$BINARY_NAME"
    exit $?
fi

# Strategy 4: First cmd/ subdirectory with Go files
for d in cmd/*/; do
    [ -d "$d" ] || continue
    if ls "${d}"*.go 1>/dev/null 2>&1; then
        run_build "./${d%/}"
        exit $?
    fi
done

# Strategy 5: Find main.go in directory matching binary name
FOUND=$(find . -name main.go -not -path "*/vendor/*" -not -path "*/_*" -not -path "*/testdata/*" 2>/dev/null | while IFS= read -r f; do
    dir=$(dirname "$f")
    case "$dir" in *"$BINARY_NAME"*) echo "$dir"; break;; esac
done | head -1)
if [ -n "$FOUND" ]; then
    run_build "$FOUND"
    exit $?
fi

# Strategy 6: First main.go found anywhere (excluding vendor/test)
FIRST_DIR=$(find . -name main.go -not -path "*/vendor/*" -not -path "*/_*" -not -path "*/testdata/*" -exec dirname {} \; 2>/dev/null | head -1)
if [ -n "$FIRST_DIR" ]; then
    run_build "$FIRST_DIR"
    exit $?
fi

# Nothing found
echo "ERROR: no buildable Go source found for $BINARY_NAME"
exit 1
`

// normalizeVersion ensures a version string has the 'v' prefix required by Go modules.
func normalizeVersion(version string) string {
	if version == "" {
		return version
	}
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

// buildGoModEditArgs builds a deterministic go mod edit command that records
// scanner-fixed versions as module requirements. Go requirements are minimums
// under minimal version selection, so related updates may resolve to a higher
// compatible version without a later update downgrading an earlier fix.
func buildGoModEditArgs(goBin string, updates map[string]string) ([]string, error) {
	modules := make([]string, 0, len(updates))
	for module := range updates {
		modules = append(modules, module)
	}
	sort.Strings(modules)

	args := []string{goBin, "mod", "edit"}
	for _, module := range modules {
		version := updates[module]
		if err := validateGoModuleName(module); err != nil {
			return nil, err
		}
		if strings.ContainsAny(version, ";&|`$(){}[]<>\"'\\*?!~# \t\n\r") {
			return nil, fmt.Errorf("version contains unsafe characters: %s for module %s", version, module)
		}
		args = append(args, "-require="+module+"@"+normalizeVersion(version))
	}

	return args, nil
}

// formatOCILabelsForScript formats OCI image labels as key=value lines for shell consumption.
// Values are validated against a strict allowlist per-label-type before being written,
// since they end up interpolated into shell variables in the rebuild script (BUILD_PREFIX
// via -ldflags -X). Untrusted label values that fail validation are skipped rather than
// included verbatim, which would allow command injection via a crafted image.
func formatOCILabelsForScript(labels map[string]string) string {
	if labels == nil {
		return ""
	}
	relevant := []struct {
		key     string
		envName string
		valid   func(string) bool
	}{
		{"org.opencontainers.image.version", "OCI_VERSION", isSafeOCIVersion},
		{"org.opencontainers.image.revision", "OCI_REVISION", isSafeOCIRevision},
		{"org.opencontainers.image.source", "OCI_SOURCE", isSafeOCISource},
	}
	var sb strings.Builder
	for _, r := range relevant {
		v, ok := labels[r.key]
		if !ok || v == "" {
			continue
		}
		if !r.valid(v) {
			log.Warnf("Skipping OCI label %s: value %q fails safety validation, would not be safe to interpolate into shell", r.key, v)
			continue
		}
		fmt.Fprintf(&sb, "%s=%s\n", r.envName, v)
	}
	return sb.String()
}

// isSafeOCIVersion allows semver-like and common version strings:
// alphanumerics, dot, dash, plus, underscore. No shell metacharacters, no whitespace.
func isSafeOCIVersion(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '+' || r == '_':
		default:
			return false
		}
	}
	return true
}

// isSafeOCIRevision allows git commit hashes (hex) and tag-like revisions
// (alphanumerics, dot, dash, underscore, slash). No shell metacharacters.
func isSafeOCIRevision(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == '/':
		default:
			return false
		}
	}
	return true
}

// isSafeOCISource allows URL-like strings: alphanumerics, common URL punctuation.
// Blocks shell metacharacters, whitespace, and quote characters.
func isSafeOCISource(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == ':' || r == '/' || r == '.' || r == '-' || r == '_' || r == '+' || r == '@' || r == '%' || r == '~':
		default:
			return false
		}
	}
	return true
}

// validateBinaryPath validates that a binary path is safe and absolute.
// It prevents path traversal attacks and ensures the path is suitable for use.
func validateBinaryPath(path string) error {
	if path == "" {
		return fmt.Errorf("binary path is empty")
	}

	// Must be absolute path
	if !filepath.IsAbs(path) {
		return fmt.Errorf("binary path must be absolute: %s", path)
	}

	// Check for path traversal attempts
	cleanPath := filepath.Clean(path)
	if cleanPath != path && !strings.HasPrefix(cleanPath, path) {
		// Allow minor normalization (trailing slashes, etc.)
		// but reject clear traversal patterns
		if strings.Contains(path, "..") {
			return fmt.Errorf("binary path contains traversal pattern: %s", path)
		}
	}

	// Reject paths that could escape expected locations
	if strings.Contains(path, "..") {
		return fmt.Errorf("binary path contains parent directory reference: %s", path)
	}

	// Reject paths with null bytes (injection attempt)
	if strings.Contains(path, "\x00") {
		return fmt.Errorf("binary path contains null byte: %s", path)
	}

	// Reject paths with shell metacharacters and shell-significant whitespace/control chars.
	// Use the strict set (includes quotes and wildcards like * and ?) since this value
	// is later interpolated into shell-evaluated build/verify commands. Add space
	// explicitly because the strict constant covers \t\n\r but not " ".
	if strings.ContainsAny(path, shellUnsafeCharsStrict+" ") {
		return fmt.Errorf("binary path contains unsafe characters: %s", path)
	}

	return nil
}

// shellUnsafeChars are characters that must not appear in values interpolated into shell commands.
const shellUnsafeChars = ";&|`$(){}[]<>\\*?!~#\t\n\r"

// shellUnsafeCharsStrict includes quotes, for contexts where even quoting is suspicious.
const shellUnsafeCharsStrict = shellUnsafeChars + "\"'"

// validateShellSafe checks that a string is safe to interpolate into a shell command.
// It allows quotes (needed for Go -ldflags values) but blocks injection characters.
func validateShellSafe(value, label string) error {
	if strings.ContainsAny(value, shellUnsafeChars) {
		return fmt.Errorf("%s contains unsafe characters: %s", label, value)
	}
	return nil
}

// validateShellSafeStrict checks that a string has no unsafe characters including quotes.
// Use for simple values like GOOS, GOARCH, package paths where quotes are never expected.
func validateShellSafeStrict(value, label string) error {
	if strings.ContainsAny(value, shellUnsafeCharsStrict) {
		return fmt.Errorf("%s contains unsafe characters: %s", label, value)
	}
	return nil
}

func validateGoModuleName(module string) error {
	if strings.ContainsAny(module, ";&|`$(){}[]<>\"'\\*?!~# \t\n\r") {
		return fmt.Errorf("module name contains unsafe characters: %s", module)
	}
	if strings.HasPrefix(module, "-") {
		return fmt.Errorf("module name cannot start with '-': %s", module)
	}
	return nil
}

// Rebuilder orchestrates the Go binary rebuild process using heuristic detection.
type Rebuilder struct{}

// NewRebuilder creates a new binary rebuilder.
func NewRebuilder() *Rebuilder {
	return &Rebuilder{}
}

// RebuildBinary rebuilds a Go binary with updated dependencies and merges it back into the target image.
func (r *Rebuilder) RebuildBinary(
	rebuildCtx *RebuildContext,
	updates map[string]string,
	platform *specs.Platform,
	targetState *llb.State,
	binaryPath string,
) (llb.State, *RebuildResult, error) {
	result := &RebuildResult{
		Strategy:        rebuildCtx.Strategy.String(),
		RebuiltBinaries: make(map[string]bool),
	}

	// Validate inputs with detailed error messages
	if rebuildCtx.Strategy == RebuildStrategyNone {
		result.Error = fmt.Errorf("no rebuild strategy available for binary %s", binaryPath)
		return llb.State{}, result, result.Error
	}

	buildInfo := rebuildCtx.BuildInfo
	if buildInfo == nil {
		result.Error = fmt.Errorf("no build information available for binary %s", binaryPath)
		return llb.State{}, result, result.Error
	}

	if targetState == nil {
		result.Error = fmt.Errorf("no target state provided for binary %s", binaryPath)
		return llb.State{}, result, result.Error
	}

	// Validate the binary path for security
	if err := validateBinaryPath(binaryPath); err != nil {
		result.Error = fmt.Errorf("invalid binary path: %w", err)
		return llb.State{}, result, result.Error
	}

	// Extract binary name from path (e.g., /coredns -> coredns)
	binaryName := filepath.Base(binaryPath)
	outputPath := "/output/" + binaryName

	log.Debugf("Rebuilding Go binary %s using %s strategy", binaryPath, result.Strategy)
	log.Debugf("Binary details: module=%s, Go version=%s, %d dependencies",
		buildInfo.ModulePath, buildInfo.GoVersion, len(buildInfo.Dependencies))

	// Determine base image for build
	baseImage := r.determineBaseImage(buildInfo)
	if baseImage == "" {
		result.Error = fmt.Errorf("cannot determine base image for rebuild of %s: no Go version found (module: %s)",
			binaryPath, buildInfo.ModulePath)
		result.Warnings = append(result.Warnings, "No Go version found in binary info")
		return llb.State{}, result, result.Error
	}
	log.Debugf("Using base image: %s", baseImage)

	// Build the new binary with updated dependencies (outputs to /output/<name>)
	buildState, err := r.buildBinaryWithUpdates(baseImage, rebuildCtx, buildInfo, updates, platform, outputPath, rebuildCtx.ImageLabels)
	if err != nil {
		result.Error = fmt.Errorf("failed to rebuild binary %s (module: %s, Go: %s): %w",
			binaryPath, buildInfo.ModulePath, buildInfo.GoVersion, err)
		return llb.State{}, result, result.Error
	}

	// Copy the rebuilt binary from build container to target image
	// This is a pure LLB operation - works on distroless images (no shell needed)
	log.Debugf("Copying rebuilt binary from %s to target at %s", outputPath, binaryPath)
	copyInfo := &llb.CopyInfo{
		CreateDestPath:      true,
		AllowWildcard:       false,
		AllowEmptyWildcard:  false,
		CopyDirContentsOnly: false,
	}

	// Preserve original binary's file permissions and ownership
	if len(rebuildCtx.BinaryInfo) > 0 {
		bi := rebuildCtx.BinaryInfo[0]
		if bi.FileMode != "" {
			if mode, err := strconv.ParseUint(bi.FileMode, 8, 32); err == nil {
				// Strip setuid/setgid/sticky bits from raw Unix mode BEFORE casting.
				// os.FileMode uses different bit positions than Unix, so we must
				// clear bits 0o7000 on the raw value, not on the os.FileMode.
				if mode&0o7000 != 0 {
					log.Warnf("Stripping setuid/setgid/sticky bits from rebuilt binary (original mode: 0%o)", mode)
					mode &^= 0o7000
				}
				fmode := os.FileMode(mode)
				copyInfo.Mode = &llb.ChmodOpt{Mode: fmode}
				log.Debugf("Preserving file mode: 0%o", fmode)
			}
		}
		if bi.FileOwner != "" {
			parts := strings.SplitN(bi.FileOwner, ":", 2)
			if len(parts) == 2 {
				uid, uidErr := strconv.Atoi(parts[0])
				gid, gidErr := strconv.Atoi(parts[1])
				if uidErr == nil && gidErr == nil {
					copyInfo.ChownOpt = &llb.ChownOpt{
						User:  &llb.UserOpt{UID: uid},
						Group: &llb.UserOpt{UID: gid},
					}
					log.Debugf("Preserving file ownership: %d:%d", uid, gid)
				}
			}
		}
	}

	modifiedTarget := targetState.File(
		llb.Copy(buildState, outputPath, binaryPath, copyInfo),
	)

	// Capture only the diff (like dotnet patching)
	patchDiff := llb.Diff(*targetState, modifiedTarget)

	// Squash the diff into a single layer
	squashedPatch := llb.Scratch().File(
		llb.Copy(patchDiff, "/", "/", &llb.CopyInfo{
			CopyDirContentsOnly: true,
		}),
	)

	// Merge the patch back into the original image
	finalState := llb.Merge([]llb.State{*targetState, squashedPatch})

	result.Success = true
	result.BinariesRebuilt = 1
	result.RebuiltBinaries[binaryPath] = true

	log.Debug("Prepared LLB state for rebuilt binary")
	return finalState, result, nil
}

// golangToolingTag is the Docker tag used for Go tooling images (detection,
// rebuilding, etc.). We use "1" (latest stable Go 1.x) rather than a pinned
// minor version because updated dependencies often require a newer Go, and Go
// maintains strong backwards compatibility so using a newer toolchain is safe.
const golangToolingTag = "1"

// determineBaseImage selects the best base image for rebuilding.
// Uses the latest stable Go toolchain to ensure compatibility with updated dependencies.
func (r *Rebuilder) determineBaseImage(buildInfo *BuildInfo) string {
	if buildInfo.BaseImage != "" {
		return buildInfo.BaseImage
	}

	if buildInfo.GoVersion != "" {
		image := "golang:" + golangToolingTag
		log.Debugf("Binary was built with Go %s, using latest stable toolchain (%s) for compatibility with updated dependencies",
			buildInfo.GoVersion, image)
		return image
	}

	return ""
}

// deriveRepoFromModulePath attempts to derive a Git repository URL from a Go module path.
func deriveRepoFromModulePath(modulePath string) (repoURL string, subpath string) {
	if modulePath == "" {
		return "", ""
	}

	// Handle github.com modules directly
	if strings.HasPrefix(modulePath, "github.com/") {
		parts := strings.Split(modulePath, "/")
		if len(parts) >= 3 {
			repoURL = fmt.Sprintf("https://github.com/%s/%s", parts[1], parts[2])
			if len(parts) > 3 {
				subpath = strings.Join(parts[3:], "/")
			}
			return repoURL, subpath
		}
	}

	// Handle k8s.io vanity imports -> github.com/kubernetes/*
	if strings.HasPrefix(modulePath, "k8s.io/") {
		parts := strings.SplitN(modulePath, "/", 3)
		if len(parts) >= 2 {
			repo := parts[1]
			repoURL = fmt.Sprintf("https://github.com/kubernetes/%s", repo)
			if len(parts) >= 3 {
				subpath = parts[2]
			}
			return repoURL, subpath
		}
	}

	// Handle golang.org/x/* -> github.com/golang/*
	if strings.HasPrefix(modulePath, "golang.org/x/") {
		parts := strings.SplitN(modulePath, "/", 4)
		if len(parts) >= 3 {
			repoURL = fmt.Sprintf("https://github.com/golang/%s", parts[2])
			if len(parts) >= 4 {
				subpath = parts[3]
			}
			return repoURL, subpath
		}
	}

	// Handle sigs.k8s.io/* -> github.com/kubernetes-sigs/*
	if strings.HasPrefix(modulePath, "sigs.k8s.io/") {
		parts := strings.SplitN(modulePath, "/", 3)
		if len(parts) >= 2 {
			repoURL = fmt.Sprintf("https://github.com/kubernetes-sigs/%s", parts[1])
			if len(parts) >= 3 {
				subpath = parts[2]
			}
			return repoURL, subpath
		}
	}

	if strings.HasPrefix(modulePath, "cloud.google.com/go/") || modulePath == "cloud.google.com/go" {
		parts := strings.Split(modulePath, "/")
		repoURL = "https://github.com/googleapis/google-cloud-go"
		if len(parts) > 2 {
			subpath = strings.Join(parts[2:], "/")
		}
		return repoURL, subpath
	}

	if strings.HasPrefix(modulePath, "go.uber.org/") {
		parts := strings.SplitN(modulePath, "/", 3)
		if len(parts) >= 2 {
			repoURL = fmt.Sprintf("https://github.com/uber-go/%s", parts[1])
			if len(parts) >= 3 {
				subpath = parts[2]
			}
			return repoURL, subpath
		}
	}

	if strings.HasPrefix(modulePath, "go.etcd.io/") {
		parts := strings.SplitN(modulePath, "/", 3)
		if len(parts) >= 2 {
			repoURL = fmt.Sprintf("https://github.com/etcd-io/%s", parts[1])
			if len(parts) >= 3 {
				subpath = parts[2]
			}
			return repoURL, subpath
		}
	}

	if strings.HasPrefix(modulePath, "go.opentelemetry.io/") {
		// OpenTelemetry does not follow the github.com/open-telemetry/<name>
		// naming convention. Map known top-level modules to their actual repos.
		otelRepos := map[string]string{
			"otel":          "https://github.com/open-telemetry/opentelemetry-go",
			"contrib":       "https://github.com/open-telemetry/opentelemetry-go-contrib",
			"collector":     "https://github.com/open-telemetry/opentelemetry-collector",
			"ebpf-profiler": "https://github.com/open-telemetry/opentelemetry-ebpf-profiler",
		}
		parts := strings.SplitN(modulePath, "/", 3)
		if len(parts) >= 2 {
			if mapped, ok := otelRepos[parts[1]]; ok {
				repoURL = mapped
				if len(parts) >= 3 {
					subpath = parts[2]
				}
				return repoURL, subpath
			}
			// Unknown top-level module, fall through to generic derivation.
		}
	}

	if modulePath == "google.golang.org/grpc" || strings.HasPrefix(modulePath, "google.golang.org/grpc/") {
		repoURL = "https://github.com/grpc/grpc-go"
		if modulePath != "google.golang.org/grpc" {
			subpath = strings.TrimPrefix(modulePath, "google.golang.org/grpc/")
		}
		return repoURL, subpath
	}

	if modulePath == "google.golang.org/protobuf" || strings.HasPrefix(modulePath, "google.golang.org/protobuf/") {
		repoURL = "https://github.com/protocolbuffers/protobuf-go"
		if modulePath != "google.golang.org/protobuf" {
			subpath = strings.TrimPrefix(modulePath, "google.golang.org/protobuf/")
		}
		return repoURL, subpath
	}

	return "", ""
}

// stripGoMajorVersionSuffix removes Go major version suffixes (v2, v3, etc.)
// from repository subpaths. In Go modules, paths like "github.com/foo/bar/v2"
// include /v2 to indicate major version 2, but the source code is typically at
// the repository root, not in a v2/ subdirectory.
func stripGoMajorVersionSuffix(subpath string) string {
	if subpath == "" {
		return ""
	}
	parts := strings.Split(subpath, "/")
	last := parts[len(parts)-1]
	if len(last) >= 2 && last[0] == 'v' {
		if n, err := strconv.Atoi(last[1:]); err == nil && n >= 2 {
			parts = parts[:len(parts)-1]
			return strings.Join(parts, "/")
		}
	}
	return subpath
}

// validateRepoURL checks that a repository URL is from a trusted host (default
// github.com only) and contains no embedded credentials, queries, or fragments.
func validateRepoURL(repoURL string) error {
	return validateRepoURLWithPolicy(repoURL, nil, false)
}

// validateRepoURLWithPolicy validates repoURL against the default trusted-host
// allowlist (github.com) and any explicit --git-auth rules. When explicitOverride
// is true (user-supplied --go-vcs-url), any strict HTTPS URL without embedded
// credentials, query strings, or fragments is allowed.
func validateRepoURLWithPolicy(repoURL string, authStore *gitauth.Store, explicitOverride bool) error {
	if err := validateStrictHTTPSRepoURL(repoURL); err != nil {
		return err
	}
	if explicitOverride {
		return nil
	}
	if authStore != nil {
		if _, matched := authStore.Match(repoURL); matched {
			return nil
		}
	}
	trustedPrefixes := []string{
		"https://github.com/",
	}
	for _, prefix := range trustedPrefixes {
		if strings.HasPrefix(repoURL, prefix) {
			return nil
		}
	}
	return fmt.Errorf("repository URL %q is not from a trusted host (only github.com or an explicit --git-auth scope is supported)", repoURL)
}

// validateStrictHTTPSRepoURL ensures repoURL is an https:// URL with a non-empty
// host and path and without embedded credentials, query strings, fragments, or
// control characters. Errors never echo embedded credentials.
func validateStrictHTTPSRepoURL(repoURL string) error {
	if repoURL == "" {
		return fmt.Errorf("repository URL cannot be empty")
	}
	for i := 0; i < len(repoURL); i++ {
		if repoURL[i] <= 0x20 || repoURL[i] == 0x7f {
			return fmt.Errorf("repository URL contains disallowed whitespace or control characters")
		}
	}
	if strings.ContainsAny(repoURL, "?#") {
		return fmt.Errorf("repository URL must not contain query strings or fragments")
	}
	if !strings.HasPrefix(repoURL, "https://") {
		return fmt.Errorf("repository URL must use https://")
	}
	rest := strings.TrimPrefix(repoURL, "https://")
	slashIdx := strings.Index(rest, "/")
	if slashIdx <= 0 || slashIdx == len(rest)-1 {
		return fmt.Errorf("repository URL must include host and repository path")
	}
	if strings.Contains(rest[:slashIdx], "@") {
		return fmt.Errorf("repository URL must not contain embedded credentials; use --git-auth instead")
	}
	u, err := url.Parse(repoURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid repository URL")
	}
	return nil
}

// validateCommitHash checks that a commit hash contains only valid hex characters
// and has a reasonable length (7-64 chars) to avoid ambiguous short refs.
func validateCommitHash(commit string) error {
	if commit == "" {
		return fmt.Errorf("empty commit hash")
	}
	if len(commit) < 7 || len(commit) > 64 {
		return fmt.Errorf("commit hash has invalid length %d (expected 7-64): %s", len(commit), commit)
	}
	for _, c := range commit {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return fmt.Errorf("commit hash contains invalid character %q: %s", c, commit)
		}
	}
	return nil
}

func extractImageTag(imageRef string) string {
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return ""
	}
	if i := strings.Index(imageRef, "@"); i >= 0 {
		imageRef = imageRef[:i]
	}
	lastSlash := strings.LastIndex(imageRef, "/")
	lastColon := strings.LastIndex(imageRef, ":")
	if lastColon <= lastSlash {
		return ""
	}
	return imageRef[lastColon+1:]
}

// looksLikeSemverTag returns true if the tag looks like a version string
// (e.g., "v1.2.3", "1.45.0", "v3.9.1-rc1"). This prevents the image tag
// heuristic from trying non-version tags like "latest", "stable", or "alpine"
// as git refs.
func looksLikeSemverTag(tag string) bool {
	t := strings.TrimPrefix(tag, "v")
	if t == "" {
		return false
	}
	// Must start with a digit and contain at least one dot (e.g., "1.2")
	if t[0] < '0' || t[0] > '9' {
		return false
	}
	return strings.Contains(t, ".")
}

func parseGoVCSURL(goVCSURL string) (string, string, error) {
	return parseGoVCSURLWithPolicy(goVCSURL, nil)
}

func parseGoVCSURLWithPolicy(goVCSURL string, authStore *gitauth.Store) (string, string, error) {
	if goVCSURL == "" {
		return "", "", fmt.Errorf("go-vcs-url is empty")
	}
	i := strings.LastIndex(goVCSURL, "@")
	if i <= 0 || i >= len(goVCSURL)-1 {
		return "", "", fmt.Errorf("invalid go-vcs-url format, expected https://host/org/repo@ref")
	}
	repoURL := goVCSURL[:i]
	ref := goVCSURL[i+1:]
	if err := validateRepoURLWithPolicy(repoURL, authStore, true); err != nil {
		return "", "", err
	}
	if err := validateShellSafeStrict(ref, "go-vcs-url ref"); err != nil {
		return "", "", err
	}
	return repoURL, ref, nil
}

// ParseGoVCSURL validates a user-supplied --go-vcs-url value in a single pass
// without echoing embedded credentials. It returns the canonical HTTPS clone URL
// and ref.
func ParseGoVCSURL(goVCSURL string, authStore *gitauth.Store) (string, string, error) {
	return parseGoVCSURLWithPolicy(goVCSURL, authStore)
}

// cloneSourceCode clones the source repository using BuildKit Git LLB.
// It returns the cloned LLB state, module subpath (if any), whether private
// credentials were attached, and any error.
func (r *Rebuilder) cloneSourceCode(buildInfo *BuildInfo, rebuildCtx *RebuildContext) (llb.State, string, bool, error) {
	repoURL := buildInfo.BuildArgs["_sourceRepo"]
	commit := buildInfo.BuildArgs["_sourceCommit"]
	subpath := ""
	ref := ""
	explicitOverride := false

	var authStore *gitauth.Store
	if rebuildCtx != nil {
		authStore = rebuildCtx.GitAuth
	}

	var overrideRepoURL, overrideRef string
	if rebuildCtx != nil && rebuildCtx.GoVCSURL != "" {
		var err error
		overrideRepoURL, overrideRef, err = parseGoVCSURLWithPolicy(rebuildCtx.GoVCSURL, authStore)
		if err != nil {
			return llb.State{}, "", false, fmt.Errorf("invalid go-vcs-url override: %w", err)
		}
		explicitOverride = true
	}

	derivedURL := ""
	derivedSubpath := ""
	if buildInfo.ModulePath != "" {
		derivedURL, derivedSubpath = deriveRepoFromModulePath(buildInfo.ModulePath)
		// Strip Go major version suffixes (v2, v3, ...) since these are module path
		// conventions, not actual subdirectories in most repositories.
		subpath = stripGoMajorVersionSuffix(derivedSubpath)
		if derivedURL != "" {
			log.Debugf("Derived source repository from module path: %s (subpath: %q)", derivedURL, subpath)
		}
	}

	switch {
	case overrideRepoURL != "":
		repoURL = overrideRepoURL
		ref = overrideRef
		// Keep derived subpath from modulePath (e.g. monorepo cmd/subpkg) across
		// equivalent URLs and mirrors; only normalize away trailing slashes/.git.
		log.Infof("Using --go-vcs-url override: %s @ %s", repoURL, ref)
	case commit != "":
		if err := validateCommitHash(commit); err != nil {
			return llb.State{}, "", false, fmt.Errorf("invalid source commit: %w", err)
		}
		if repoURL == "" {
			repoURL = derivedURL
		}
		if repoURL == "" {
			return llb.State{}, "", false, fmt.Errorf("no source repository URL in build info")
		}
		if err := validateRepoURLWithPolicy(repoURL, authStore, false); err != nil {
			return llb.State{}, "", false, err
		}
		ref = commit
		log.Infof("Cloning source from binary VCS metadata %s @ %s", repoURL, ref)
	case rebuildCtx != nil && rebuildCtx.ImageSourceLabel != "" && validateRepoURLWithPolicy(rebuildCtx.ImageSourceLabel, authStore, false) == nil:
		// Step 3: OCI label org.opencontainers.image.source provides the source repo.
		// Combine with image tag as the git ref.
		// Only fires when the label URL is on a trusted host or matches --git-auth;
		// otherwise falls through to the tag heuristic.
		labelURL := rebuildCtx.ImageSourceLabel
		tag := ""
		if rebuildCtx.ImageRef != "" {
			tag = extractImageTag(rebuildCtx.ImageRef)
		}
		if tag == "" || !looksLikeSemverTag(tag) {
			return llb.State{}, "", false, fmt.Errorf("OCI source label found (%s) but image has no semver tag for git ref", labelURL)
		}
		if err := validateShellSafeStrict(tag, "image tag"); err != nil {
			return llb.State{}, "", false, fmt.Errorf("invalid image tag: %w", err)
		}
		repoURL = labelURL
		ref = tag
		log.Infof("Using OCI source label %s @ %s (from org.opencontainers.image.source)", repoURL, ref)
	default:
		// Step 4: Image tag heuristic — derive repo from module path, use image tag as ref.
		tag := ""
		if rebuildCtx != nil {
			tag = extractImageTag(rebuildCtx.ImageRef)
		}
		if tag == "" || !looksLikeSemverTag(tag) {
			if repoURL != "" {
				log.Warnf("No commit/tag specified for %s - skipping clone", repoURL)
			}
			return llb.State{}, "", false, fmt.Errorf("no commit/tag specified for source clone")
		}
		if err := validateShellSafeStrict(tag, "image tag"); err != nil {
			return llb.State{}, "", false, fmt.Errorf("invalid image tag for source clone: %w", err)
		}
		if repoURL == "" {
			repoURL = derivedURL
		}
		if repoURL == "" {
			return llb.State{}, "", false, fmt.Errorf("no source repository URL in build info")
		}
		if err := validateRepoURLWithPolicy(repoURL, authStore, false); err != nil {
			return llb.State{}, "", false, err
		}
		ref = tag
		log.Infof("Cloning source using image tag fallback %s @ %s", repoURL, ref)
	}

	if repoURL == "" {
		return llb.State{}, "", false, fmt.Errorf("no source repository URL in build info")
	}

	// Validate repository URL against policy.
	if err := validateRepoURLWithPolicy(repoURL, authStore, explicitOverride); err != nil {
		return llb.State{}, "", false, err
	}

	log.Debugf("Cloning source from %s @ %s", repoURL, ref)

	// Preserve the actual clone URL rather than blindly appending ".git" (which
	// breaks forges such as Azure DevOps), and pass ref as the separate fragment
	// parameter to llb.Git. Explicitly clear default GIT_AUTH_TOKEN/GIT_AUTH_HEADER
	// attributes unless a --git-auth rule matched so unmatched repos never pick up
	// implicit session secrets.
	gitOpts := []llb.GitOption{llb.KeepGitDir()}
	authenticated := false
	if authStore != nil {
		if match, ok := authStore.Match(repoURL); ok {
			authenticated = true
			switch match.Kind {
			case gitauth.KindToken:
				gitOpts = append(gitOpts,
					llb.AuthTokenSecret(match.SecretID),
					llb.AuthHeaderSecret(""),
					llb.GitSkipSubmodules(),
				)
			case gitauth.KindHeader:
				gitOpts = append(gitOpts,
					llb.AuthHeaderSecret(match.SecretID),
					llb.AuthTokenSecret(""),
					llb.GitSkipSubmodules(),
				)
			}
			log.Debugf("Matched --git-auth scope %q (%s) for %s", match.Scope, match.Kind, repoURL)
		}
	}
	if !authenticated {
		gitOpts = append(gitOpts, llb.AuthTokenSecret(""), llb.AuthHeaderSecret(""))
	}

	gitState := llb.Git(repoURL, ref, gitOpts...)
	log.Debugf("Created Git LLB state for %s @ %s (authenticated=%v)", repoURL, ref, authenticated)
	return gitState, subpath, authenticated, nil
}

// retryScript generates a shell script that retries a command with exponential backoff.
// It retries up to maxRetries times with delays of 1s, 2s, 4s, etc.
func retryScript(cmd string, maxRetries int) string {
	return fmt.Sprintf(`
retry=0
max_retry=%d
until %s; do
    retry=$((retry+1))
    if [ $retry -ge $max_retry ]; then
        echo "Command failed after $max_retry attempts: %s"
        exit 1
    fi
    delay=$((1 << (retry - 1)))
    echo "Attempt $retry failed, retrying in ${delay}s..."
    sleep $delay
done
`, maxRetries, cmd, strings.ReplaceAll(cmd, `"`, `\"`))
}

// buildBinaryWithUpdates creates a BuildKit LLB state that rebuilds the binary.
func (r *Rebuilder) buildBinaryWithUpdates(
	baseImage string,
	rebuildCtx *RebuildContext,
	buildInfo *BuildInfo,
	updates map[string]string,
	platform *specs.Platform,
	outputPath string,
	imageLabels map[string]string,
) (llb.State, error) {
	log.Debugf("Building binary with base image: %s, output path: %s", baseImage, outputPath)
	log.Debugf("Build info: module=%s, Go=%s, CGO=%v", buildInfo.ModulePath, buildInfo.GoVersion, buildInfo.CGOEnabled)

	var state llb.State
	if platform != nil {
		log.Debugf("Using platform: %s/%s", platform.OS, platform.Architecture)
		state = llb.Image(baseImage, llb.Platform(*platform))
	} else {
		state = llb.Image(baseImage)
	}

	workdir := "/build"
	if buildInfo.Workdir != "" {
		workdir = buildInfo.Workdir
	}

	// Try to clone source code from Git
	sourceCloned := false
	sourceState, subpath, authenticatedClone, err := r.cloneSourceCode(buildInfo, rebuildCtx)
	if err == nil {
		state = state.File(
			llb.Copy(sourceState, "/", workdir, &llb.CopyInfo{
				CreateDestPath: true,
			}),
		)
		sourceCloned = true
		if subpath != "" {
			workdir = filepath.Join(workdir, subpath)
			log.Debugf("Cloned source code from Git repository, using subpath: %s", subpath)
		} else {
			log.Debug("Cloned source code from Git repository")
		}
	} else {
		// If the user explicitly supplied --go-vcs-url, fail fast rather than
		// silently falling back to a generated go.mod.
		if rebuildCtx != nil && rebuildCtx.GoVCSURL != "" {
			return llb.State{}, err
		}
		log.Debugf("Could not clone source (will generate go.mod): %v", err)
	}

	state = state.Dir(workdir)
	log.Debugf("Working directory: %s", workdir)

	// If we couldn't clone source, generate a minimal go.mod
	if !sourceCloned && buildInfo.ModulePath != "" {
		goMod := r.generateGoMod(buildInfo, updates)
		log.Debugf("Generated go.mod content:\n%s", goMod)
		state = state.File(llb.Mkdir(workdir, 0o755, llb.WithParents(true)))
		state = state.File(
			llb.Mkfile(filepath.Join(workdir, "go.mod"), 0o644, []byte(goMod)),
		)
		log.Debug("Generated go.mod from dependency information")
	}

	goBin := "/usr/local/go/bin/go"

	var goModCfg *gitauth.GoModConfig
	if rebuildCtx != nil {
		goModCfg = rebuildCtx.GoModConfig
	}
	hasPrivateGoMods := goModCfg != nil && !goModCfg.Empty()

	// Helper returning RunOptions for isolated module fetch steps (download, tidy,
	// vendor). Never applied to compilation, discovery, or verification steps.
	// Uses a dedicated fetch-only HOME (/run/copa-git-home) with the secret
	// mounted directly at /run/copa-git-home/.netrc (and NETRC pointing there) so
	// both Go's HTTP client and Git's libcurl transport honor the mounted .netrc
	// without assuming /root/.netrc. Sets GOMODCACHE=/copa-gomodcache so cached
	// private modules stay isolated in the builder stage.
	const isolatedModCacheDir = "/copa-gomodcache"
	const fetchHomeDir = "/run/copa-git-home"
	const netrcMountPath = fetchHomeDir + "/.netrc"
	fetchRunOpts := func(base ...llb.RunOption) []llb.RunOption {
		opts := make([]llb.RunOption, 0, len(base)+8)
		opts = append(opts, base...)
		if hasPrivateGoMods {
			opts = append(opts, llb.AddEnv("GOMODCACHE", isolatedModCacheDir))
			envVars := goModCfg.EnvVars()
			for _, k := range sortedKeys(envVars) {
				opts = append(opts, llb.AddEnv(k, envVars[k]))
			}
			if goModCfg.HasNetrc() {
				opts = append(opts,
					llb.AddSecret(netrcMountPath, llb.SecretID(gitauth.GoModNetrcSecretID), llb.SecretFileOpt(0, 0, 0o400)),
					llb.AddEnv("HOME", fetchHomeDir),
					llb.AddEnv("NETRC", netrcMountPath),
					llb.AddEnv("GIT_TERMINAL_PROMPT", "0"),
				)
			}
		}
		return opts
	}

	// Install git (needed for go mod download)
	state = state.Run(
		llb.Args([]string{"sh", "-c", "apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*"}),
	).Root()

	// Record all scanner-fixed versions as requirements in one edit. Applying
	// them independently with `go get module@version` lets a later update
	// downgrade an earlier one when the modules share dependencies. Requirements
	// are version floors under Go's minimal version selection, so the resolved
	// graph can raise a module when needed while preserving every scanner fix.
	if len(updates) > 0 {
		editArgs, err := buildGoModEditArgs(goBin, updates)
		if err != nil {
			return llb.State{}, err
		}
		for module, version := range updates {
			log.Debugf("Requiring module %s: %s -> >= %s", module, buildInfo.Dependencies[module], normalizeVersion(version))
		}
		state = state.Run(llb.Args(editArgs)).Root()
	}

	// Download the resolved dependencies with retry (network can be flaky).
	// Omit -x when private auth or private Go module config is active so logs stay clean.
	downloadCmd := fmt.Sprintf("%s mod download -x", goBin)
	if authenticatedClone || hasPrivateGoMods {
		downloadCmd = fmt.Sprintf("%s mod download", goBin)
	}
	downloadScript := retryScript(downloadCmd, 3)
	log.Debug("Running go mod download with retry...")
	state = state.Run(
		fetchRunOpts(
			llb.Shlex(fmt.Sprintf("sh -c '%s'", strings.ReplaceAll(downloadScript, "'", "'\"'\"'"))),
			llb.WithProxy(utils.GetProxy()),
		)...,
	).Root()

	// Run mod tidy to sync go.sum after dependency updates.
	// This is needed both for generated go.mod and for cloned source where
	// the resolved graph may include dependencies not in the original go.sum.
	// The -e flag tolerates broken upstream go.mod files (missing transitive
	// packages, stale module paths) so a CVE patch is not blocked by unrelated
	// upstream module hygiene issues. The subsequent `go build` will still
	// fail loudly if the patched module graph cannot produce a working binary.
	{
		log.Debug("Running go mod tidy -e...")
		state = state.Run(
			fetchRunOpts(
				llb.Shlexf("%s mod tidy -e", goBin),
				llb.WithProxy(utils.GetProxy()),
			)...,
		).Root()
	}

	// If source was cloned (may have vendor/), sync vendor directory to match updated go.mod.
	// This prevents "inconsistent vendoring" errors when the project uses vendored dependencies.
	// Handle both regular modules (go mod vendor) and workspaces (go work vendor).
	if sourceCloned {
		log.Debug("Checking for vendor directory and syncing if present...")
		vendorSyncScript := fmt.Sprintf(`
if [ -f vendor/modules.txt ]; then
    echo "Vendor directory detected, syncing..."
    if [ -f go.work ]; then
        %[1]s work vendor 2>/dev/null || echo "WARN: go work vendor failed, continuing without vendor sync"
    else
        %[1]s mod vendor 2>/dev/null || echo "WARN: go mod vendor failed, continuing without vendor sync"
    fi
else
    echo "No vendor directory found, skipping vendor sync"
fi
`, goBin)
		state = state.Run(
			fetchRunOpts(
				llb.Shlex(fmt.Sprintf("sh -c '%s'", strings.ReplaceAll(vendorSyncScript, "'", "'\"'\"'"))),
				llb.WithProxy(utils.GetProxy()),
			)...,
		).Root()
	}

	// Create output directory
	outputDir := filepath.Dir(outputPath)
	log.Debugf("Creating output directory: %s", outputDir)
	state = state.File(llb.Mkdir(outputDir, 0o755, llb.WithParents(true)))

	// Build the binary. When source is cloned, use the discovery script to find
	// the correct main package directory (handles monorepos, non-standard layouts,
	// and binary name mismatches). Otherwise, run the build command directly.
	buildPrefix, mainPkg, err := r.constructBuildCommandParts(buildInfo, goBin, outputPath)
	if err != nil {
		return llb.State{}, fmt.Errorf("unsafe build command: %w", err)
	}

	// Stage 2 isolation: when private Go module config is active, compile and
	// verify with NO secret mounts, NO network access (NetModeNone), and
	// GOPROXY=off against the pre-populated isolated module cache so untrusted
	// discovery/build scripts can never access credentials or exfiltrate private
	// module metadata, and post-build verification (`go version -m`) inherits the
	// same cache (e.g. if a newer Go toolchain was downloaded into GOMODCACHE).
	compileState := state
	compileExtraOpts := []llb.RunOption{llb.WithProxy(utils.GetProxy())}
	if hasPrivateGoMods {
		compileState = compileState.
			Network(llb.NetModeNone).
			AddEnv("GOMODCACHE", isolatedModCacheDir).
			AddEnv("GOPROXY", "off")
		compileExtraOpts = nil
	}

	if sourceCloned {
		binaryName := filepath.Base(outputPath)
		log.Debugf("Using discovery+build script for %s (explicit pkg: %s)", binaryName, mainPkg)

		// Write the build command prefix to a file so the discovery script can
		// read it without shell escaping issues (ldflags often contain quotes).
		compileState = compileState.File(
			llb.Mkfile("/tmp/copa_build_prefix", 0o644, []byte(buildPrefix)),
		)

		// Write OCI image labels to a file so the discovery script can inject
		// version metadata via -ldflags -X when the original binary has no ldflags.
		ociLabelsContent := formatOCILabelsForScript(imageLabels)
		compileState = compileState.File(
			llb.Mkfile("/tmp/copa_oci_labels", 0o644, []byte(ociLabelsContent)),
		)

		compileState = compileState.File(
			llb.Mkfile("/tmp/copa_discover_build.sh", 0o755, []byte(discoverAndBuildScript)),
		)
		runOpts := append([]llb.RunOption{llb.Shlex(fmt.Sprintf("sh /tmp/copa_discover_build.sh %s %s %s", binaryName, outputPath, mainPkg))}, compileExtraOpts...)
		state = compileState.Run(runOpts...).Root()
	} else {
		// No source cloned (generated go.mod). Let the build fail if it can't find the package.
		buildCmd := buildPrefix + " " + mainPkg
		log.Debugf("Build command (no source): %s", buildCmd)
		runOpts := append([]llb.RunOption{llb.Shlex(fmt.Sprintf("sh -c '%s'", strings.ReplaceAll(buildCmd, "'", "'\"'\"'")))}, compileExtraOpts...)
		state = compileState.Run(runOpts...).Root()
	}

	// Verify the rebuilt binary is a valid Go binary.
	verifyScript := fmt.Sprintf(`
if ! %s version -m %s > /dev/null 2>&1; then
  echo "ERROR: rebuilt binary %s is not a valid Go binary"
  exit 1
fi
`, goBin, outputPath, outputPath)
	log.Debug("Verifying rebuilt binary...")
	state = state.File(
		llb.Mkfile("/tmp/copa_verify.sh", 0o755, []byte(verifyScript)),
	)
	state = state.Run(
		llb.Shlex("sh /tmp/copa_verify.sh"),
	).Root()

	return state, nil
}

// generateGoMod generates a go.mod file from build information.
func (r *Rebuilder) generateGoMod(buildInfo *BuildInfo, updates map[string]string) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "module %s\n\n", buildInfo.ModulePath)

	// Normalize Go version to major.minor format (strip patch version)
	// e.g., "1.20.4" -> "1.20"
	goVersion := buildInfo.GoVersion
	if parts := strings.Split(goVersion, "."); len(parts) >= 2 {
		goVersion = parts[0] + "." + parts[1]
	}
	fmt.Fprintf(&sb, "go %s\n\n", goVersion)

	if len(buildInfo.Dependencies) > 0 || len(updates) > 0 {
		sb.WriteString("require (\n")

		for _, module := range sortedKeys(buildInfo.Dependencies) {
			version := buildInfo.Dependencies[module]
			if _, hasUpdate := updates[module]; hasUpdate {
				continue
			}
			if version == "v0.0.0" || version == "(devel)" {
				continue
			}
			fmt.Fprintf(&sb, "\t%s %s\n", module, version)
		}

		for _, module := range sortedKeys(updates) {
			fmt.Fprintf(&sb, "\t%s %s\n", module, normalizeVersion(updates[module]))
		}

		sb.WriteString(")\n")
	}

	return sb.String()
}

// sortedKeys returns the map's keys in ascending order so callers emit build
// steps and file contents deterministically instead of in map iteration order.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// constructBuildCommand constructs a go build command from build info.
func (r *Rebuilder) constructBuildCommand(buildInfo *BuildInfo, goBin string, outputPath string) (string, error) {
	prefix, mainPkg, err := r.constructBuildCommandParts(buildInfo, goBin, outputPath)
	if err != nil {
		return "", err
	}
	return prefix + " " + mainPkg, nil
}

// constructBuildCommandParts returns the build command prefix and main package separately.
// The prefix contains everything except the main package argument.
func (r *Rebuilder) constructBuildCommandParts(buildInfo *BuildInfo, goBin string, outputPath string) (string, string, error) {
	// Validate all values sourced from untrusted binary metadata before shell interpolation.
	if goos, ok := buildInfo.BuildArgs["GOOS"]; ok {
		if err := validateShellSafeStrict(goos, "GOOS"); err != nil {
			return "", "", err
		}
	}
	if goarch, ok := buildInfo.BuildArgs["GOARCH"]; ok {
		if err := validateShellSafeStrict(goarch, "GOARCH"); err != nil {
			return "", "", err
		}
	}
	for _, flag := range buildInfo.BuildFlags {
		if err := validateShellSafe(flag, "build flag"); err != nil {
			return "", "", err
		}
	}
	if buildInfo.MainPackage != "" {
		if err := validateShellSafeStrict(buildInfo.MainPackage, "main package"); err != nil {
			return "", "", err
		}
	}

	var parts []string

	if !buildInfo.CGOEnabled {
		parts = append(parts, "CGO_ENABLED=0")
	} else {
		parts = append(parts, "CGO_ENABLED=1")
	}

	if goos, ok := buildInfo.BuildArgs["GOOS"]; ok && goos != "" {
		parts = append(parts, fmt.Sprintf("GOOS=%s", goos))
	}
	if goarch, ok := buildInfo.BuildArgs["GOARCH"]; ok && goarch != "" {
		parts = append(parts, fmt.Sprintf("GOARCH=%s", goarch))
	}

	parts = append(parts, goBin, "build")

	if outputPath != "" {
		parts = append(parts, "-o", outputPath)
	}

	// Quote build flags that contain spaces (e.g. "-ldflags=-s -w -X main.version=1.0")
	// so that shell eval doesn't word-split them into separate arguments.
	for _, flag := range buildInfo.BuildFlags {
		if strings.Contains(flag, " ") {
			parts = append(parts, "'"+strings.ReplaceAll(flag, "'", "'\"'\"'")+"'")
		} else {
			parts = append(parts, flag)
		}
	}

	mainPkg := buildInfo.MainPackage
	if mainPkg == "" {
		mainPkg = "."
	}

	return strings.Join(parts, " "), mainPkg, nil
}

// String returns string representation of RebuildStrategy.
func (s RebuildStrategy) String() string {
	switch s {
	case RebuildStrategyAuto:
		return "auto"
	case RebuildStrategyHeuristic:
		return "heuristic"
	case RebuildStrategyNone:
		return "none"
	default:
		return "unknown"
	}
}

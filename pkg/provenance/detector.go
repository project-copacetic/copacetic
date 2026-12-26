package provenance

import (
	"bufio"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/frontend/gateway/client"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"
	"golang.org/x/mod/semver"
)

const (
	// golangToolingImage is the full image reference for running go version -m.
	golangToolingImage = "golang:" + golangToolingTag
	// outputDir is where the detection results are written.
	outputDir = "/copa-detect"
	// outputFile is the file containing go version -m output.
	outputFile = "/copa-detect/binaries.txt"
)

// Detector detects Go binaries in container images using `go version -m`.
type Detector struct{}

// NewDetector creates a new binary detector.
func NewDetector() *Detector {
	return &Detector{}
}

// stripOuterQuotes removes balanced surrounding double or single quotes from a string.
// `go version -m` reports build setting values like ldflags with embedded outer quotes
// (e.g. `"-s -w -X main.version=1.0"`), but they should be passed to `go build` without
// literal quotes, otherwise go rejects the flag.
func stripOuterQuotes(s string) string {
	if len(s) < 2 {
		return s
	}
	if unquoted, err := strconv.Unquote(s); err == nil && s[0] == '"' {
		return unquoted
	}
	first, last := s[0], s[len(s)-1]
	if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// DetectGoBinaries detects all Go binaries in an image using a single BuildKit operation.
// It mounts the target image and runs `go version -m` on the executables in common
// binary locations and on reportedPaths, wherever those are.
func (d *Detector) DetectGoBinaries(
	ctx context.Context,
	gwClient client.Client,
	targetState *llb.State,
	platform *specs.Platform,
	reportedPaths []string,
) ([]*BinaryInfo, error) {
	if gwClient == nil {
		return nil, fmt.Errorf("gateway client is nil")
	}
	if targetState == nil {
		return nil, fmt.Errorf("target state is nil")
	}

	log.Debug("Detecting Go binaries in image using go version -m")
	if platform != nil {
		log.Debugf("Target platform: %s/%s", platform.OS, platform.Architecture)
	}

	// Create tooling image with Go installed, using the target platform
	var tooling llb.State
	if platform != nil {
		tooling = llb.Image(golangToolingImage, llb.Platform(*platform))
	} else {
		tooling = llb.Image(golangToolingImage)
	}

	// Create output directory
	tooling = tooling.File(llb.Mkdir(outputDir, 0o755))

	// Script that finds executables and runs go version -m on all of them.
	// Uses a helper script invoked via find -exec to safely handle filenames
	// with spaces, newlines, or special characters. POSIX sh compatible
	// (works in busybox ash on Alpine).
	script := fmt.Sprintf(`
OUTPUT=%s
GO_BIN=/usr/local/go/bin/go

# Create a helper script for processing individual binaries.
# find -exec invokes this with the filename as a single argument,
# which is safe against word splitting and glob expansion.
HELPER=/copa-detect/process.sh
cat > "$HELPER" << 'ENDHELPER'
#!/bin/sh
bin="$1"
OUTPUT="$2"
GO_BIN="$3"
NAME="${4:-${bin#/target}}"
if [ -n "$bin" ] && [ -f "$bin" ]; then
    printf '=== BINARY: %%s ===\n' "$NAME" >> "$OUTPUT"
    filemode=$(stat -c '%%a' "$bin" 2>/dev/null || stat -f '%%Lp' "$bin" 2>/dev/null || echo "755")
    fileowner=$(stat -c '%%u:%%g' "$bin" 2>/dev/null || echo "0:0")
    printf '=== FILEMODE: %%s ===\n' "$filemode" >> "$OUTPUT"
    printf '=== FILEOWNER: %%s ===\n' "$fileowner" >> "$OUTPUT"
    $GO_BIN version -m "$bin" >> "$OUTPUT" 2>&1 || echo "NOT_GO_BINARY" >> "$OUTPUT"
    echo "" >> "$OUTPUT"
fi
ENDHELPER
chmod +x "$HELPER"

# Check root directory first (common for distroless single-binary containers).
# Shell glob expansion handles filenames with spaces correctly.
for f in /target/*; do
    if [ -f "$f" ]; then
        "$HELPER" "$f" "$OUTPUT" "$GO_BIN"
    fi
done

# Find executables in common binary locations.
# find -exec passes each filename as a single argument to the helper script,
# preventing word splitting and glob expansion attacks from crafted filenames.
for dir in /target/usr/local/bin /target/usr/bin /target/bin /target/sbin /target/usr/sbin /target/app /target/opt /target/go/bin /target/usr/share; do
    if [ -d "$dir" ]; then
        find "$dir" -type f -perm /0111 -exec "$HELPER" {} "$OUTPUT" "$GO_BIN" \; 2>/dev/null
    fi
done

# resolve follows symlinks in the path of a file as in the image, so that an absolute one
# starts at the root of the image and none leaves it.
resolve() {
    rest="$1" cur="" links=0
    while [ -n "$rest" ]; do
        name="${rest%%%%/*}"
        case "$rest" in */*) rest="${rest#*/}" ;; *) rest="" ;; esac
        case "$name" in
            ""|.) continue ;;
            ..) cur="${cur%%/*}"; continue ;;
        esac
        if [ -L "/target$cur/$name" ]; then
            links=$((links + 1))
            if [ "$links" -gt 40 ]; then return 1; fi
            link="$(readlink "/target$cur/$name")"
            case "$link" in /*) cur="" ;; esac
            rest="$link/$rest"
        else
            cur="$cur/$name"
        fi
    done
    printf '%%s\n' "$cur"
}

# Binaries named by the report can be anywhere.
for f in "$@"; do
    if file="$(resolve "$f")"; then "$HELPER" "/target$file" "$OUTPUT" "$GO_BIN" "$f"; fi
done

# Ensure file exists even if no binaries found
touch "$OUTPUT"
`, outputFile)

	var scanPaths []string
	for _, p := range reportedPaths {
		if p = path.Clean("/" + p); !strings.ContainsAny(p, "\r\n\x00") {
			scanPaths = append(scanPaths, p)
		}
	}

	// Run the detection script with target image mounted at /target
	execState := tooling.Run(
		llb.Args(append([]string{"sh", "-c", script, "copa-detect"}, scanPaths...)),
		llb.AddMount("/target", *targetState, llb.Readonly),
	).Root()

	// Solve to get the result
	log.Debug("Marshaling detection state...")
	def, err := execState.Marshal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal detector state: %w", err)
	}

	log.Debug("Running binary detection in BuildKit...")
	res, err := gwClient.Solve(ctx, client.SolveRequest{
		Definition: def.ToPB(),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to run binary detection (go version -m): %w. This may indicate the tooling image %s is not available for the target platform", err, golangToolingImage)
	}

	// Read the output file
	ref, err := res.SingleRef()
	if err != nil {
		return nil, fmt.Errorf("failed to get result reference from BuildKit: %w", err)
	}

	log.Debugf("Reading detection output from %s...", outputFile)
	outputBytes, err := ref.ReadFile(ctx, client.ReadRequest{
		Filename: outputFile,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read detector output file %s: %w", outputFile, err)
	}

	// Debug: log the raw output
	log.Debugf("Binary detection raw output (%d bytes):\n%s", len(outputBytes), string(outputBytes))

	// Parse the output
	binaries := uniqueByPath(d.parseGoVersionOutput(string(outputBytes)))

	if len(binaries) == 0 {
		log.Debug("No Go binaries detected in the image")
	} else {
		log.Debugf("Detected %d Go binaries in image", len(binaries))
		for _, bi := range binaries {
			log.Debugf("  Binary: %s (Go %s, module: %s)", bi.Path, bi.GoVersion, bi.ModulePath)
		}
	}
	return binaries, nil
}

// uniqueByPath keeps the first entry for each path: a reported binary can also be
// in one of the common locations.
func uniqueByPath(binaries []*BinaryInfo) []*BinaryInfo {
	seen := make(map[string]bool, len(binaries))
	return slices.DeleteFunc(binaries, func(b *BinaryInfo) bool {
		dup := seen[b.Path]
		seen[b.Path] = true
		return dup
	})
}

// parseGoVersionOutput parses the output of `go version -m` for multiple binaries.
func (d *Detector) parseGoVersionOutput(output string) []*BinaryInfo {
	var binaries []*BinaryInfo
	var current *BinaryInfo
	lastDep := "" // module of the previous line, if that was a dep line

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()

		// New binary section
		if strings.HasPrefix(line, "=== BINARY: ") {
			// Save previous binary if it was valid
			if current != nil && current.GoVersion != "" {
				binaries = append(binaries, current)
			}
			// Start new binary
			current = &BinaryInfo{
				Path:          strings.TrimSuffix(strings.TrimPrefix(line, "=== BINARY: "), " ==="),
				Dependencies:  make(map[string]string),
				BuildSettings: make(map[string]string),
				VCS:           make(map[string]string),
			}
			continue
		}

		// File mode (e.g., "=== FILEMODE: 755 ===")
		if strings.HasPrefix(line, "=== FILEMODE: ") && current != nil {
			current.FileMode = strings.TrimSuffix(strings.TrimPrefix(line, "=== FILEMODE: "), " ===")
			continue
		}

		// File ownership (e.g., "=== FILEOWNER: 0:0 ===")
		if strings.HasPrefix(line, "=== FILEOWNER: ") && current != nil {
			current.FileOwner = strings.TrimSuffix(strings.TrimPrefix(line, "=== FILEOWNER: "), " ===")
			continue
		}

		// Skip if not currently parsing a binary
		if current == nil {
			continue
		}

		// Not a Go binary
		if line == "NOT_GO_BINARY" {
			current = nil
			continue
		}

		// Parse go version line (e.g., "/path/to/bin: go1.21.5")
		if strings.Contains(line, ": go1.") || strings.Contains(line, ": go2.") {
			parts := strings.SplitN(line, ": ", 2)
			if len(parts) == 2 {
				current.GoVersion = parts[1]
			}
			continue
		}

		// Parse indented lines (path, mod, dep, build)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		replaced := lastDep
		lastDep = ""
		switch fields[0] {
		case "path":
			current.ModulePath = fields[1]
		case "mod":
			if len(fields) >= 2 {
				current.Main = fields[1]
				if len(fields) >= 3 {
					current.Main += "@" + fields[2]
				}
			}
		case "dep":
			if len(fields) >= 3 {
				current.Dependencies[fields[1]] = fields[2]
				lastDep = fields[1]
			}
		case "=>":
			// The code comes from the replacement, not from the module above it.
			// Local replacements have no version and prove nothing.
			if replaced != "" {
				delete(current.Dependencies, replaced)
				versioned := len(fields) >= 3 && semver.IsValid(fields[2])
				if versioned {
					current.Dependencies[fields[1]] = fields[2]
				}
				if !versioned || fields[1] != replaced {
					if current.Replaced == nil {
						current.Replaced = make(map[string]string)
					}
					current.Replaced[replaced] = fields[1]
				}
			}
		case "build":
			// Build settings come as key=value pairs
			if len(fields) >= 2 {
				kv := strings.SplitN(fields[1], "=", 2)
				if len(kv) == 2 {
					key := kv[0]
					value := kv[1]
					// Handle multi-word values (like ldflags)
					if len(fields) > 2 {
						value = strings.Join(fields[1:], " ")
						value = strings.TrimPrefix(value, key+"=")
					}
					// Separate VCS info
					if strings.HasPrefix(key, "vcs") {
						current.VCS[key] = value
					} else {
						current.BuildSettings[key] = value
					}
				} else {
					// Single value like "-buildmode=exe" -> key="-buildmode", value="exe"
					current.BuildSettings[fields[1]] = ""
				}
			}
		}
	}

	// Don't forget the last binary
	if current != nil && current.GoVersion != "" {
		binaries = append(binaries, current)
	}

	return binaries
}

// ConvertBinaryInfoToBuildInfo converts detected binary info to BuildInfo for rebuilding.
func (d *Detector) ConvertBinaryInfoToBuildInfo(bi *BinaryInfo) *BuildInfo {
	return d.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
}

// ConvertBinaryInfoToBuildInfoWithLabels converts detected binary info to BuildInfo,
// using OCI image labels as fallback when VCS info is missing (e.g. binaries built with -trimpath).
func (d *Detector) ConvertBinaryInfoToBuildInfoWithLabels(bi *BinaryInfo, imageLabels map[string]string) *BuildInfo {
	if bi == nil {
		return nil
	}

	// Extract the module root from the Main field (e.g., "github.com/prometheus/alertmanager@v0.26.0"
	// or "github.com/prometheus/alertmanager@(devel)"). The ModulePath from go version -m's "path" line
	// is the main package import path, which may be a subdirectory of the module (e.g., .../cmd/amtool).
	modulePath := bi.ModulePath
	if bi.Main != "" {
		moduleRoot := strings.Split(bi.Main, "@")[0]
		if moduleRoot != "" {
			modulePath = moduleRoot
		}
	}

	buildInfo := &BuildInfo{
		GoVersion:    strings.TrimPrefix(bi.GoVersion, "go"),
		ModulePath:   modulePath,
		Dependencies: bi.Dependencies,
		BuildArgs:    make(map[string]string),
	}

	// Derive MainPackage if the binary's import path differs from the module root.
	// e.g., import path "github.com/prometheus/alertmanager/cmd/amtool" with module root
	// "github.com/prometheus/alertmanager" → MainPackage = "./cmd/amtool"
	if bi.ModulePath != "" && modulePath != "" && bi.ModulePath != modulePath &&
		strings.HasPrefix(bi.ModulePath, modulePath+"/") {
		buildInfo.MainPackage = "./" + strings.TrimPrefix(bi.ModulePath, modulePath+"/")
	}

	// Extract CGO setting
	if cgo, ok := bi.BuildSettings["CGO_ENABLED"]; ok {
		buildInfo.CGOEnabled = cgo == "1"
	}

	// Extract GOOS/GOARCH
	if goos, ok := bi.BuildSettings["GOOS"]; ok {
		buildInfo.BuildArgs["GOOS"] = goos
	}
	if goarch, ok := bi.BuildSettings["GOARCH"]; ok {
		buildInfo.BuildArgs["GOARCH"] = goarch
	}

	// Extract ldflags if present.
	// `go version -m` reports ldflags with literal outer quotes (e.g. `"-s -w -X ..."`).
	// Strip them so the value is passed to `go build` as a plain flag value, otherwise
	// go rejects the flag with "parameter may not start with quote character".
	if ldflags, ok := bi.BuildSettings["-ldflags"]; ok {
		buildInfo.BuildFlags = append(buildInfo.BuildFlags, "-ldflags="+stripOuterQuotes(ldflags))
	}
	// Preserve -trimpath if the original binary was built with it
	if trimpath, ok := bi.BuildSettings["-trimpath"]; ok && trimpath == "true" {
		buildInfo.BuildFlags = append(buildInfo.BuildFlags, "-trimpath")
	}

	carrySettings(buildInfo, bi.Path, bi.BuildSettings)

	// If the original binary had no VCS info, add -buildvcs=false to prevent
	// Go from embedding pseudo-versions from the cloned git repo
	if _, hasVCS := bi.VCS["vcs.revision"]; !hasVCS {
		buildInfo.BuildFlags = append(buildInfo.BuildFlags, "-buildvcs=false")
	}

	// Extract VCS info for source identification
	if rev, ok := bi.VCS["vcs.revision"]; ok {
		buildInfo.BuildArgs["_sourceCommit"] = rev
	}

	// Derive source repository from module path
	if buildInfo.ModulePath != "" {
		repoURL, _ := deriveRepoFromModulePath(buildInfo.ModulePath)
		if repoURL != "" {
			buildInfo.BuildArgs["_sourceRepo"] = repoURL
		}
	}

	// Fall back to OCI image labels when VCS info is missing (e.g. -trimpath builds).
	if imageLabels != nil {
		if buildInfo.BuildArgs["_sourceCommit"] == "" {
			if rev, ok := imageLabels["org.opencontainers.image.revision"]; ok && rev != "" {
				buildInfo.BuildArgs["_sourceCommit"] = rev
				log.Infof("Using OCI label org.opencontainers.image.revision as source commit: %s", rev)
			}
		}
		if buildInfo.BuildArgs["_sourceRepo"] == "" {
			if src, ok := imageLabels["org.opencontainers.image.source"]; ok && src != "" {
				buildInfo.BuildArgs["_sourceRepo"] = src
				log.Infof("Using OCI label org.opencontainers.image.source as source repo: %s", src)
			}
		}
	}

	log.Debugf("Converted binary info: Go %s, module %s, mainPkg=%s, CGO=%v, commit=%s",
		buildInfo.GoVersion, buildInfo.ModulePath, buildInfo.MainPackage, buildInfo.CGOEnabled,
		buildInfo.BuildArgs["_sourceCommit"])

	return buildInfo
}

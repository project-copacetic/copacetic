package provenance

import (
	"fmt"
	"go/version"
	"regexp"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// goReleasePattern matches a Go release at the start of a version string, in the
// toolchain spelling (go1.21.5, go1.22rc1) or the semver-like one that
// vulnerability databases use (v1.21.5, 1.22.0-rc.1).
var goReleasePattern = regexp.MustCompile(`^(?:go|v)?(1\.\d+)(\.\d+)?(?:-?(rc|beta)\.?(\d+))?(?:[-+ ].*)?$`)

// ParseGoRelease returns the Go release named by s in the form go/version uses,
// such as "go1.21.5" or "go1.22rc1". Vendor and experiment suffixes, as in
// "go1.21.5 X:boringcrypto" or "go1.21.9 (Red Hat 1.21.9-1.el9_4)", do not name a
// different release and are dropped. It returns "" when s names no release.
func ParseGoRelease(s string) string {
	m := goReleasePattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return ""
	}
	release := "go" + m[1]
	if m[3] != "" {
		// A prerelease belongs to the language version: 1.22.0-rc.1 is go1.22rc1.
		release += m[3] + m[4]
	} else {
		release += m[2]
	}
	if !version.IsValid(release) {
		return ""
	}
	return release
}

// localToolchain is the GOTOOLCHAIN value that forbids switching to another release.
const localToolchain = "local"

// goToolchain says which Go toolchain compiles a rebuilt binary.
type goToolchain struct {
	// env is the GOTOOLCHAIN value for the build. If it is empty, release compiles the
	// binary, or a newer one if chooseToolchainScript finds that the modules need it.
	env string
	// image is the image whose Go installation compiles the binary, or "" for the
	// Go of the tooling image that resolves the dependencies.
	image string
	// release is the oldest release the build may use, or "" when it is the
	// tooling image's own.
	release string
}

// selectToolchain applies --toolchain-patch-level to the Go version a binary was
// built with. Without a level the binary keeps its release unless the updated module
// graph requires a newer one.
func selectToolchain(goVersion, patchLevel string) (goToolchain, error) {
	release := ParseGoRelease(goVersion)
	switch patchLevel {
	case utils.PatchTypeMinor, utils.PatchTypeMajor:
		// There is no Go 2, so both mean the latest Go 1 release.
		return goToolchain{env: localToolchain}, nil
	case utils.PatchTypePatch:
		if release == "" {
			return goToolchain{}, fmt.Errorf("cannot stay within the minor version of an unknown Go version %q; use --toolchain-patch-level=minor to build with the latest Go", goVersion)
		}
		lang := version.Lang(release)
		return goToolchain{env: localToolchain, image: "golang:" + strings.TrimPrefix(lang, "go"), release: lang}, nil
	case "":
		if release == "" {
			log.Warnf("The Go version of the original binary is unknown (%q); rebuilding with the latest Go", goVersion)
			return goToolchain{env: localToolchain}, nil
		}
		return goToolchain{release: release}, nil
	default:
		return goToolchain{}, fmt.Errorf("unknown toolchain patch level %q", patchLevel)
	}
}

// chosenToolchainFile holds the GOTOOLCHAIN value found by chooseToolchainScript.
const chosenToolchainFile = "/tmp/copa_toolchain"

// dropToolchainScript removes the toolchain lines that apply to the module in the
// current directory, whose workspace can be in a directory above it.
const dropToolchainScript = `set -e
if [ -f go.mod ]; then "$1" mod edit -toolchain=none; fi
dir=$PWD
while [ ! -f "$dir/go.work" ]; do
  if [ "$dir" = / ]; then exit 0; fi
  dir=$(dirname "$dir")
done
"$1" work edit -toolchain=none "$dir/go.work"`

// chooseToolchainScript finds the release that compiles the module in the current
// directory. $1 is the go command and $2 the release of the original binary. The go
// command itself says whether the go line, which "go mod tidy" raises as far as the
// dependencies need, asks for a newer one. That names the first patch release of a
// minor version, so take the latest one instead of adding vulnerabilities it has fixed.
const chooseToolchainScript = `set -e
selected=$(GOTOOLCHAIN="$2+auto" "$1" env GOVERSION)
if [ "$selected" != "$2" ]; then
  minor=$(echo "$selected" | sed -E 's/^go([0-9]+\.[0-9]+).*/\1/')
  latest=$(cd / && GOTOOLCHAIN=local "$1" list -m -versions go | tr ' ' '\n' | grep "^$minor\.[0-9]*$" | tail -1)
  if [ -n "$latest" ]; then selected="go$latest"; fi
  echo "Copa: the updated modules need Go $minor, building with $selected instead of $2"
fi
echo "$selected" > ` + chosenToolchainFile + `
`

// supportsBuildVCS reports whether every release the build may use knows the
// -buildvcs flag, added in Go 1.18.
func (t goToolchain) supportsBuildVCS() bool {
	return t.release == "" || version.Compare(t.release, "go1.18") >= 0
}

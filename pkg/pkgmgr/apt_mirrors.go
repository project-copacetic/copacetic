package pkgmgr

import (
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/moby/buildkit/client/llb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
)

//go:embed scripts/apt_mirrors.sh
var aptMirrorsScript string

const aptHostLabel = `[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?`

var (
	aptHostName   = regexp.MustCompile(`^` + aptHostLabel + `(\.` + aptHostLabel + `)*$`)
	aptMirrorPath = regexp.MustCompile(`^[/a-zA-Z0-9._~+-]*$`)
)

func validAPTHost(host string) bool {
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	return aptHostName.MatchString(name)
}

// ValidateAPTMirrors checks host-to-base-URL mappings before they reach BuildKit.
// Do not echo invalid values: they may contain credentials.
func ValidateAPTMirrors(mirrors []string) error {
	seen := make(map[string]bool, len(mirrors))
	for _, mapping := range mirrors {
		host, base, ok := strings.Cut(mapping, "=")
		if !ok || !validAPTHost(host) {
			return fmt.Errorf("invalid --apt-mirror: expected HOST=URL, e.g. deb.debian.org=https://mirror.example.com")
		}
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !validAPTHost(u.Host) || u.User != nil ||
			strings.ContainsAny(base, "?#") || !aptMirrorPath.MatchString(u.EscapedPath()) {
			return fmt.Errorf("invalid --apt-mirror for %s: use an HTTP(S) base URL without credentials, query or fragment", host)
		}
		host = strings.ToLower(host)
		if seen[host] {
			return fmt.Errorf("duplicate --apt-mirror for %s", host)
		}
		seen[host] = true
	}
	return nil
}

// withAPTMirrors runs before the first apt-get update, on the tooling image or
// on the working state used as the lower side of the patch diff. The original
// image, not this state, remains the base of the exported patch.
func (dm *dpkgManager) withAPTMirrors(state *llb.State) llb.State {
	if len(dm.aptMirrors) == 0 {
		return *state
	}
	return state.Run(
		llb.Dir("/etc/apt"),
		llb.AddEnv("COPA_APT_MIRRORS", strings.Join(dm.aptMirrors, "\n")),
		buildkit.Sh(aptMirrorsScript),
		llb.WithCustomName("Configuring temporary APT mirrors"),
	).Root()
}

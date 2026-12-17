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

//go:embed scripts/repo_mirrors.sh
var repoMirrorsScript string

const repoHostLabel = `[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?`

var (
	repoHostName   = regexp.MustCompile(`^` + repoHostLabel + `(\.` + repoHostLabel + `)*$`)
	repoMirrorPath = regexp.MustCompile(`^[/a-zA-Z0-9._~+-]*$`)
)

func validRepoHost(host string) bool {
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	return repoHostName.MatchString(name)
}

// ValidateRepoMirrors checks host-to-base-URL mappings before they reach BuildKit.
// Do not echo invalid values: they may contain credentials.
func ValidateRepoMirrors(mirrors []string) error {
	_, err := parseRepoMirrors(mirrors)
	return err
}

func parseRepoMirrors(mirrors []string) (string, error) {
	var rules []string
	seen := make(map[string]bool, len(mirrors))
	for _, mapping := range mirrors {
		host, base, ok := strings.Cut(mapping, "=")
		if !ok || !validRepoHost(host) {
			return "", fmt.Errorf("invalid --repo-mirror: expected HOST=URL, e.g. deb.debian.org=https://mirror.example.com")
		}
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !validRepoHost(u.Host) || u.User != nil ||
			strings.ContainsAny(base, "?#") || !repoMirrorPath.MatchString(u.EscapedPath()) {
			return "", fmt.Errorf("invalid --repo-mirror for %s: use an HTTP(S) base URL without credentials, query or fragment", host)
		}
		host = strings.ToLower(host)
		if seen[host] {
			return "", fmt.Errorf("duplicate --repo-mirror for %s", host)
		}
		seen[host] = true
		rules = append(rules, host+"="+strings.TrimRight(base, "/"))
	}
	return strings.Join(rules, "\n"), nil
}

// Run the rewrite only in tooling or in the working state below the patch diff.
// No repository contents need to leave the BuildKit worker.
type repoMirrors struct {
	format string
	rules  string
}

func (m repoMirrors) apply(state *llb.State) llb.State {
	return m.applyAt(state, "/")
}

func (m repoMirrors) applyAt(state *llb.State, root string) llb.State {
	if m.rules == "" {
		return *state
	}
	return state.Run(
		llb.Dir(root),
		llb.AddEnv("COPA_REPO_FORMAT", m.format),
		llb.AddEnv("COPA_REPO_MIRRORS", m.rules),
		buildkit.Sh(repoMirrorsScript),
		llb.WithCustomName("Configuring temporary package repository mirrors"),
	).Root()
}

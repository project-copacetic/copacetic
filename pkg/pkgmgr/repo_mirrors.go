package pkgmgr

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/moby/buildkit/client/llb"
)

//go:embed scripts/repo_mirrors.sh
var repoMirrorsScript string

// Only HTTP(S) base URLs with a simple path are safe as repository tokens.
// Capture ports separately for the numeric range check.
const (
	repoHostLabel = `[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?`
	repoHost      = repoHostLabel + `(?:\.` + repoHostLabel + `)*(?::([0-9]+))?`
)

var mirrorRule = regexp.MustCompile(`^` + repoHost + `=(?i:http)[Ss]?://` + repoHost + `(?:/[a-zA-Z0-9._~+/-]*)?$`)

// ValidateRepoMirrors checks host-to-base-URL mappings before they reach BuildKit.
// Do not echo invalid values: they may contain credentials.
func ValidateRepoMirrors(mirrors []string) error {
	_, err := parseRepoMirrors(mirrors)
	return err
}

func parseRepoMirrors(mirrors []string) (string, error) {
	rules := make([]string, 0, len(mirrors))
	seen := make(map[string]bool, len(mirrors))
	for _, mapping := range mirrors {
		match := mirrorRule.FindStringSubmatch(mapping)
		if match == nil {
			return "", fmt.Errorf("invalid --repo-mirror: expected HOST=HTTP(S) URL without credentials, query or fragment, e.g. deb.debian.org=https://mirror.example.com")
		}
		for _, port := range match[1:] {
			if port == "" {
				continue
			}
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				return "", fmt.Errorf("invalid --repo-mirror: port must be between 1 and 65535")
			}
		}
		host, base, _ := strings.Cut(mapping, "=")
		host = strings.ToLower(host)
		if seen[host] {
			return "", fmt.Errorf("duplicate --repo-mirror for %s", host)
		}
		seen[host] = true
		rules = append(rules, host+"="+strings.TrimRight(base, "/"))
	}
	return strings.Join(rules, "\n"), nil
}

type repoMirrors struct {
	format string
	rules  string
}

// Run the rewrite and the first repository access in one BuildKit exec. Pass
// rules as data, not shell code. A standalone rewrite is needed when the
// next command changes the exported filesystem (notably native RPM installs).
func (m repoMirrors) command(root string, args ...string) llb.RunOption {
	if m.rules != "" {
		args = append([]string{shellPath, "-c", repoMirrorsScript, "copa-mirrors", root, m.format, m.rules}, args...)
	}
	return llb.Args(args)
}

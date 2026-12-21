package pkgmgr

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/moby/buildkit/client/llb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	log "github.com/sirupsen/logrus"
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
	format  string
	rules   string
	reports []llb.State
}

const mirrorUsageDir = "/copa-repo-usage"

// Keep matches on a separate scratch mount: progress logs can be hidden or
// cached, and neither the target filesystem nor the patch should contain them.
func (m *repoMirrors) run(base *llb.State, root string, args []string, opts ...llb.RunOption) llb.ExecState {
	if m.rules == "" {
		return base.Run(append(opts, llb.Args(args))...)
	}
	args = append([]string{shellPath, "-c", repoMirrorsScript, "copa-mirrors", root, m.format, m.rules, mirrorUsageDir + "/hosts"}, args...)
	run := base.Run(append(opts, llb.Args(args))...)
	m.reports = append(m.reports, run.AddMount(mirrorUsageDir, llb.Scratch()))
	return run
}

type mirrorUsageKey struct{}

type mirrorUsage struct {
	mu         sync.Mutex
	matched    map[string]bool
	incomplete bool
}

// WithRepoMirrorWarnings shares matches across all images and platforms of one
// CLI invocation. Defer the returned function until all patch workers finish.
func WithRepoMirrorWarnings(ctx context.Context, rules []string) (context.Context, func()) {
	if len(rules) == 0 || ctx.Value(mirrorUsageKey{}) != nil {
		return ctx, func() {}
	}
	u := &mirrorUsage{}
	return context.WithValue(ctx, mirrorUsageKey{}, u), func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.incomplete || u.matched == nil {
			return
		}
		for _, rule := range rules {
			host, _, _ := strings.Cut(rule, "=")
			if !u.matched[strings.ToLower(host)] {
				log.Warnf("Repository mirror rule for %s did not match any configured repository", host)
			}
		}
	}
}

// Read only after successful execution, including the no-updates case. Never
// retry failed package commands just to collect diagnostics.
func (m *repoMirrors) collect(ctx context.Context, cfg *buildkit.Config, installErr *error) {
	if len(m.reports) == 0 {
		return
	}
	reports := m.reports
	m.reports = nil
	u, ok := ctx.Value(mirrorUsageKey{}).(*mirrorUsage)
	if !ok {
		return
	}

	var matches []string
	complete := *installErr == nil || errors.Is(*installErr, types.ErrNoUpdatesFound)
	if complete {
		for i := range reports {
			// One line per distinct mapped host is always shorter than the rules.
			data, err := buildkit.ExtractFileFromStateWithLimit(ctx, cfg.Client, &reports[i], "/hosts", int64(len(m.rules)))
			if err != nil {
				log.Warnf("Could not determine repository mirror usage: %v", err)
				complete = false
				break
			}
			matches = append(matches, strings.Fields(string(data))...)
		}
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if !complete {
		u.incomplete = true
		return
	}
	if u.matched == nil {
		u.matched = make(map[string]bool)
	}
	for _, host := range matches {
		u.matched[host] = true
	}
}

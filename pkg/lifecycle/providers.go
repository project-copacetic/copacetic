package lifecycle

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

const (
	endOfLifeName = "endoflife"
	depsDevName   = "depsdev"
	noneName      = "none"
)

var providerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

// Run owns provider selection, caches and reports for exactly one invocation.
type Run struct {
	selected []*cachedProvider
	mu       sync.Mutex
	results  []*Result
}

func NewRun(names []string, baseURL string, exitOnEOL bool) (*Run, error) {
	if len(names) == 0 {
		names = []string{endOfLifeName}
	}
	run := new(Run)
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(strings.Join(names, ","), ",") {
		name := strings.TrimSpace(raw)
		if !providerNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid lifecycle provider name %q: must match %s", name, providerNamePattern)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		var impl LifecycleProvider
		switch name {
		case noneName:
			continue
		case endOfLifeName:
			var err error
			impl, err = newEndOfLife(baseURL)
			if err != nil {
				return nil, err
			}
		case depsDevName:
			impl = newDepsDev()
		default:
			if _, err := exec.LookPath("copa-lifecycle-" + name); err != nil {
				return nil, fmt.Errorf("find lifecycle provider %q: %w", name, err)
			}
			impl = plugin(name)
		}
		run.selected = append(run.selected, newCachedProvider(name, impl))
	}
	if seen[noneName] && len(seen) > 1 {
		return nil, fmt.Errorf("lifecycle provider none cannot be combined with other providers")
	}
	if exitOnEOL && !slices.ContainsFunc(run.selected, func(p *cachedProvider) bool { return p.name != depsDevName }) {
		return nil, fmt.Errorf("--exit-on-eol requires a lifecycle provider that checks operating systems")
	}
	if baseURL != "" && !seen[endOfLifeName] {
		log.Warn("Ignoring --eol-api-url because the endoflife lifecycle provider is not selected")
	}
	return run, nil
}

func (run *Run) Disabled() bool { return len(run.selected) == 0 }

// RememberPrivate protects later images even when a conflicting scanner
// entry was rejected and will never appear in a provider batch.
func (run *Run) RememberPrivate(key string) {
	for _, provider := range run.selected {
		if p, ok := provider.impl.(*depsDevProvider); ok {
			p.private.Store(key, true)
		}
	}
}

// Providers run concurrently; answers retain selection order.
func (run *Run) Lookup(ctx context.Context, b Batch) LookupResult {
	results := make([]LookupResult, len(run.selected))
	var wg sync.WaitGroup
	for i, p := range run.selected {
		batch := b
		batch.APIVersion = APIVersion
		if p.name == depsDevName {
			batch.Components = slices.DeleteFunc(slices.Clone(b.Components), func(c Component) bool { return c.Type != Library && c.Type != OSPackage })
		}
		if len(batch.Components) > 0 {
			wg.Go(func() { results[i] = p.lookup(ctx, batch) })
		}
	}
	wg.Wait()
	out := LookupResult{APIVersion: APIVersion}
	for _, r := range results {
		out.Findings = append(out.Findings, r.Findings...)
		out.Errors = append(out.Errors, r.Errors...)
	}
	return out
}

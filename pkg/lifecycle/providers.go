package lifecycle

import (
	"context"
	"fmt"
	"regexp"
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

// Providers owns the selected providers and their caches for one invocation.
// It is safe to share across concurrent image assessments.
type Providers struct {
	selected []*cachedProvider
}

func NewProviders(names []string, baseURL string, exitOnEOL bool) (*Providers, error) {
	if len(names) == 0 {
		names = []string{endOfLifeName}
	}
	var ordered []string
	seen := make(map[string]bool)
	for _, group := range names {
		for name := range strings.SplitSeq(group, ",") {
			name = strings.TrimSpace(name)
			if !providerNamePattern.MatchString(name) {
				return nil, fmt.Errorf("invalid lifecycle provider name %q: must match %s", name, providerNamePattern)
			}
			if !seen[name] {
				seen[name] = true
				ordered = append(ordered, name)
			}
		}
	}
	if seen[noneName] && len(ordered) > 1 {
		return nil, fmt.Errorf("lifecycle provider none cannot be combined with other providers")
	}
	if exitOnEOL && (seen[noneName] || (seen[depsDevName] && len(ordered) == 1)) {
		return nil, fmt.Errorf("--exit-on-eol requires a lifecycle provider that checks operating systems, not %s", ordered[0])
	}
	if baseURL != "" && !seen[endOfLifeName] {
		log.Warn("Ignoring --eol-api-url because the endoflife lifecycle provider is not selected")
	}

	p := &Providers{}
	for _, name := range ordered {
		var impl LifecycleProvider
		switch name {
		case noneName:
			return p, nil
		case endOfLifeName:
			var err error
			impl, err = newEndOfLife(baseURL)
			if err != nil {
				return nil, err
			}
		case depsDevName:
			impl = newDepsDev()
		default:
			impl = plugin(name)
		}
		p.selected = append(p.selected, newCachedProvider(name, impl))
	}
	return p, nil
}

func (p *Providers) Disabled() bool {
	return len(p.selected) == 0
}

// Lookup runs providers concurrently but merges answers in selection order.
// Each provider gets the image context and can return completed work on timeout.
func (p *Providers) Lookup(ctx context.Context, b Batch) LookupResult {
	b.APIVersion = APIVersion
	results := make([]LookupResult, len(p.selected))
	var wg sync.WaitGroup
	for i, provider := range p.selected {
		wg.Go(func() {
			batch := b
			if provider.name == depsDevName {
				batch.Components = nil
				for _, c := range b.Components {
					if c.Type != OS && c.Type != Runtime {
						batch.Components = append(batch.Components, c)
					}
				}
			}
			if len(batch.Components) != 0 {
				results[i] = provider.lookup(ctx, batch)
			}
		})
	}
	wg.Wait()
	result := LookupResult{APIVersion: APIVersion}
	for _, r := range results {
		result.Findings = append(result.Findings, r.Findings...)
		result.Errors = append(result.Errors, r.Errors...)
	}
	return result
}

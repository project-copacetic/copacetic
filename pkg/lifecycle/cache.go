package lifecycle

import (
	"context"
	"sync"
)

// Lookups deliberately exclude local evidence, installation paths and IDs.
type lookupKey struct {
	platform, name, version, ecosystem, purl, legacyOS string
	kind                                               Kind
	owner                                              Owner
	private, hasDistribution                           bool
	distribution                                       Distribution
}

type cachedProvider struct {
	name    string
	impl    LifecycleProvider
	mu      sync.Mutex
	cache   map[lookupKey]answer
	pending map[lookupKey]bool
	changed chan struct{}
}

func newCachedProvider(name string, impl LifecycleProvider) *cachedProvider {
	return &cachedProvider{name: name, impl: impl, cache: make(map[lookupKey]answer), pending: make(map[lookupKey]bool), changed: make(chan struct{})}
}

func (p *cachedProvider) lookup(ctx context.Context, b Batch) LookupResult {
	keys := make([]lookupKey, len(b.Components))
	for i, c := range b.Components {
		k := lookupKey{
			platform: b.Platform, name: c.Name, version: c.Version, ecosystem: c.Ecosystem, purl: c.packageIdentity(),
			legacyOS: c.legacyOS, kind: c.Type, owner: c.Owner, private: c.Private,
		}
		if b.Distribution != nil {
			k.distribution, k.hasDistribution = *b.Distribution, true
		}
		keys[i] = k
	}
	answers := make(map[lookupKey]answer, len(keys))
	for {
		misses, wait := p.reserve(ctx, keys, answers)
		if len(misses) > 0 {
			query := b
			query.Components = make([]Component, 0, len(misses))
			for _, i := range misses {
				c := b.Components[i]
				c.Paths, c.Evidence = nil, ""
				query.Components = append(query.Components, c)
			}
			raw, err := p.impl.Lookup(ctx, query)
			validated := validateAnswers(p.name, query.Components, raw, err)
			p.mu.Lock()
			for _, i := range misses {
				key := keys[i]
				answers[key] = validated[b.Components[i].ID]
				// A later page may time out after this component completed.
				if answers[key].cacheable() {
					p.cache[key] = answers[key]
				}
				delete(p.pending, key)
			}
			// Wake waiters even on failure: a released key can be retried
			// independently of other, still busy batches.
			close(p.changed)
			p.changed = make(chan struct{})
			p.mu.Unlock()
		}
		if wait == nil {
			break
		}
		select {
		case <-wait:
		case <-ctx.Done():
		}
	}
	var out LookupResult
	deps, _ := p.impl.(*depsDevProvider)
	for i, c := range b.Components {
		// A later observation can mark a project private after a public
		// answer was cached or while this lookup waited for another batch.
		if deps != nil && deps.isPrivate(&c) {
			out.Findings = append(out.Findings, Finding{ID: c.ID, Source: p.name, Scope: Upstream, Status: Unknown})
			continue
		}
		a := answers[keys[i]]
		if a == nil {
			a = answer{Upstream: rejected(ctx.Err().Error())}
		}
		a.emit(&out, c.ID, p.name)
	}
	return out
}

// Claim independent misses first. Only wait for a shared lookup after
// releasing our own reservations, so overlapping batches cannot deadlock.
func (p *cachedProvider) reserve(ctx context.Context, keys []lookupKey, answers map[lookupKey]answer) ([]int, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var misses []int
	var wait <-chan struct{}
	for i, k := range keys {
		if answers[k] != nil {
			continue
		}
		if a := p.cache[k]; a != nil {
			answers[k] = a
			continue
		}
		if ctx.Err() != nil {
			continue
		}
		if p.pending[k] {
			wait = p.changed
			continue
		}
		p.pending[k] = true
		misses = append(misses, i)
	}
	return misses, wait
}

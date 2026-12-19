package lifecycle

import (
	"context"
	"slices"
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
	pending map[lookupKey]chan struct{}
}

func newCachedProvider(name string, impl LifecycleProvider) *cachedProvider {
	return &cachedProvider{name: name, impl: impl, cache: make(map[lookupKey]answer), pending: make(map[lookupKey]chan struct{})}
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
	done := make(chan struct{})
	answers, misses := p.reserve(ctx, keys, done)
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
			if ctx.Err() == nil && err == nil {
				p.cache[key] = answers[key]
			}
			delete(p.pending, key)
		}
		close(done)
		p.mu.Unlock()
	}
	var out LookupResult
	for i, c := range b.Components {
		a := answers[keys[i]]
		if a == nil {
			a = answer{Upstream: rejected(ctx.Err().Error())}
		}
		a.emit(&out, c.ID, p.name)
	}
	return out
}

// Claim a batch atomically. Never wait on another request while holding a
// reservation: overlapping batches could otherwise wait for each other.
func (p *cachedProvider) reserve(ctx context.Context, keys []lookupKey, done chan struct{}) (map[lookupKey]answer, []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for ctx.Err() == nil {
		i := slices.IndexFunc(keys, func(k lookupKey) bool { return p.pending[k] != nil })
		if i < 0 {
			break
		}
		wait := p.pending[keys[i]]
		p.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
		}
		p.mu.Lock()
	}
	hits := make(map[lookupKey]answer, len(keys))
	var misses []int
	for i, k := range keys {
		hits[k] = p.cache[k]
		if hits[k] == nil && p.pending[k] == nil && ctx.Err() == nil {
			p.pending[k] = done
			misses = append(misses, i)
		}
	}
	return hits, misses
}

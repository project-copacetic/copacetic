package lifecycle

import (
	"context"
	"errors"
	"sync"
)

// Installation IDs, paths and discovery evidence aren't part of a policy lookup.
type lookupKey struct {
	platform, kind, name, version, ecosystem, purl, owner, legacyOS string
	private, hasDistribution                                        bool
	distribution                                                    Distribution
}

type cachedProvider struct {
	name string
	impl LifecycleProvider

	mu      sync.Mutex
	answers map[lookupKey]*LookupResult
	pending map[lookupKey]chan struct{}
}

func newCachedProvider(name string, impl LifecycleProvider) *cachedProvider {
	return &cachedProvider{
		name: name, impl: impl,
		answers: make(map[lookupKey]*LookupResult),
		pending: make(map[lookupKey]chan struct{}),
	}
}

func (p *cachedProvider) lookup(ctx context.Context, b Batch) LookupResult {
	keys := make([]lookupKey, len(b.Components))
	for i, c := range b.Components {
		keys[i] = lookupKey{
			platform: b.Platform, kind: c.Type, name: c.Name, version: c.Version,
			ecosystem: c.Ecosystem, purl: c.PURL, owner: c.Owner, private: c.Private, legacyOS: c.legacyOS,
		}
		if b.Distribution != nil {
			keys[i].distribution = *b.Distribution
			keys[i].hasDistribution = true
		}
	}

	done := make(chan struct{})
	answers, missing := p.reserve(ctx, keys, done)
	if len(missing) > 0 {
		query := b
		query.Components = make([]Component, 0, len(missing))
		for _, i := range missing {
			c := b.Components[i]
			c.Paths, c.Evidence = nil, ""
			query.Components = append(query.Components, c)
		}
		raw, err := p.impl.Lookup(ctx, query)
		validated := validateAnswers(p.name, query.Components, raw, err)
		interrupted := ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
		p.mu.Lock()
		for _, i := range missing {
			key := keys[i]
			answer := validated[b.Components[i].ID]
			answers[key] = answer
			// Don't let a short image deadline poison another image's lookup.
			if !interrupted || len(answer.Errors) == 0 {
				p.answers[key] = answer
			}
			delete(p.pending, key)
		}
		close(done)
		p.mu.Unlock()
	}

	// Remap even the first response. Neither callers nor providers may mutate
	// cached answers, and the source is always the configured provider name.
	var result LookupResult
	for i, c := range b.Components {
		answer := answers[keys[i]]
		if answer == nil {
			answer = unknownAnswer(ctx.Err().Error())
		}
		for _, f := range answer.Findings {
			f.ID, f.Source = c.ID, p.name
			result.Findings = append(result.Findings, f)
		}
		for _, e := range answer.Errors {
			e.ID, e.Source = c.ID, p.name
			result.Errors = append(result.Errors, e)
		}
	}
	return result
}

// Wait for overlapping lookups before claiming misses, so all remaining work
// can be sent in one batch. Never hold the mutex during I/O or while waiting.
func (p *cachedProvider) reserve(ctx context.Context, keys []lookupKey, done chan struct{}) (map[lookupKey]*LookupResult, []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
retry:
	for ctx.Err() == nil {
		for _, key := range keys {
			if wait := p.pending[key]; wait != nil {
				p.mu.Unlock()
				select {
				case <-wait:
				case <-ctx.Done():
				}
				p.mu.Lock()
				continue retry
			}
		}
		break
	}
	answers := make(map[lookupKey]*LookupResult, len(keys))
	var missing []int
	for i, key := range keys {
		if answer := p.answers[key]; answer != nil {
			answers[key] = answer
		} else if p.pending[key] == nil && ctx.Err() == nil {
			p.pending[key] = done
			missing = append(missing, i)
		}
	}
	return answers, missing
}

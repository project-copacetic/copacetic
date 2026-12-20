package lifecycle

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProviderCacheRemapsInstallations(t *testing.T) {
	var calls []Batch
	impl := lookupFunc(func(_ context.Context, b Batch) (LookupResult, error) {
		calls = append(calls, b)
		var r LookupResult
		for _, c := range b.Components {
			if c.Private {
				r.Errors = append(r.Errors, ComponentError{ID: c.ID, Reason: "private"})
			} else {
				r.Findings = append(r.Findings, Finding{ID: c.ID, Status: Supported, Scope: Vendor})
			}
		}
		return r, nil
	})
	p := &Run{selected: []*cachedProvider{newCachedProvider("policy", impl)}}
	a := Component{ID: "a", Type: Library, Name: "lib", Version: "1", Paths: []string{"/a"}, Evidence: "file"}
	b := a
	b.ID, b.Paths, b.Evidence = "b", []string{"/b"}, "report"
	c := a
	c.ID, c.Private = "c", true
	batch := Batch{Platform: "linux/amd64", Distribution: &Distribution{ID: "os", Version: "2"}, Components: []Component{a, b, c}}
	r := p.Lookup(t.Context(), batch)
	require.Len(t, calls, 1)
	require.Len(t, calls[0].Components, 2)
	require.Equal(t, []Component{a, b, c}, batch.Components)
	require.Len(t, r.Findings, 3)
	require.Equal(t, "a", r.Findings[0].ID)
	require.Equal(t, "b", r.Findings[1].ID)
	require.Equal(t, "c", r.Errors[0].ID)
	r.Findings[0].Status = EOL
	r.Errors[0].Reason = "overwritten"

	c.ID, b.ID = "first", "second"
	batch.Distribution = &Distribution{ID: "os", Version: "2"}
	batch.Components = []Component{c, b}
	r = p.Lookup(t.Context(), batch)
	require.Len(t, calls, 2)
	require.Len(t, calls[1].Components, 1)
	require.Equal(t, "first", calls[1].Components[0].ID)
	require.Equal(t, []ComponentError{{ID: "first", Source: "policy", Reason: "private"}}, r.Errors)
	require.Equal(t, Finding{ID: "second", Status: Supported, Scope: Vendor, Source: "policy"}, r.Findings[1])

	// Vary the successfully cached component, not the failed one.
	batch.Components = []Component{b}
	for _, change := range []func(*Batch){
		func(b *Batch) { b.Platform = "linux/arm64" },
		func(b *Batch) { b.Distribution.Version = "3" },
		func(b *Batch) { b.Distribution.ID = "other" },
		func(b *Batch) { b.Distribution = nil },
		func(b *Batch) { b.Components[0].Version = "2" },
		func(b *Batch) { b.Components[0].PURL = "pkg:npm/lib@2" },
		func(b *Batch) { b.Components[0].Owner = DistributionOwner },
		func(b *Batch) { b.Components[0].Ecosystem = "npm" },
		func(b *Batch) { b.Components[0].Type = OSPackage },
	} {
		before := len(calls)
		change(&batch)
		p.Lookup(t.Context(), batch)
		require.Len(t, calls, before+1)
	}
}

func TestProviderCacheConcurrentDeadlines(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	owner, interrupt := context.WithCancel(ctx)
	defer interrupt()
	var calls atomic.Int32
	started := make(chan struct{})
	impl := lookupFunc(func(ctx context.Context, b Batch) (LookupResult, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return LookupResult{}, ctx.Err()
		}
		return LookupResult{Findings: []Finding{{ID: b.Components[0].ID, Status: Supported, Scope: Vendor}}}, nil
	})
	p := &Run{selected: []*cachedProvider{newCachedProvider("policy", impl)}}
	lookup := func(ctx context.Context, id string) LookupResult {
		return p.Lookup(ctx, Batch{Components: []Component{{ID: id, Name: "lib"}}})
	}
	first := make(chan LookupResult, 1)
	go func() { first <- lookup(owner, "owner") }()
	<-started
	short, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	timedOut := p.Lookup(short, Batch{Components: []Component{
		{ID: "short", Name: "lib"}, {ID: "other", Name: "unrelated"},
	}})
	require.Equal(t, []ComponentError{{ID: "short", Source: "policy", Reason: context.DeadlineExceeded.Error()}}, timedOut.Errors)
	require.Len(t, timedOut.Findings, 2)
	require.Equal(t, Finding{ID: "other", Status: Supported, Scope: Vendor, Source: "policy"}, timedOut.Findings[1])
	require.EqualValues(t, 2, calls.Load())

	waiting := make(chan LookupResult, 8)
	for range cap(waiting) {
		go func() { waiting <- lookup(ctx, "waiting") }()
	}
	interrupt()
	require.Equal(t, Unknown, (<-first).Findings[0].Status)
	for range cap(waiting) {
		r := <-waiting
		require.Empty(t, r.Errors)
		require.Equal(t, []Finding{{ID: "waiting", Status: Supported, Scope: Vendor, Source: "policy"}}, r.Findings)
	}
	require.EqualValues(t, 3, calls.Load())
}

func TestProviderCacheRetriesReleasedKeysIndependently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newCachedProvider("vendor", lookupFunc(func(ctx context.Context, b Batch) (LookupResult, error) {
			c := b.Components[0]
			if c.ID == "owner" {
				<-ctx.Done()
				return LookupResult{}, ctx.Err()
			}
			return LookupResult{Findings: []Finding{{ID: c.ID, Status: Supported, Scope: Vendor}}}, nil
		}))
		first, release := context.WithCancel(t.Context())
		defer release()
		slow, stop := context.WithCancel(t.Context())
		defer stop()
		go p.lookup(first, Batch{Components: []Component{{ID: "owner", Name: "one"}}})
		go p.lookup(slow, Batch{Components: []Component{{ID: "owner", Name: "two"}}})
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		go func() { synctest.Wait(); release() }()
		out := p.lookup(ctx, Batch{Components: []Component{{ID: "a", Name: "one"}, {ID: "b", Name: "two"}}})
		require.Len(t, out.Findings, 2)
		require.Equal(t, Supported, out.Findings[0].Status)
		require.Equal(t, Unknown, out.Findings[1].Status)
	})
}

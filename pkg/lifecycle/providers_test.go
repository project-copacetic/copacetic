package lifecycle

import (
	"bytes"
	"context"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type lookupFunc func(context.Context, Batch) (LookupResult, error)

func (fn lookupFunc) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	return fn(ctx, batch)
}

func TestProviderSelection(t *testing.T) {
	p, err := NewRun(nil, "", true)
	require.NoError(t, err)
	require.Len(t, p.selected, 1)
	require.Equal(t, "endoflife", p.selected[0].name)
	require.False(t, p.Disabled())

	_, err = NewRun([]string{"missing-test-provider"}, "", true)
	require.ErrorContains(t, err, "missing-test-provider")
	lifecyclePlugin(t, "mirror-1", "exit 0")
	lifecyclePlugin(t, "2_Org", "exit 0")
	var logs bytes.Buffer
	old := log.StandardLogger().Out
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	p, err = NewRun([]string{" mirror-1, depsdev ", "depsdev,mirror-1, 2_Org"}, "invalid", true)
	require.NoError(t, err)
	require.Contains(t, logs.String(), "--eol-api-url")
	var selected []string
	for _, provider := range p.selected {
		selected = append(selected, provider.name)
	}
	require.Equal(t, []string{"mirror-1", "depsdev", "2_Org"}, selected)

	p, err = NewRun([]string{"none"}, "invalid", false)
	require.NoError(t, err)
	require.True(t, p.Disabled())
	require.Equal(t, LookupResult{APIVersion: APIVersion}, p.Lookup(t.Context(), Batch{Components: []Component{{ID: "os", Type: OS}}}))

	for _, name := range []string{"", " ", "a,,b", "b,", "-a", "_a", "../cmd", `x\y`, "x.sh", "a;b", "x y", "ü", "none,other", "depsdev,none"} {
		_, err := NewRun([]string{name}, "", false)
		require.Error(t, err, "name %q", name)
	}
	for _, name := range []string{"none", "depsdev", "depsdev,depsdev"} {
		_, err := NewRun([]string{name}, "", true)
		require.ErrorContains(t, err, "--exit-on-eol")
	}
}

func TestProvidersDepsDevSkipsOSAndRuntime(t *testing.T) {
	p, err := NewRun([]string{"depsdev"}, "", false)
	require.NoError(t, err)
	var calls []Batch
	p.selected[0].impl = lookupFunc(func(_ context.Context, batch Batch) (LookupResult, error) {
		calls = append(calls, batch)
		return LookupResult{}, nil
	})
	b := Batch{Components: []Component{{ID: "os", Type: OS}, {ID: "python", Type: Runtime}}}
	require.Equal(t, LookupResult{APIVersion: APIVersion}, p.Lookup(t.Context(), b))
	require.Empty(t, calls)
	b.Components = append(b.Components, Component{ID: "pkg", Type: OSPackage}, Component{ID: "lib", Type: Library})
	r := p.Lookup(t.Context(), b)
	require.Len(t, calls, 1)
	require.Equal(t, b.Components[2:], calls[0].Components)
	require.Len(t, r.Findings, 2)
	require.Len(t, r.Errors, 2)
}

func TestProvidersDispatchConcurrentlyAndKeepPartialResults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	started := make(chan struct{})
	fast := lookupFunc(func(ctx context.Context, _ Batch) (LookupResult, error) {
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
			return LookupResult{}, ctx.Err()
		}
		return LookupResult{Findings: []Finding{
			{ID: "one", Scope: Upstream, Status: Supported},
			{ID: "two", Scope: Upstream, Status: EOL},
		}}, nil
	})
	slow := lookupFunc(func(ctx context.Context, _ Batch) (LookupResult, error) {
		close(started)
		<-ctx.Done()
		return LookupResult{Findings: []Finding{{ID: "one", Scope: Vendor, Status: Deprecated}}}, ctx.Err()
	})
	p := &Run{selected: []*cachedProvider{newCachedProvider("fast", fast), newCachedProvider("slow", slow)}}
	r := p.Lookup(ctx, Batch{Components: []Component{{ID: "one", Name: "a"}, {ID: "two", Name: "b"}}})
	require.Equal(t, APIVersion, r.APIVersion)
	require.Equal(t, []Finding{
		{ID: "one", Scope: Upstream, Status: Supported, Source: "fast"},
		{ID: "two", Scope: Upstream, Status: EOL, Source: "fast"},
		{ID: "one", Scope: Vendor, Status: Deprecated, Source: "slow"},
		{ID: "two", Scope: Upstream, Status: Unknown, Source: "slow", Reason: context.Canceled.Error()},
	}, r.Findings)
	require.Equal(t, []ComponentError{{ID: "two", Source: "slow", Reason: context.Canceled.Error()}}, r.Errors)
}

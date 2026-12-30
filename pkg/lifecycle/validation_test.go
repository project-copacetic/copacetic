package lifecycle

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProviderValidatesPerIDAndScope(t *testing.T) {
	claims := []Finding{
		{ID: "a", Scope: Vendor, Status: Supported, EOLDate: "2028-02-29"},
		{ID: "a", Scope: Vendor, Status: Supported, EOLDate: "2028-02-29", Source: "other"},
		{ID: "a", Scope: Upstream, Status: EOL},
		{ID: "a", Scope: Upstream, Status: Supported},
		{ID: "a", Scope: Upstream, Status: EOL},
		{ID: "b", Scope: DistributionScope, Status: EOL, EOLDate: "2027-02-29"},
		{ID: "b", Scope: Vendor, Status: "expired"},
		{ID: "c", Scope: "local", Status: Supported},
		{ID: "d", Scope: Upstream, Status: EOL},
		{ID: "f", Scope: Upstream, Status: Unknown},
		{ID: "extra", Scope: Upstream, Status: EOL},
		{Scope: Vendor, Status: EOL},
	}
	impl := lookupFunc(func(context.Context, Batch) (LookupResult, error) {
		return LookupResult{Findings: claims, Errors: []ComponentError{
			{ID: "d", Source: "other", Reason: "failed"},
			{ID: "d", Reason: "failed"},
			{ID: "extra", Reason: "not requested"},
		}}, nil
	})
	p := &Run{selected: []*cachedProvider{newCachedProvider("policy", impl)}}
	var batch Batch
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		batch.Components = append(batch.Components, Component{ID: id, Name: id})
	}
	r := p.Lookup(t.Context(), batch)
	var got []string
	for _, f := range r.Findings {
		require.Equal(t, "policy", f.Source)
		got = append(got, f.ID+":"+string(f.Scope)+":"+string(f.Status)+":"+f.EOLDate)
	}
	require.ElementsMatch(t, []string{
		"a:vendor:supported:2028-02-29", "a:upstream:unknown:",
		"b:distribution:unknown:", "b:vendor:unknown:", "c:upstream:unknown:",
		"d:upstream:unknown:", "e:upstream:unknown:", "f:upstream:unknown:",
	}, got)
	var failed []string
	for _, e := range r.Errors {
		require.Equal(t, "policy", e.Source)
		require.NotEmpty(t, e.Reason)
		failed = append(failed, e.ID)
	}
	require.ElementsMatch(t, []string{"a", "b", "b", "c", "d", "e"}, failed)
}

func TestProviderRejectsUnsupportedBuiltinVersion(t *testing.T) {
	impl := lookupFunc(func(context.Context, Batch) (LookupResult, error) {
		return LookupResult{APIVersion: "v2", Findings: []Finding{{ID: "a", Scope: Vendor, Status: EOL}}}, nil
	})
	p := &Run{selected: []*cachedProvider{newCachedProvider(endOfLifeName, impl)}}
	r := p.Lookup(t.Context(), Batch{Components: []Component{{ID: "a"}}})
	require.Len(t, r.Findings, 1)
	require.Equal(t, Unknown, r.Findings[0].Status)
	require.Len(t, r.Errors, 1)
	require.Contains(t, r.Errors[0].Reason, "apiVersion")
}

func TestMatchingEOLFindingsMayExplainTheDecisionDifferently(t *testing.T) {
	a := answer{}
	for _, reason := range []string{"vendor policy", "support calendar"} {
		a.add(&Finding{Status: EOL, Scope: Vendor, EOLDate: "2020-01-01", Reason: reason})
	}
	require.Equal(t, Finding{Status: EOL, Scope: Vendor, EOLDate: "2020-01-01", Reason: "vendor policy"}, a[Vendor])
	a.add(&Finding{Status: EOL, Scope: Vendor, EOLDate: "2024-01-01"})
	require.IsType(t, rejected(""), a[Vendor])
}

func TestMatchingEOLFindingsMayOmitOptionalDate(t *testing.T) {
	for _, dates := range [][]string{{"", "2020-01-01"}, {"2020-01-01", ""}} {
		a := answer{}
		for _, date := range dates {
			a.add(&Finding{Status: EOL, Scope: Vendor, EOLDate: date})
		}
		require.Equal(t, Finding{Status: EOL, Scope: Vendor, EOLDate: "2020-01-01"}, a[Vendor])
	}
}

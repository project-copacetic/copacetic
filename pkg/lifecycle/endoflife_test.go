package lifecycle

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// Exercise net/http's real redirect handling without opening any sockets.
type providerTransport func(*http.Request) *http.Response

func (fn providerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r), nil
}

func providerReply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func eolFixture(t *testing.T, base string, fn providerTransport) *endOfLifeProvider {
	t.Helper()
	p, err := newEndOfLife(base)
	require.NoError(t, err)
	p.client.Transport = fn
	return p
}

const mirrorProducts = "https://mirror.example/api/products"

func TestEndOfLifeReleaseRoutes(t *testing.T) {
	for _, test := range []struct {
		kind                             Kind
		name, version, legacy, canonical string
	}{
		{OS, "debian", "bookworm", "", "debian/releases/12"},
		{OS, "ubuntu", "22.04.3 LTS", "", "ubuntu/releases/22.04"},
		{OS, "alpine", "3.18.4", "alpine/releases/3.18", "alpine-linux/releases/3.18"},
		{OS, "centos", "8.4", "", "centos/releases/8"},
		{OS, "centos-stream", "9.1", "", "centos-stream/releases/9"},
		{OS, "rocky", "8.5", "rocky/releases/8", "rocky-linux/releases/8"},
		{OS, "almalinux", "9.4", "almalinux/releases/9.4", "almalinux/releases/9"},
		{OS, "alma", "9.4", "alma/releases/9", "almalinux/releases/9"},
		{OS, "redhat", "8.9", "redhat/releases/8.9", "rhel/releases/8"},
		{OS, "rhel", "8.9", "", "rhel/releases/8"},
		{OS, "oracle", "9.1", "oracle/releases/9.1", "oracle-linux/releases/9"},
		{OS, "amazon", "2023", "", "amazon-linux/releases/2023"},
		{OS, "amazon", "2023.6", "amazon-linux/releases/2023.6", "amazon-linux/releases/2023"},
		{OS, "amazon", "2018.03", "", "amazon-linux/releases/2018.03"},
		{OS, "opensuse-leap", "15.6.1", "opensuse-leap/releases/15.6.1", "opensuse/releases/15.6"},
		{OS, "sles", "15.4.2", "sles/releases/15.4.2", "sles/releases/15.4"},
		{OS, "fedora", "41.1", "fedora/releases/41.1", "fedora/releases/41"},
		{OS, "cbl-mariner", "2.0", "", "cbl-mariner/releases/2"},
		{OS, "azurelinux", "3.0", "", "azure-linux/releases/3"},
		{Runtime, "go", "go1.24.3", "", "go/releases/1.24"},
		{Runtime, "go", "go1.24.3-acme", "", "go/releases/1.24"},
		{Runtime, "go", "go1.24.3 X:boringcrypto", "", "go/releases/1.24"},
		{Runtime, "python", "3.10.9", "", "python/releases/3.10"},
		{Runtime, "dotnet", "8.0.10", "", "dotnet/releases/8"},
		{Runtime, "dotnet", "3.1.2", "", "dotnet/releases/3.1"},
		{Runtime, "nodejs", "v22.15.0", "", "nodejs/releases/22"},
		{Runtime, "nodejs", "v0.12.18", "", "nodejs/releases/0.12"},
	} {
		mirrorWant := []string{mirrorProducts + "/" + test.canonical}
		if test.legacy != "" {
			mirrorWant = append([]string{mirrorProducts + "/" + test.legacy}, mirrorWant...)
		}
		scope := Upstream
		if test.kind == OS {
			scope = DistributionScope
		}
		t.Run(test.name+"/"+test.version, func(t *testing.T) {
			for base, want := range map[string][]string{
				"":                   {DefaultEOLAPIBaseURL + "/" + test.canonical},
				mirrorProducts + "/": mirrorWant,
			} {
				var got []string
				provider := eolFixture(t, base, func(r *http.Request) *http.Response {
					require.Equal(t, http.MethodGet, r.Method)
					got = append(got, r.URL.String())
					if len(got) < len(want) {
						return providerReply(404, "")
					}
					return providerReply(200, `{"result":{"isEol":false,"isMaintained":false,"eolFrom":"2030-05-01"}}`)
				})
				c := Component{ID: "i", Type: test.kind, Name: test.name, Version: test.version}
				out, err := provider.Lookup(t.Context(), Batch{Components: []Component{c}})
				require.NoError(t, err)
				require.Equal(t, want, got)
				require.Equal(t, []Finding{{ID: "i", Status: Supported, Scope: scope, EOLDate: "2030-05-01", Source: "endoflife"}}, out.Findings)
			}
		})
	}
}

func TestEndOfLifeOnly404TriesAlias(t *testing.T) {
	for _, test := range []struct {
		code, calls int
		body        string
		status      Status
	}{
		{200, 1, `{"result":{"isEol":true,"isMaintained":true,"eolFrom":null}}`, EOL},
		{200, 1, `{"result":{"isMaintained":false}}`, ""},
		{200, 1, `{"result":{"name":"3.12","isEol":true}}`, ""},
		{200, 1, `{}`, ""},
		{404, 2, ``, Unknown},
		{500, 1, ``, ""},
		{200, 1, `{`, ""},
		{200, 1, `{"result":{"isEol":true}}` + strings.Repeat(" ", 1<<20), ""},
	} {
		calls := 0
		p := eolFixture(t, mirrorProducts, func(*http.Request) *http.Response {
			calls++
			return providerReply(test.code, test.body)
		})
		out, err := p.Lookup(t.Context(), Batch{Components: []Component{{ID: "os", Type: OS, Name: "alpine", Version: "3.20"}}})
		require.NoError(t, err)
		require.Equal(t, test.calls, calls)
		if test.status == "" {
			require.Len(t, out.Errors, 1)
			require.Empty(t, out.Findings)
		} else {
			require.Equal(t, []Finding{{ID: "os", Status: test.status, Scope: DistributionScope, Source: "endoflife"}}, out.Findings)
		}
	}
}

func TestEndOfLifeNoUnmappedRequests(t *testing.T) {
	p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
		t.Fatalf("unexpected request to %s", r.URL)
		return nil
	})
	batch := Batch{Components: []Component{
		{Type: OS, Name: "custom", Version: "17"},
		{Type: OS, Name: "python", Version: "3.12"},
		{Type: Runtime, Name: "debian", Version: "12"},
		{Type: Runtime, Name: "python", Version: "3"},
		{Type: Runtime, Name: "dotnet", Version: "2"},
		{Type: Runtime, Name: "nodejs", Version: "0"},
		{Type: OS, Name: "debian", Version: "confidential"},
		{Type: OS, Name: "alpine", Version: "3.18/../../foo"},
		{Type: Runtime, Name: "../go", Version: "1.24.3"},
		{Type: Runtime, Name: "go", Version: "devel go1.25-123abc"},
		{Type: Runtime, Name: "go", Version: "go1.24.3-go1.25.0"},
		{Type: Runtime, Name: "go", Version: "go1.25rc1"},
		{Type: Runtime, Name: "python", Version: "3.1%2fsecret"},
		{Type: Library, Name: "django", Version: "4.2.1"},
		{Type: Library, Name: "private", Version: "1.0.0", PURL: "not-a-purl"},
	}}
	out, err := p.Lookup(t.Context(), batch)
	require.NoError(t, err)
	require.Len(t, out.Findings, len(batch.Components))
	for _, f := range out.Findings {
		require.Equal(t, Unknown, f.Status)
	}
}

func TestEndOfLifeProductsBoundary(t *testing.T) {
	for _, base := range []string{
		"//host/products", "file:///tmp", "https://user@mirror.example/x", mirrorProducts + "?x", mirrorProducts + "#frag",
		mirrorProducts + "/x//y", mirrorProducts + "/%41", mirrorProducts + "/%20", mirrorProducts + "/.",
		mirrorProducts + "/..", mirrorProducts + "/%2e%2e/x", mirrorProducts + "/%252e%252e/", mirrorProducts + `/x\..\y`, "https://mirror.example//",
	} {
		_, err := newEndOfLife(base)
		require.Error(t, err, base)
	}
	for _, loc := range []string{
		"https://evil.example/api/products/full", "//other.example/api/products/full", "http://mirror.example/api/products/full", "https://mirror.example:444/api/products/full",
		"relative", mirrorProducts + "/absolute", "/api/products-other/full", "../identifiers/purl", mirrorProducts + "/../secret", mirrorProducts + "/%2e%2e/secret", "%252e%252e%252fsecret", `..\secret`,
		"/api/products/ok%2f..%2f..%2fsecret", "https://user@mirror.example/api/products/full",
	} {
		p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
			require.Equal(t, mirrorProducts+"/full", r.URL.String(), loc)
			resp := providerReply(302, "")
			resp.Header.Set("Location", loc)
			return resp
		})
		out, err := p.Lookup(t.Context(), Batch{Components: []Component{{ID: "x", Type: Library, PURL: "pkg:pypi/foo", Version: "1.0"}}})
		require.NoError(t, err)
		require.Len(t, out.Errors, 1, loc)
		require.NotContains(t, out.Errors[0].Reason, loc)
	}
}

func TestEndOfLifeCatalog(t *testing.T) {
	const catalog = `{"result":[
		{"name":"django","identifiers":[{"type":"purl","id":"pkg:pypi/django"}],"releases":[
			{"name":"4.2","isEol":true,"eolFrom":"2026-04-07"},{"name":"4","isEol":false},{"name":"3.1","isEol":true}]},
		{"name":"dotnet","identifiers":[{"type":"purl","id":"pkg:nuget/Microsoft.NETCore.App"}],"releases":[{"name":"8","isEol":false}]},
		{"name":"python","identifiers":[{"type":"purl","id":"pkg:deb/debian/python3"}],"releases":[{"name":"3.11","isEol":false}]},
		{"name":"a","identifiers":[{"type":"purl","id":"pkg:npm/%40team/x"},{"type":"purl","id":"pkg:golang/example.org/a"}],"releases":[
			{"name":"1.2","isEol":true},{"name":"1.3","isEol":true},{"name":"1.3","isEol":false},{"name":"1.4","isMaintained":false}]},
		{"name":"b","identifiers":[{"type":"purl","id":"pkg:npm/%40team/x"}],"releases":[]}
	]}`
	var calls []string
	p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
		calls = append(calls, r.URL.String())
		require.Equal(t, http.MethodGet, r.Method)
		require.Zero(t, r.ContentLength)
		return providerReply(200, catalog)
	})
	batch := Batch{Distribution: &Distribution{ID: "debian"}, Components: []Component{
		{ID: "django", Type: Library, PURL: "pkg:pypi/Django@4.2.1?arch=x86_64", Version: "4.2.1"},
		{ID: "dotnet", Type: Library, PURL: "pkg:nuget/microsoft.netcore.app", Version: "8.0.10"},
		{ID: "deb", Type: OSPackage, PURL: "pkg:deb/python3", Version: "1:3.11.7-2+deb12u1"},
		{ID: "go", Type: Library, PURL: "pkg:golang/example.org/a", Version: "v1.2.3"},
		{ID: "prefix", Type: Library, PURL: "pkg:pypi/django", Version: "3.10.1"},
		{ID: "ambiguous", Type: Library, PURL: "pkg:npm/%40team/x", Version: "1.2.3"},
		{ID: "tie", Type: Library, PURL: "pkg:golang/example.org/a", Version: "v1.3.0"},
		{ID: "missing", Type: Library, PURL: "pkg:golang/example.org/a", Version: "v1.4.0"},
		{ID: "mismatch", Type: Library, PURL: "pkg:pypi/django@4.3", Version: "4.2.1"},
		{ID: "secret", Type: Library, Name: "secret", PURL: "pkg:npm/secret", Version: "4.2.1", Paths: []string{"/secret/path"}, Evidence: "secret"},
	}}
	for range 2 {
		out, err := p.Lookup(t.Context(), batch)
		require.NoError(t, err)
		require.Empty(t, out.Errors)
		require.Len(t, out.Findings, len(batch.Components))
		require.Equal(t, "2026-04-07", out.Findings[0].EOLDate)
		for i, want := range []Status{EOL, Supported, Supported, EOL, Unknown, Unknown, Unknown, Unknown, Unknown, Unknown} {
			require.Equal(t, want, out.Findings[i].Status, batch.Components[i].ID)
			require.Equal(t, Upstream, out.Findings[i].Scope)
		}
	}
	require.Equal(t, []string{mirrorProducts + "/full"}, calls)
}

func TestEndOfLifeRetryBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		var calls int
		p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
			calls++
			if calls == 2 || calls == 4 {
				return providerReply(200, `{"result":{"isEol":true}}`)
			}
			return providerReply(429, "")
		})
		out, err := p.Lookup(ctx, Batch{Components: []Component{
			{ID: "done", Type: OS, Name: "debian", Version: "8"},
			{ID: "waiting", Type: Runtime, Name: "python", Version: "3.7"},
		}})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 1500*time.Millisecond, time.Since(start))
		require.Equal(t, 3, calls)
		require.Equal(t, []Finding{{ID: "done", Scope: DistributionScope, Source: "endoflife", Status: EOL}}, out.Findings)

		// The interrupted lookup must not poison a later image's answer.
		out, err = p.Lookup(t.Context(), Batch{Components: []Component{{ID: "next", Type: Runtime, Name: "python", Version: "3.7.2"}}})
		require.NoError(t, err)
		require.Equal(t, 4, calls)
		require.Equal(t, []Finding{{ID: "next", Scope: Upstream, Source: "endoflife", Status: EOL}}, out.Findings)
	})
}

func TestEndOfLifeSharedCycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		ready := make(chan struct{})
		p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
			calls.Add(1)
			<-ready
			return providerReply(200, `{"result":{"name":"1.23","isEol":true}}`)
		})
		lookup := func(ctx context.Context, version string) (LookupResult, error) {
			return p.Lookup(ctx, Batch{Components: []Component{{ID: version, Type: Runtime, Name: "go", Version: version}}})
		}
		for _, version := range []string{"go1.23.1", "go1.23.2"} {
			go func() {
				out, err := lookup(t.Context(), version)
				if err != nil || len(out.Findings) != 1 || out.Findings[0].ID != version || out.Findings[0].Status != EOL {
					t.Errorf("lookup %s: %+v, %v", version, out, err)
				}
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		_, err := lookup(ctx, "go1.23.3")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		close(ready)
		synctest.Wait()
		out, err := lookup(t.Context(), "go1.23.4")
		require.NoError(t, err)
		require.Equal(t, EOL, out.Findings[0].Status)
		require.Equal(t, int32(1), calls.Load())
	})
}

func TestEndOfLifeMissingCatalog(t *testing.T) {
	var urls []string
	p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
		urls = append(urls, r.URL.String())
		return providerReply(404, "")
	})
	out, err := p.Lookup(t.Context(), Batch{Components: []Component{
		{ID: "a", Type: Library, Version: "1.0.0", PURL: "pkg:npm/a"},
		{ID: "b", Type: Library, Version: "1.2.3", PURL: "pkg:gem/b"},
	}})
	require.NoError(t, err)
	require.Empty(t, out.Errors)
	require.Equal(t, []Finding{
		{ID: "a", Scope: Upstream, Source: "endoflife", Status: Unknown},
		{ID: "b", Scope: Upstream, Source: "endoflife", Status: Unknown},
	}, out.Findings)
	require.Equal(t, []string{mirrorProducts + "/full"}, urls)
}

func TestEndOfLifeGoModuleCase(t *testing.T) {
	const catalog = `{"result":[
		{"name":"mixed","identifiers":[{"type":"purl","id":"pkg:golang/example.org/Team/%4Cib"}],"releases":[{"name":"1","isEol":true}]},
		{"name":"lower","identifiers":[{"type":"purl","id":"pkg:golang/example.org/team/lib"}],"releases":[{"name":"1","isEol":false}]}
	]}`
	provider := eolFixture(t, mirrorProducts, func(*http.Request) *http.Response { return providerReply(200, catalog) })
	out, err := provider.Lookup(t.Context(), Batch{Components: []Component{
		{ID: "mixed", Type: Library, PURL: "pkg:golang/example.org/Team/Lib@v1.2.3", Version: "v1.2.3"},
		{ID: "lower", Type: Library, PURL: "pkg:golang/example.org/team/lib@v1.2.3", Version: "v1.2.3"},
		{ID: "other", Type: Library, PURL: "pkg:golang/example.org/Team/lib@v1.2.3", Version: "v1.2.3"},
		{ID: "private", Type: Library, PURL: "pkg:golang/example.org/Team/Lib@v1.2.3?repository_url=mirror", Version: "v1.2.3"},
	}})
	require.NoError(t, err)
	require.Empty(t, out.Errors)
	require.Len(t, out.Findings, 4)
	for i, want := range []Status{EOL, Supported, Unknown, Unknown} {
		require.Equal(t, want, out.Findings[i].Status, out.Findings[i].ID)
	}
}

func TestEndOfLifePyPIProjectNames(t *testing.T) {
	const catalog = `{"result":[
		{"name":"zope","identifiers":[{"type":"purl","id":"pkg:pypi/zope-interface"}],"releases":[{"name":"5","isEol":true}]},
		{"name":"other","identifiers":[{"type":"purl","id":"pkg:pypi/Other._-Lib"}],"releases":[{"name":"5","isEol":false}]}
	]}`
	provider := eolFixture(t, mirrorProducts, func(*http.Request) *http.Response { return providerReply(200, catalog) })
	out, err := provider.Lookup(t.Context(), Batch{Components: []Component{
		{ID: "dotted", Type: Library, PURL: "pkg:pypi/zope.interface@5.0", Version: "5.0"},
		{ID: "hyphenated", Type: Library, PURL: "pkg:pypi/other-lib@5.0", Version: "5.0"},
		{ID: "different", Type: Library, PURL: "pkg:pypi/zopeinterface@5.0", Version: "5.0"},
	}})
	require.NoError(t, err)
	require.Empty(t, out.Errors)
	require.Len(t, out.Findings, 3)
	require.Equal(t, EOL, out.Findings[0].Status)
	require.Equal(t, Supported, out.Findings[1].Status)
	require.Equal(t, Unknown, out.Findings[2].Status)
}

func TestEndOfLifeCatalogIdentity(t *testing.T) {
	const catalog = `{"result":[
  {"name":"custom","identifiers":[{"type":"purl","id":"pkg:rpm/fedora/tool?repository_url=mirror&tag_id=abc"}],
    "releases":[{"name":"3","isEol":true},{"name":"3","isEol":false},{"name":"3.2","isEol":false}]},
  {"name":"ignored","identifiers":[{"type":"purl","id":"pkg:rpm/fedora/tool@3.2"},{"type":"purl","id":"pkg:rpm/fedora/tool#src"}],
    "releases":[{"name":"3","isEol":true}]}
 ]}`
	p := eolFixture(t, mirrorProducts, func(r *http.Request) *http.Response {
		require.Equal(t, mirrorProducts+"/full", r.URL.String())
		return providerReply(200, catalog)
	})
	out, err := p.Lookup(t.Context(), Batch{Distribution: &Distribution{ID: "fedora"}, Components: []Component{
		{ID: "scoped", Type: OSPackage, PURL: "pkg:rpm/tool?arch=x86_64&repository_url=mirror&tag_id=abc", Version: "1:3.2.1-4.fc42"},
		{ID: "other-tag", Type: OSPackage, PURL: "pkg:rpm/tool?repository_url=mirror&tag_id=def", Version: "3.2"},
		{ID: "other-repo", Type: OSPackage, PURL: "pkg:rpm/tool?repository_url=elsewhere&tag_id=abc", Version: "3.2"},
		{ID: "unqualified", Type: OSPackage, PURL: "pkg:rpm/tool", Version: "3.2"},
		{ID: "other-distro", Type: OSPackage, PURL: "pkg:rpm/other/tool?repository_url=mirror&tag_id=abc", Version: "3.2"},
	}})
	require.NoError(t, err)
	require.Empty(t, out.Errors)
	require.Len(t, out.Findings, 5)
	require.Equal(t, Supported, out.Findings[0].Status)
	for _, f := range out.Findings[1:] {
		require.Equal(t, Unknown, f.Status, f.ID)
	}
}

func TestTransientFailureDoesNotPoisonLaterImages(t *testing.T) {
	for _, os := range []bool{true, false} {
		calls := 0
		provider := eolFixture(t, mirrorProducts, func(*http.Request) *http.Response {
			calls++
			if calls == 1 {
				return providerReply(503, "")
			}
			if os {
				return providerReply(200, `{"result":{"isEol":true}}`)
			}
			return providerReply(200, `{"result":[{"name":"example","identifiers":[{"type":"purl","id":"pkg:npm/demo"}],"releases":[{"name":"1","isEol":true}]}]}`)
		})
		components := []Component{{ID: "a", Type: Library, PURL: "pkg:npm/demo", Version: "1.2"}, {ID: "b", Type: Library, PURL: "pkg:npm/other", Version: "1.2"}}
		if os {
			components = []Component{{ID: "os", Type: OS, Name: "debian", Version: "9"}}
		}
		first, err := provider.Lookup(t.Context(), Batch{Components: components})
		require.NoError(t, err)
		require.Len(t, first.Errors, len(components))
		require.Equal(t, 1, calls)
		second, err := provider.Lookup(t.Context(), Batch{Components: components})
		require.NoError(t, err)
		require.Empty(t, second.Errors)
		require.Equal(t, EOL, second.Findings[0].Status)
		require.Equal(t, 2, calls)
	}
}

func TestWrongCycleIsNotCached(t *testing.T) {
	calls := 0
	p := eolFixture(t, mirrorProducts, func(*http.Request) *http.Response {
		calls++
		if calls == 1 {
			return providerReply(200, `{"result":{"name":"12","isEol":false}}`)
		}
		return providerReply(200, `{"result":{"name":"9","isEol":true}}`)
	})
	b := Batch{Components: []Component{{ID: "os", Type: OS, Name: "debian", Version: "9"}}}
	first, err := p.Lookup(t.Context(), b)
	require.NoError(t, err)
	require.Len(t, first.Errors, 1)
	second, err := p.Lookup(t.Context(), b)
	require.NoError(t, err)
	require.Equal(t, EOL, second.Findings[0].Status)
}

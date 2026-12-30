package lifecycle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func depsFixture(t *testing.T, fn providerTransport) LifecycleProvider {
	t.Helper()
	p := newDepsDev()
	p.client.Transport = fn
	return p
}

func TestDepsDevBatch(t *testing.T) {
	t.Setenv("GOENV", "off")
	for _, key := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		t.Setenv(key, "")
	}
	const requests = `"requests":[
		{"versionKey":{"system":"NPM","name":"@demo/lib","version":"1.0.0"}},
		{"versionKey":{"system":"PYPI","name":"zope-interface","version":"4.2.1"}},
		{"versionKey":{"system":"GO","name":"github.com/Group/Lib","version":"v1.0.0"}},
		{"versionKey":{"system":"NUGET","name":"Package.Lib","version":"2.0.1"}},
		{"versionKey":{"system":"MAVEN","name":"org.demo:lib","version":"1.0.0.Final"}},
		{"versionKey":{"system":"RUBYGEMS","name":"rack","version":"3.0.0"}},
		{"versionKey":{"system":"CARGO","name":"lib-core","version":"1.2.3"}}
	]`
	calls := 0
	p := depsFixture(t, func(r *http.Request) *http.Response {
		calls++
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.Equal(t, "https://api.deps.dev/v3alpha/versionbatch", r.URL.String())
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		if calls == 1 {
			require.JSONEq(t, `{`+requests+`}`, string(body))
			return providerReply(200, `{"responses":[
				{"request":{"versionKey":{"system":"PYPI","name":"zope-interface","version":"4.2.1"}},
				 "version":{"isDeprecated":false,"deprecatedReason":"ignored","projectStatus":{"status":"DEPRECATED","reason":"not version-specific"}}},
				{"request":{"versionKey":{"system":"NPM","name":"@demo/lib","version":"1.0.0"}},"version":{"isDeprecated":true,"deprecatedReason":"use v2"}},
				{"request":{"versionKey":{"system":"RUBYGEMS","name":"rack","version":"3.0.0"}}}
			],"nextPageToken":"page2"}`)
		}
		require.JSONEq(t, `{`+requests+`,"pageToken":"page2"}`, string(body))
		return providerReply(200, `{"responses":[
			{"request":{"versionKey":{"system":"MAVEN","name":"org.demo:lib","version":"1.0.0.Final"}},"version":{"isDeprecated":true,"deprecatedReason":"retired"}},
			{"request":{"versionKey":{"system":"CARGO","name":"lib-core","version":"1.2.4"}},"version":{"isDeprecated":true}},
			{"request":{"versionKey":{"system":"NUGET","name":"Package.Lib","version":"2.0.1"}},"version":{"isDeprecated":true}},
			{"request":{"versionKey":{"system":"NUGET","name":"Package.Lib","version":"2.0.1"}},"version":{"isDeprecated":false}},
			{"version":{"isDeprecated":true}}
		]}`)
	})
	out, err := p.Lookup(t.Context(), Batch{Platform: "secret", Components: []Component{
		{ID: "npm", Type: Library, Ecosystem: "npm", Name: "@demo/lib", Version: "1.0.0", PURL: "pkg:npm/%40demo/lib@1.0.0", Paths: []string{"/secret"}, Evidence: "secret"},
		{ID: "py", Type: Library, Ecosystem: "pypi", Name: "zope-interface", Version: "4.2.1", PURL: "pkg:pypi/Zope._-Interface@4.2.1"},
		{ID: "go", Type: Library, Ecosystem: "golang", Name: "github.com/Group/Lib", Version: "v1.0.0", PURL: "pkg:golang/github.com/Group/Lib@v1.0.0"},
		{ID: "nuget", Type: Library, Ecosystem: "nuget", Name: "Package.Lib", Version: "2.0.1"},
		{ID: "java", Type: Library, Ecosystem: "maven", Name: "org.demo/lib", Version: "1.0.0.Final", PURL: "pkg:maven/org.demo/lib@1.0.0.Final"},
		{ID: "ruby", Type: Library, Ecosystem: "gem", Name: "rack", Version: "3.0.0", PURL: "pkg:gem/rack@3.0.0"},
		{ID: "rust", Type: Library, Ecosystem: "cargo", Name: "lib-core", Version: "1.2.3", PURL: "pkg:cargo/lib-core@1.2.3"},
		{ID: "hidden", Type: Library, Ecosystem: "npm", Name: "secret", Version: "1.0.0", Private: true},
		{ID: "home", Type: Library, Ecosystem: "golang", Name: "home.arpa/team/service", Version: "v1.2.3"},
		{ID: "forge", Type: Library, Ecosystem: "golang", Name: "forge.home.arpa/team/service", Version: "v1.2.3"},
	}})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, APIVersion, out.APIVersion)
	require.Equal(t, []ComponentError{{ID: "nuget", Source: depsDevName, Reason: "duplicate deps.dev response"}}, out.Errors)
	require.Len(t, out.Findings, 7)
	got := make(map[string]Finding)
	for _, f := range out.Findings {
		got[f.ID] = f
	}
	require.NotContains(t, got, "go", "no echoed request")
	require.NotContains(t, got, "rust", "only another version was returned")
	require.NotContains(t, got, "nuget", "conflicting responses cannot be cached as an answer")
	for _, id := range []string{"py", "ruby", "hidden", "home", "forge"} {
		require.Equal(t, Finding{ID: id, Scope: Upstream, Source: "depsdev", Status: Unknown}, got[id])
	}
	require.Equal(t, Finding{ID: "npm", Scope: Upstream, Source: "depsdev", Status: Deprecated, Reason: "use v2"}, got["npm"])
	require.Equal(t, Finding{ID: "java", Scope: Upstream, Source: "depsdev", Status: Deprecated, Reason: "retired"}, got["java"])
}

func TestDepsDevNoPrivateOrUnresolvedRequests(t *testing.T) {
	t.Setenv("GOPRIVATE", "github.com/org/*")
	p := depsFixture(t, func(*http.Request) *http.Response {
		t.Fatal("sent private, local or unresolved coordinates")
		return nil
	})
	components := []Component{
		{Type: OSPackage, Ecosystem: "npm", Name: "lib", Version: "1.2.3"},
		{Type: Runtime, Ecosystem: "pypi", Name: "python", Version: "3.7"},
		{Type: Library, Ecosystem: "npm", Name: "lib", Version: "1.0.0", Private: true},
		{Type: Library, Ecosystem: "pypi", Name: "lib", Version: "1.0", PURL: "pkg:pypi/lib@1.0?repository_url=secret"},
		{Type: Library, Ecosystem: "maven", Name: "org.demo/lib", Version: "1.0", PURL: "pkg:maven/org.other/lib@1.0"},
		{Type: Library, Ecosystem: "maven", Name: "org.demo/lib", Version: "1.0", PURL: "pkg:maven/org.demo%2Flib@1.0"},
		{Type: Library, Ecosystem: "cargo", Name: "demo", Version: "1.0.0", PURL: "pkg:cargo/demo@1.0.0?vcs_url=secret"},
		{Type: Library, Ecosystem: "rubygems", Name: "demo", Version: "1.0", PURL: "pkg:gem/demo@1.0?download_url=secret"},
	}
	for _, tc := range []struct{ ecosystem, name, version string }{
		{"deb", "lib", "1.2.3"},
		{"generic", "lib", "1.2.3"},
		{"npm", "@private/lib", "1.0.0"},
		{"npm", "@foo/lib", "latest"},
		{"npm", "lib", "^1.2.3"},
		{"npm", "file:/app", "1.2.3"},
		{"nuget", "lib", "[1.0,2.0)"},
		{"pypi", "lib", "1.0+local"},
		{"pypi", "lib", "==1.*"},
		{"pypi", "../name", "1.0.0"},
		{"pypi", "lib", ""},
		{"golang", "127.0.0.1/foo", "v1.0.0"},
		{"golang", "git.foo.local/lib", "v1.0.0"},
		{"golang", "example.org/lib", "(devel)"},
		{"golang", "github.com/org/api", "v1.0.0"},
		{"golang", "example.org/lib", "v0.0.0-00010101000000-000000000000"},
		{"golang", "./foo", "v1.0.0"},
		{"golang", "stdlib", "v1.24.0"},
		{"golang", "example.org/app", "v1.2.3-devel"},
		{"golang", "example.org/app", "v1.2.3+dirty"},
		{"maven", "file:secret", "1.0"},
		{"maven", "org.demo/lib", "1.0-SNAPSHOT"},
		{"maven", "org.demo/lib", "[1,2)"},
		{"maven", "org.demo/lib", "${version}"},
		{"maven", "lib", "1.0.0"},
		{"gem", "foo", "~> 1.2"},
		{"gem", "foo", "1.x"},
		{"cargo", "lib", "1.0"},
		{"cargo", "lib", "*"},
		{"cargo", "../local", "1.2.3"},
	} {
		components = append(components, Component{Type: Library, Ecosystem: tc.ecosystem, Name: tc.name, Version: tc.version})
	}
	for i := range components {
		components[i].ID = fmt.Sprintf("c%d", i)
	}
	out, err := p.Lookup(t.Context(), Batch{Components: components})
	require.NoError(t, err)
	require.Empty(t, out.Errors)
	require.Len(t, out.Findings, len(components))
	for _, f := range out.Findings {
		require.Equal(t, Unknown, f.Status)
	}
}

func TestDepsDevNoRedirectOrLostPage(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		p := depsFixture(t, func(r *http.Request) *http.Response {
			calls++
			require.Equal(t, depsDevEndpoint, r.URL.String())
			if calls == 1 {
				return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"a","version":"1.0.0"}},"version":{"isDeprecated":true}}],"nextPageToken":"two"}`)
			}
			if interrupt {
				cancel()
				return providerReply(429, "")
			}
			resp := providerReply(307, "")
			resp.Header.Set("Location", "https://elsewhere.invalid/")
			return resp
		})
		out, err := p.Lookup(ctx, Batch{Components: []Component{
			{ID: "a", Type: Library, Ecosystem: "npm", Name: "a", Version: "1.0.0"},
			{ID: "b", Type: Library, Ecosystem: "npm", Name: "b", Version: "1.0.0"},
		}})
		cancel()
		if interrupt {
			require.ErrorIs(t, err, context.Canceled)
		} else {
			require.NoError(t, err)
		}
		require.Equal(t, 2, calls)
		require.Equal(t, []Finding{{ID: "a", Source: "depsdev", Scope: Upstream, Status: Deprecated}}, out.Findings)
		require.Len(t, out.Errors, 1)
		require.Equal(t, "b", out.Errors[0].ID)
	}
}

func TestDepsDevCachesCompletedPageAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var requests [][]depsRequest
	provider := depsFixture(t, func(r *http.Request) *http.Response {
		var body struct{ Requests []depsRequest }
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		requests = append(requests, body.Requests)
		switch len(requests) {
		case 1:
			return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"a","version":"1.0.0"}},"version":{"isDeprecated":true}}],"nextPageToken":"two"}`)
		case 2:
			cancel()
			return providerReply(429, "")
		default:
			return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"b","version":"1.0.0"}}}]}`)
		}
	})
	p := newCachedProvider(depsDevName, provider)
	batch := Batch{Components: []Component{
		{ID: "first", Type: Library, Ecosystem: "npm", Name: "a", Version: "1.0.0"},
		{ID: "second", Type: Library, Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}}
	partial := p.lookup(ctx, batch)
	require.Len(t, partial.Errors, 1)
	require.Equal(t, "second", partial.Errors[0].ID)
	batch.Components[0].ID = "next-image"
	out := p.lookup(t.Context(), batch)
	require.Len(t, requests, 3)
	require.Equal(t, requests[0][1:], requests[2], "only the unfinished component should be retried")
	require.Empty(t, out.Errors)
	require.Equal(t, Finding{ID: "next-image", Source: depsDevName, Scope: Upstream, Status: Deprecated}, out.Findings[0])
}

func TestDepsDevRetriesOnlyOmittedResponses(t *testing.T) {
	var requests [][]depsRequest
	provider := depsFixture(t, func(r *http.Request) *http.Response {
		var body struct{ Requests []depsRequest }
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		requests = append(requests, body.Requests)
		if len(requests) == 1 {
			// A matching row without a deprecation is a completed unknown.
			// The row for another version of b does not answer our request.
			return providerReply(200, `{"responses":[
				{"request":{"versionKey":{"system":"NPM","name":"a","version":"1.0.0"}},"version":{"isDeprecated":false}},
				{"request":{"versionKey":{"system":"NPM","name":"b","version":"2.0.0"}},"version":{"isDeprecated":true}}
			]}`)
		}
		return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"b","version":"1.0.0"}},"version":{"isDeprecated":true}}]}`)
	})
	p := newCachedProvider(depsDevName, provider)
	batch := Batch{Components: []Component{
		{ID: "first", Type: Library, Ecosystem: "npm", Name: "a", Version: "1.0.0"},
		{ID: "second", Type: Library, Ecosystem: "npm", Name: "b", Version: "1.0.0"},
	}}
	first := p.lookup(t.Context(), batch)
	batch.Components[1].ID = "next-image"
	next := p.lookup(t.Context(), batch)
	require.Len(t, requests, 2)
	require.Equal(t, []depsRequest{{Key: depsKey{System: "NPM", Name: "b", Version: "1.0.0"}}}, requests[1])
	require.Len(t, first.Errors, 1)
	require.Equal(t, "second", first.Errors[0].ID)
	require.Len(t, first.Findings, 2)
	require.Equal(t, Unknown, first.Findings[1].Status)
	require.Empty(t, next.Errors)
	require.Len(t, next.Findings, 2)
	require.Equal(t, Finding{ID: "next-image", Source: depsDevName, Scope: Upstream, Status: Deprecated}, next.Findings[1])
	require.Equal(t, next, p.lookup(t.Context(), batch))
	require.Len(t, requests, 2, "the retry completed both answers")
}

func TestDepsDevConflictsRetryWithoutLosingOtherAnswers(t *testing.T) {
	const deprecated = `{"request":{"versionKey":{"system":"NPM","name":"demo","version":"1.0.0"}},"version":{"isDeprecated":true}}`
	const current = `{"request":{"versionKey":{"system":"NPM","name":"demo","version":"1.0.0"}},"version":{"isDeprecated":false}}`
	const other = `{"request":{"versionKey":{"system":"NPM","name":"other","version":"1.0.0"}},"version":{"isDeprecated":true}}`
	var requests [][]depsRequest
	provider := depsFixture(t, func(r *http.Request) *http.Response {
		var b struct{ Requests []depsRequest }
		require.NoError(t, json.NewDecoder(r.Body).Decode(&b))
		requests = append(requests, b.Requests)
		if len(requests) == 1 {
			return providerReply(200, `{"responses":[`+deprecated+`,`+current+`,`+deprecated+`,`+other+`]}`)
		}
		return providerReply(200, `{"responses":[`+deprecated+`]}`)
	})
	p := newCachedProvider(depsDevName, provider)
	b := Batch{Components: []Component{
		{ID: "a", Type: Library, Ecosystem: "npm", Name: "demo", Version: "1.0.0"},
		{ID: "b", Type: Library, Ecosystem: "npm", Name: "other", Version: "1.0.0"},
	}}
	first := p.lookup(t.Context(), b)
	require.Equal(t, Unknown, first.Findings[0].Status)
	require.Equal(t, Deprecated, first.Findings[1].Status)
	require.Len(t, first.Errors, 1)
	require.Equal(t, "a", first.Errors[0].ID)
	next := p.lookup(t.Context(), b)
	require.Equal(t, Deprecated, next.Findings[0].Status)
	require.Equal(t, next, p.lookup(t.Context(), b))
	require.Len(t, requests, 2)
	require.Equal(t, requests[0][:1], requests[1])
}

func TestDepsDevRememberedPrivacyOverridesCachedNotice(t *testing.T) {
	calls := 0
	p := depsFixture(t, func(*http.Request) *http.Response {
		calls++
		return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"NPM","name":"demo","version":"1.0.0"}},"version":{"isDeprecated":true,"deprecatedReason":"public notice"}}]}`)
	})
	run := &Run{selected: []*cachedProvider{newCachedProvider(depsDevName, p)}}
	c := Component{ID: "first", Type: Library, Ecosystem: "npm", Name: "demo", Version: "1.0.0"}
	first := run.Lookup(t.Context(), Batch{Components: []Component{c}})
	require.Equal(t, Deprecated, first.Findings[0].Status)
	run.RememberPrivate(c.PrivacyKey())
	c.ID = "next"
	next := run.Lookup(t.Context(), Batch{Components: []Component{c}})
	require.Equal(t, []Finding{{ID: c.ID, Scope: Upstream, Source: depsDevName, Status: Unknown}}, next.Findings)
	require.Equal(t, 1, calls)
}

func TestDepsDevPrivateCopySuppressesCoordinate(t *testing.T) {
	calls := 0
	p := depsFixture(t, func(*http.Request) *http.Response { calls++; return providerReply(200, `{}`) })
	copies := []Component{
		{ID: "public", Type: Library, Ecosystem: "pypi", Name: "my-demo", Version: "1.0.0"},
		{ID: "equivalent", Type: Library, Ecosystem: "pypi", Name: "my-demo", Version: "1.0"},
		{ID: "go", Type: Library, Ecosystem: "go", Name: "example.org/Lib", Version: "v1.0.0"},
		{ID: "gem", Type: Library, Ecosystem: "gem", Name: "demo", Version: "2.0"},
		{ID: "direct", Type: Library, Ecosystem: "pypi", Name: "My_Demo", Version: "1.0.0", Private: true},
		{ID: "module", Type: Library, Ecosystem: "GOLANG", Name: "example.org/lib", Version: "v1.1.0", Private: true},
		{ID: "ruby", Type: Library, Ecosystem: "RubyGems", Name: "Demo", Version: "1.0", Private: true},
		{ID: "npm-copy", Type: Library, Ecosystem: "npm", Name: "widget", Version: "1.0.0"},
		{ID: "npm-private", Type: Library, Ecosystem: "npm", Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0?repository_url=mirror"},
	}
	for _, batch := range [][]Component{copies, copies[:4], copies[7:8]} {
		out, err := p.Lookup(t.Context(), Batch{Components: batch})
		require.NoError(t, err)
		require.Len(t, out.Findings, len(batch))
		for _, f := range out.Findings {
			require.Equal(t, Unknown, f.Status)
		}
	}
	require.Zero(t, calls)
}

func TestDepsDevGoModuleCase(t *testing.T) {
	t.Setenv("GOENV", "off")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")
	const mixed, lower = "example.org/Team/Lib", "example.org/team/lib"
	for _, tc := range []struct {
		name, module, purl, private string
		send                        bool
	}{
		{"original path", mixed, mixed, "", true},
		{"Trivy lowercased PURL", mixed, lower, "", true},
		{"contradictory case", lower, mixed, "", false},
		{"original prefix", mixed, mixed, "example.org/Team", false},
		{"normalized prefix", mixed, mixed, "example.org/team", false},
		{"normalized input", lower, lower, "example.org/Team", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOPRIVATE", tc.private)
			var sent []depsRequest
			p := depsFixture(t, func(r *http.Request) *http.Response {
				var b struct{ Requests []depsRequest }
				require.NoError(t, json.NewDecoder(r.Body).Decode(&b))
				sent = append(sent, b.Requests...)
				return providerReply(200, `{"responses":[{"request":{"versionKey":{"system":"GO","name":"example.org/Team/Lib","version":"v1.0.0"}},"version":{"isDeprecated":true}}]}`)
			})
			component := Component{Type: Library, Ecosystem: "golang", ID: "a", Name: tc.module, Version: "v1.0.0", PURL: "pkg:golang/" + tc.purl + "@v1.0.0"}
			out, err := p.Lookup(t.Context(), Batch{Components: []Component{component}})
			require.NoError(t, err)
			if !tc.send {
				require.Empty(t, sent)
				return
			}
			require.Equal(t, []depsRequest{{Key: depsKey{System: "GO", Name: mixed, Version: "v1.0.0"}}}, sent)
			require.Len(t, out.Findings, 1)
			require.Equal(t, Deprecated, out.Findings[0].Status)
		})
	}
}

func TestDepsDevGoPrivacySettings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "goenv")
	policy := "GOPRIVATE=example.org/team\r\nGONOSUMDB=example.com/*\nGONOPROXY=example.net/other\n"
	require.NoError(t, os.WriteFile(file, []byte(policy), 0o600))
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")
	batch := Batch{Components: []Component{
		{ID: "a", Type: Library, Ecosystem: "go", Name: "example.org/Team/demo", Version: "v1.0.0"},
		{ID: "b", Type: Library, Ecosystem: "golang", Name: "example.org/team/demo", Version: "v1.0.0"},
		{ID: "c", Type: Library, Ecosystem: "golang", Name: "example.com/lib", Version: "v1.0.0"},
		{ID: "d", Type: Library, Ecosystem: "go", Name: "example.net/other", Version: "v1.0.0"},
	}}
	for _, tc := range []struct{ file, private, want string }{
		{file, "", ""}, // A second installation can't expose the policy-covered module.
		{file, "example.net/other", "example.org/Team/demo,example.org/team/demo"},
		{"off", "example.net/other", "example.org/Team/demo,example.org/team/demo,example.com/lib"},
		{t.TempDir(), "", ""}, // Fail closed for non-regular policy files.
	} {
		t.Setenv("GOENV", tc.file)
		t.Setenv("GOPRIVATE", tc.private)
		var sent []string
		p := depsFixture(t, func(r *http.Request) *http.Response {
			require.NotEmpty(t, tc.want, "sent a private Go module")
			var b struct{ Requests []depsRequest }
			require.NoError(t, json.NewDecoder(r.Body).Decode(&b))
			for _, req := range b.Requests {
				sent = append(sent, req.Key.Name)
			}
			return providerReply(404, "")
		})
		out, err := p.Lookup(t.Context(), batch)
		require.NoError(t, err)
		require.Equal(t, tc.want, strings.Join(sent, ","))
		require.Len(t, out.Errors, len(sent), "HTTP 404 did not answer any sent requests")
		require.Len(t, out.Findings, len(batch.Components)-len(sent))
	}
}

func TestDepsDevBatchesAndDuplicateAnswers(t *testing.T) {
	var components []Component
	for i := range 501 {
		name := fmt.Sprintf("lib%d", i)
		components = append(components, Component{ID: name, Type: Library, Ecosystem: "npm", Name: name, Version: "1.0.0"})
	}
	components = append(components, Component{ID: "copy", Type: Library, Ecosystem: "npm", Name: "lib0", Version: "1.0.0"})
	const first = `{"request":{"versionKey":{"system":"NPM","name":"lib0","version":"1.0.0"}},"version":{"isDeprecated":true,"deprecatedReason":"old"}}`
	const last = `{"request":{"versionKey":{"system":"NPM","name":"lib500","version":"1.0.0"}},"version":{"isDeprecated":true}}`
	var sizes []int
	p := depsFixture(t, func(r *http.Request) *http.Response {
		var b struct{ Requests []json.RawMessage }
		require.NoError(t, json.NewDecoder(r.Body).Decode(&b))
		sizes = append(sizes, len(b.Requests))
		switch len(sizes) {
		case 1:
			return providerReply(200, `{"responses":[`+first+`,`+last+`],"nextPageToken":"two"}`)
		case 2:
			return providerReply(200, `{"responses":[`+first+`],"nextPageToken":"two"}`)
		default:
			return providerReply(404, "")
		}
	})
	out, err := p.Lookup(t.Context(), Batch{Components: components})
	require.NoError(t, err)
	require.Equal(t, []int{500, 500, 1}, sizes)
	require.Empty(t, out.Findings)
	require.Len(t, out.Errors, 502)
	for i, id := range []string{"lib0", "copy"} {
		require.Equal(t, ComponentError{ID: id, Source: depsDevName, Reason: "duplicate deps.dev response"}, out.Errors[i])
	}
	require.Equal(t, "invalid deps.dev pagination", out.Errors[2].Reason)
	require.Equal(t, "lib500", out.Errors[501].ID)
}

func TestDepsDevBoundsPublisherNoticeBeforeCaching(t *testing.T) {
	calls := 0
	p := depsFixture(t, func(_ *http.Request) *http.Response {
		calls++
		return providerReply(200, `{"responses":[{
			"request":{"versionKey":{"system":"NPM","name":"demo","version":"1.0.0"}},
			"version":{"isDeprecated":true,"deprecatedReason":"`+strings.Repeat("x", 1<<20)+`"}}]}`)
	})
	provider := newCachedProvider(depsDevName, p)
	for _, id := range []string{"a", "b"} {
		out := provider.lookup(t.Context(), Batch{Components: []Component{{ID: id, Type: Library, Ecosystem: "npm", Name: "demo", Version: "1.0.0"}}})
		require.Len(t, out.Findings, 1)
		require.Equal(t, Deprecated, out.Findings[0].Status)
		require.Equal(t, 1024+len("…"), len(out.Findings[0].Reason))
	}
	require.Equal(t, 1, calls)
}

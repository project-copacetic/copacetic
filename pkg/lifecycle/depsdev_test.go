package lifecycle

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func depsFixture(t *testing.T, fn providerTransport) LifecycleProvider {
	t.Helper()
	p, ok := newDepsDev().(*depsDevProvider)
	require.True(t, ok)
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
		{"versionKey":{"system":"PYPI","name":"Django","version":"4.2.1"}},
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
				{"request":{"versionKey":{"system":"PYPI","name":"Django","version":"4.2.1"}},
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
		{ID: "py", Type: Library, Ecosystem: "pypi", Name: "Django", Version: "4.2.1", PURL: "pkg:pypi/django@4.2.1"},
		{ID: "go", Type: Library, Ecosystem: "golang", Name: "github.com/Group/Lib", Version: "v1.0.0", PURL: "pkg:golang/github.com/Group/Lib@v1.0.0"},
		{ID: "nuget", Type: Library, Ecosystem: "nuget", Name: "Package.Lib", Version: "2.0.1"},
		{ID: "java", Type: Library, Ecosystem: "maven", Name: "org.demo/lib", Version: "1.0.0.Final", PURL: "pkg:maven/org.demo/lib@1.0.0.Final"},
		{ID: "ruby", Type: Library, Ecosystem: "gem", Name: "rack", Version: "3.0.0", PURL: "pkg:gem/rack@3.0.0"},
		{ID: "rust", Type: Library, Ecosystem: "cargo", Name: "lib-core", Version: "1.2.3", PURL: "pkg:cargo/lib-core@1.2.3"},
		{ID: "hidden", Type: Library, Ecosystem: "npm", Name: "secret", Version: "1.0.0", Private: true},
	}})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, APIVersion, out.APIVersion)
	require.Empty(t, out.Errors)
	require.Len(t, out.Findings, 8)
	got := make(map[string]Finding)
	for _, f := range out.Findings {
		got[f.ID] = f
	}
	for _, id := range []string{"py", "go", "nuget", "ruby", "rust", "hidden"} {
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

func TestDepsDevPrivateCopySuppressesCoordinate(t *testing.T) {
	calls := 0
	p := depsFixture(t, func(*http.Request) *http.Response { calls++; return providerReply(200, `{}`) })
	copies := []Component{
		{ID: "public", Type: Library, Ecosystem: "pypi", Name: "my-demo", Version: "1.0.0"},
		{ID: "equivalent", Type: Library, Ecosystem: "pypi", Name: "my-demo", Version: "1.0"},
		{ID: "direct", Type: Library, Ecosystem: "pypi", Name: "My_Demo", Version: "1.0.0", Private: true},
	}
	for _, batch := range [][]Component{copies, copies[:1]} {
		out, err := p.Lookup(t.Context(), Batch{Components: batch})
		require.NoError(t, err)
		require.Len(t, out.Findings, len(batch))
		for _, f := range out.Findings {
			require.Equal(t, Unknown, f.Status)
		}
	}
	require.Zero(t, calls)
}

func TestDepsDevGoPrivacySettings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "goenv")
	require.NoError(t, os.WriteFile(file, []byte("GOPRIVATE=example.org/team\nGONOSUMDB=example.com/*\n"), 0o600))
	t.Setenv("GOENV", file)
	t.Setenv("GOPRIVATE", "")
	t.Setenv("GONOPROXY", "")
	t.Setenv("GONOSUMDB", "")
	p := depsFixture(t, func(*http.Request) *http.Response { t.Fatal("sent module covered by go env -w"); return nil })
	result, err := p.Lookup(t.Context(), Batch{Components: []Component{
		{ID: "a", Type: Library, Ecosystem: "golang", Name: "example.org/team/demo", Version: "v1.0.0"},
		{ID: "b", Type: Library, Ecosystem: "golang", Name: "example.com/lib", Version: "v1.0.0"},
	}})
	require.NoError(t, err)
	require.Len(t, result.Findings, 2)
	t.Setenv("GOPRIVATE", "example.net/other")
	require.Equal(t, "example.net/other,example.com/*", goPrivacyPatterns())
	t.Setenv("GOENV", "off")
	require.Equal(t, "example.net/other", goPrivacyPatterns())
}

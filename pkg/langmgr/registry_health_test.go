package langmgr

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestReleaseWarning(t *testing.T) {
	require.Equal(t, "https://registry.npmjs.org/@org%2Fpkg/1.0.0", releaseEndpoint(utils.NodePackages, "@org/pkg", "1.0.0"))
	require.Equal(t, "https://pypi.org/pypi/demo/1.0.0/json", releaseEndpoint(utils.PythonPackages, "demo", "1.0.0"))
	require.Equal(t, "https://api.nuget.org/v3/registration5-gz-semver2/my.pkg/1.0.1.json", releaseEndpoint(utils.DotNetPackages, "My.Pkg", "1.0.1"))
	for payload, want := range map[string]string{
		`{"info":{"yanked":true}}`: "release yanked on PyPI", `{"deprecated":"use another release"}`: "release deprecated on npm",
		`{"listed":false}`: "release unlisted on NuGet", `{"listed":true}`: "", `{"deprecated":false}`: "",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, payload) }))
		got, err := releaseWarning(t.Context(), srv.URL)
		srv.Close()
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
}

func TestNuGetReleaseEndpointUsesNormalizedVersion(t *testing.T) {
	const base = "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/"
	for _, tc := range []struct{ pin, leaf string }{
		{"13.0.1.0", "13.0.1"},
		{"013.00.01+Build.5", "13.0.1"},
		{"13.0.1.0-RC.2+Build.5", "13.0.1-rc.2"},
		{"13.0.1.2", "13.0.1.2"},
	} {
		require.Equal(t, base+tc.leaf+".json", releaseEndpoint(utils.DotNetPackages, "Newtonsoft.Json", tc.pin), tc.pin)
	}
}

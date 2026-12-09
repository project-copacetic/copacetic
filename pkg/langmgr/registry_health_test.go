package langmgr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryChecker_PyPIYankedAdvancesToNextHealthyPatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/requests/json":
			_, _ = w.Write([]byte(`{
				"releases": {
					"2.32.0": [{"yanked": true, "yanked_reason": "regression in cert handling"}],
					"2.32.1": [{"yanked": true, "yanked_reason": "packaging issue"}],
					"2.32.2": [{"yanked": false}],
					"2.32.3": [{"yanked": false}],
					"2.33.0": [{"yanked": false}]
				}
			}`))
		case "/badpkg":
			_, _ = w.Write([]byte(`{
				"versions": {
					"1.2.4": {"deprecated": "broken CJS export, use 1.2.5"},
					"1.2.5": {}
				}
			}`))
		case "/v3/registration5-gz-semver2/my.pkg/1.0.1.json":
			_, _ = w.Write([]byte(`{
				"listed": false
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc := &RegistryChecker{
		Client:       srv.Client(),
		PyPIBaseURL:  srv.URL,
		NpmBaseURL:   srv.URL,
		NuGetBaseURL: srv.URL,
	}

	// PyPI yanked 2.32.0 -> suggests 2.32.3 (latest healthy same-line patch when bake age is 0).
	st, err := rc.CheckReleaseStatus(context.Background(), utils.PythonPackages, "requests", "2.32.0")
	require.NoError(t, err)
	assert.True(t, st.YankedOrDeprecated)
	assert.Contains(t, st.Reason, "regression in cert handling")
	assert.Equal(t, "2.32.3", st.SuggestedVersion)

	// PyPI healthy 2.32.2 -> advances to latest healthy same-line patch 2.32.3.
	st, err = rc.CheckReleaseStatus(context.Background(), utils.PythonPackages, "requests", "2.32.2")
	require.NoError(t, err)
	assert.False(t, st.YankedOrDeprecated)
	assert.Equal(t, "2.32.3", st.SuggestedVersion)

	// PyPI healthy 2.32.3 (already latest on 2.32.x) -> clean, no suggestion.
	st, err = rc.CheckReleaseStatus(context.Background(), utils.PythonPackages, "requests", "2.32.3")
	require.NoError(t, err)
	assert.False(t, st.YankedOrDeprecated)
	assert.Empty(t, st.SuggestedVersion)

	// npm deprecated 1.2.4 -> suggests 1.2.5.
	st, err = rc.CheckReleaseStatus(context.Background(), utils.NodePackages, "badpkg", "1.2.4")
	require.NoError(t, err)
	assert.True(t, st.YankedOrDeprecated)
	assert.Equal(t, "1.2.5", st.SuggestedVersion)

	// NuGet unlisted 1.0.1 -> flagged.
	st, err = rc.CheckReleaseStatus(context.Background(), utils.DotNetPackages, "My.Pkg", "1.0.1")
	require.NoError(t, err)
	assert.True(t, st.YankedOrDeprecated)
	assert.Contains(t, st.Reason, "unlisted")
}

func TestRegistryChecker_LatestBakedSameMinorPatch(t *testing.T) {
	now := time.Date(2024, 9, 1, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/axios":
			// 1.7.4 is un-deprecated buggy hotfix, 1.7.5 is baked (>7d), 1.7.6 is fresh (<7d), 1.8.0 is next minor.
			_, _ = w.Write([]byte(`{
				"versions": {
					"1.7.4": {},
					"1.7.5": {},
					"1.7.6": {},
					"1.8.0": {}
				},
				"time": {
					"1.7.4": "2024-08-13T19:33:11Z",
					"1.7.5": "2024-08-23T13:32:37Z",
					"1.7.6": "2024-08-30T19:56:49Z",
					"1.8.0": "2024-08-20T00:00:00Z"
				}
			}`))
		case "/pypi/urllib3/json":
			// 1.26.17 is first fix, 1.26.19 is baked (>7d), 1.26.20 is fresh (<7d).
			_, _ = w.Write([]byte(`{
				"releases": {
					"1.26.17": [{"yanked": false, "upload_time_iso_8601": "2024-07-01T00:00:00Z"}],
					"1.26.19": [{"yanked": false, "upload_time_iso_8601": "2024-08-15T00:00:00Z"}],
					"1.26.20": [{"yanked": false, "upload_time_iso_8601": "2024-08-30T00:00:00Z"}],
					"1.27.0":  [{"yanked": false, "upload_time_iso_8601": "2024-08-01T00:00:00Z"}]
				}
			}`))
		case "/pypi/tiny/json":
			// 0.0.z must not auto-advance because patch bumps can be breaking.
			_, _ = w.Write([]byte(`{
				"releases": {
					"0.0.1": [{"yanked": false, "upload_time_iso_8601": "2024-07-01T00:00:00Z"}],
					"0.0.2": [{"yanked": false, "upload_time_iso_8601": "2024-07-10T00:00:00Z"}]
				}
			}`))
		case "/notime":
			// Missing npm publish timestamps must NOT be treated as baked.
			_, _ = w.Write([]byte(`{
				"versions": {
					"2.1.0": {},
					"2.1.1": {}
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rc := &RegistryChecker{
		Client:          srv.Client(),
		PyPIBaseURL:     srv.URL,
		NpmBaseURL:      srv.URL,
		NuGetBaseURL:    srv.URL,
		MinPatchBakeAge: DefaultMinPatchBakeAge,
		Now:             func() time.Time { return now },
	}

	// npm: axios 1.7.4 advances to baked 1.7.5 (skips day-2 fresh 1.7.6 and minor 1.8.0).
	// Missing publish timestamps must NOT be treated as baked.
	nodeUpdates := unversioned.LangUpdatePackages{
		{Name: "axios", InstalledVersion: "1.7.3", FixedVersion: "1.7.4"},
		{Name: "notime", InstalledVersion: "2.0.9", FixedVersion: "2.1.0"},
	}
	notes := ResolveHealthyTargetVersions(context.Background(), utils.NodePackages, nodeUpdates, rc)
	assert.Equal(t, "1.7.5", nodeUpdates[0].FixedVersion)
	assert.Equal(t, "2.1.0", nodeUpdates[1].FixedVersion, "unknown publish timestamp must not be treated as baked")
	require.Len(t, notes, 1)
	assert.Contains(t, notes[0], "latest baked same-line patch 1.7.5")

	// PyPI: urllib3 1.26.17 advances to baked 1.26.19 (skips fresh 1.26.20 and minor 1.27.0).
	pyUpdates := unversioned.LangUpdatePackages{
		{Name: "urllib3", InstalledVersion: "1.26.16", FixedVersion: "1.26.17"},
		{Name: "tiny", InstalledVersion: "0.0.0", FixedVersion: "0.0.1"},
	}
	pyNotes := ResolveHealthyTargetVersions(context.Background(), utils.PythonPackages, pyUpdates, rc)
	assert.Equal(t, "1.26.19", pyUpdates[0].FixedVersion)
	assert.Equal(t, "0.0.1", pyUpdates[1].FixedVersion, "0.0.z must not auto-advance")
	require.Len(t, pyNotes, 1)
	assert.Contains(t, pyNotes[0], "1.26.19")
}

func TestRegistryChecker_LargeNpmDocumentAndOversizedCap(t *testing.T) {
	// Pad an npm packument beyond 4 MiB (like webpack/react/typescript) to verify
	// valid large responses decode cleanly, while responses exceeding the cap
	// return a distinct size-limit error rather than truncated JSON syntax errors.
	pad := strings.Repeat("x", (5<<20)+1024)
	largeDoc := `{"name":"bigpkg","description":"` + pad + `","versions":{"1.0.0":{"deprecated":"broken"},"1.0.1":{}},"time":{"1.0.0":"2024-01-01T00:00:00Z","1.0.1":"2024-01-10T00:00:00Z"}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(largeDoc))
	}))
	defer srv.Close()

	rc := &RegistryChecker{
		Client:     srv.Client(),
		NpmBaseURL: srv.URL,
	}
	st, err := rc.CheckReleaseStatus(context.Background(), utils.NodePackages, "bigpkg", "1.0.0")
	require.NoError(t, err, "npm document > 4 MiB must decode cleanly within npmMaxRegistryJSONBytes")
	assert.True(t, st.YankedOrDeprecated)
	assert.Equal(t, "1.0.1", st.SuggestedVersion)

	rcCapped := &RegistryChecker{
		Client:           srv.Client(),
		NpmBaseURL:       srv.URL,
		MaxResponseBytes: 1 << 20,
	}
	_, err = rcCapped.CheckReleaseStatus(context.Background(), utils.NodePackages, "bigpkg", "1.0.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded")
}

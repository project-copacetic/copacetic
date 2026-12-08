package langmgr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckPythonRequiresDistConstraints(t *testing.T) {
	installedRequires := map[string][]string{
		"requests": {
			"urllib3 (<1.27,>=1.21.1)",
			"charset-normalizer (<4,>=2)",
			"PySocks (!=1.5.7,>=1.5.6) ; extra == 'socks'", // conditional extra — ignored
		},
		"boto3": {
			"botocore>=1.34.0,<1.35.0",
		},
	}

	// Safe patch within bounds -> no violations.
	assert.Empty(t, CheckPythonRequiresDistConstraints(installedRequires, map[string]string{
		"urllib3": "1.26.19",
	}))

	// Breaking jump across upper bound -> violation detected.
	violations := CheckPythonRequiresDistConstraints(installedRequires, map[string]string{
		"urllib3": "2.0.7",
		"PySocks": "1.5.7", // conditional extra must NOT trigger
	})
	require.Len(t, violations, 1)
	assert.Equal(t, "requests", violations[0].Dependent)
	assert.Equal(t, "urllib3", violations[0].Dependency)
	assert.ErrorContains(t, FormatConstraintViolations("python", violations), "requests requires urllib3 <1.27,>=1.21.1 (planned 2.0.7)")

	// PEP 440 wildcard exclusion !=1.2.* rejects 1.2.4 but allows 1.3.0.
	wildcardReqs := map[string][]string{
		"app": {"foo (!=1.2.*,>=1.0.0)"},
	}
	assert.Len(t, CheckPythonRequiresDistConstraints(wildcardReqs, map[string]string{"foo": "1.2.4"}), 1)
	assert.Empty(t, CheckPythonRequiresDistConstraints(wildcardReqs, map[string]string{"foo": "1.3.0"}))
}

func TestCheckNodeDependencyConstraints(t *testing.T) {
	manifests := []NodePackageManifest{
		{
			Name: "my-app",
			Dependencies: map[string]string{
				"minimatch": "^3.0.4",
			},
			PeerDependencies: map[string]string{
				"react": ">=18.0.0 <19.0.0",
			},
		},
	}

	assert.Empty(t, CheckNodeDependencyConstraints(manifests, map[string]string{
		"minimatch": "3.1.4",
		"react":     "18.3.1",
	}))

	violations := CheckNodeDependencyConstraints(manifests, map[string]string{
		"minimatch": "9.0.7",
		"react":     "19.0.0",
	})
	require.Len(t, violations, 2)
	err := FormatConstraintViolations("nodejs", violations)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "my-app requires minimatch ^3.0.4 (planned 9.0.7)")
	assert.Contains(t, err.Error(), "my-app requires react >=18.0.0 <19.0.0 (planned 19.0.0)")
}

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

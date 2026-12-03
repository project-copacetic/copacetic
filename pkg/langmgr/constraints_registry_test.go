package langmgr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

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

	// PyPI yanked 2.32.0 -> suggests 2.32.2 (lowest healthy same-line patch).
	st, err := rc.CheckReleaseStatus(context.Background(), utils.PythonPackages, "requests", "2.32.0")
	require.NoError(t, err)
	assert.True(t, st.YankedOrDeprecated)
	assert.Contains(t, st.Reason, "regression in cert handling")
	assert.Equal(t, "2.32.2", st.SuggestedVersion)

	// PyPI healthy 2.32.2 -> clean.
	st, err = rc.CheckReleaseStatus(context.Background(), utils.PythonPackages, "requests", "2.32.2")
	require.NoError(t, err)
	assert.False(t, st.YankedOrDeprecated)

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

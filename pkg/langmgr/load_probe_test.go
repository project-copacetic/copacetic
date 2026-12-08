package langmgr

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvaluateDifferentialProbe(t *testing.T) {
	// Baseline passes + candidate passes -> passed
	res := EvaluateDifferentialProbe("requests", nil, nil)
	assert.Equal(t, ProbePassed, res.Verdict)

	// Baseline passes + candidate fails -> regression (e.g. python-multipart 0.0.13 rename)
	res = EvaluateDifferentialProbe("multipart", nil, errors.New("ModuleNotFoundError: No module named 'multipart'"))
	assert.Equal(t, ProbeRegression, res.Verdict)

	// Baseline fails + candidate fails -> inconclusive (e.g. ESM-only package probed with require())
	res = EvaluateDifferentialProbe("chalk", errors.New("ERR_REQUIRE_ESM"), errors.New("ERR_REQUIRE_ESM"))
	assert.Equal(t, ProbeInconclusive, res.Verdict)
}

func TestBuildLoadProbeArgs_NoShell(t *testing.T) {
	pyArgs := BuildPythonLoadProbeArgs("", "multipart")
	assert.Equal(t, "python3", pyArgs[0])
	assert.Equal(t, "-I", pyArgs[1])
	assert.Equal(t, "-c", pyArgs[2])
	assert.Equal(t, "multipart", pyArgs[4])

	nodeArgs := BuildNodeLoadProbeArgs("", "minimatch")
	assert.Equal(t, "node", nodeArgs[0])
	assert.Equal(t, "-e", nodeArgs[1])
	assert.Equal(t, "--", nodeArgs[3])
	assert.Equal(t, "minimatch", nodeArgs[4])

	optNodeArgs := BuildNodeLoadProbeArgs("", "--eval=process.exit(0)")
	assert.Equal(t, "--", optNodeArgs[3])
	assert.Equal(t, "--eval=process.exit(0)", optNodeArgs[4])
}

func TestDiffGoBuildSettings(t *testing.T) {
	orig := map[string]string{
		"CGO_ENABLED": "0",
		"-tags":       "netgo,osusergo",
		"GOAMD64":     "v1",
	}
	same := map[string]string{
		"CGO_ENABLED": "0",
		"-tags":       "netgo,osusergo",
		"GOAMD64":     "v1",
	}
	assert.Empty(t, DiffGoBuildSettings(orig, same))
	assert.NoError(t, FormatGoBuildSettingDrifts("/app/server", DiffGoBuildSettings(orig, same)))

	drifted := map[string]string{
		"CGO_ENABLED": "1",
		"-tags":       "",
		"GOAMD64":     "v1",
	}
	drifts := DiffGoBuildSettings(orig, drifted)
	require.Len(t, drifts, 2)
	err := FormatGoBuildSettingDrifts("/app/server", drifts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `CGO_ENABLED: original="0" rebuilt="1"`)
	assert.Contains(t, err.Error(), `-tags: original="netgo,osusergo" rebuilt=""`)

	// DefaultGODEBUG: newly added keys are allowed, but missing or changed existing keys must fail.
	origGodebug := map[string]string{
		"DefaultGODEBUG": "httplaxcontentlength=1,tls10server=1",
	}
	rebuiltAdded := map[string]string{
		"DefaultGODEBUG": "httplaxcontentlength=1,tls10server=1,x509negativeserial=1",
	}
	assert.Empty(t, DiffGoBuildSettings(origGodebug, rebuiltAdded))

	rebuiltDropped := map[string]string{
		"DefaultGODEBUG": "httplaxcontentlength=0,x509negativeserial=1",
	}
	godebugDrifts := DiffGoBuildSettings(origGodebug, rebuiltDropped)
	require.Len(t, godebugDrifts, 2)
	assert.Equal(t, "DefaultGODEBUG:httplaxcontentlength", godebugDrifts[0].Key)
	assert.Equal(t, "DefaultGODEBUG:tls10server", godebugDrifts[1].Key)
}

func TestCheckGoBinarySymbolReachability(t *testing.T) {
	linked := map[string]bool{
		"main.main":                     true,
		"golang.org/x/net/http2.Server": true,
	}
	unreach := CheckGoBinarySymbolReachability("/app/server", "golang.org/x/net", linked, []string{
		"golang.org/x/net/html.Parse",
	})
	assert.True(t, unreach.Reachable, "absence from go tool nm stays conservative (fail-safe) due to inlining")
	assert.Empty(t, unreach.ReachableSyms)
	assert.Contains(t, unreach.SuggestedVEXNote, "govulncheck")

	reach := CheckGoBinarySymbolReachability("/app/server", "golang.org/x/net", linked, []string{
		"golang.org/x/net/http2.Server",
	})
	assert.True(t, reach.Reachable)
	assert.Equal(t, []string{"golang.org/x/net/http2.Server"}, reach.ReachableSyms)
}

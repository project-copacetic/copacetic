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
	assert.Equal(t, "minimatch", nodeArgs[3])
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
}

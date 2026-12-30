package langmgr

import (
	"testing"

	"github.com/project-copacetic/copacetic/pkg/provenance"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

	// OCI-label `-X` ldflags injected by Copa when the original binary had none are allowed.
	origNoLdflags := map[string]string{"CGO_ENABLED": "0"}
	rebuiltInjectedX := map[string]string{
		"CGO_ENABLED": "0",
		"-ldflags":    `"-X github.com/org/app/version.RELEASE=v1.2.3 -X github.com/org/app/version.COMMIT=abc123"`,
	}
	assert.Empty(t, DiffGoBuildSettings(origNoLdflags, rebuiltInjectedX))

	// Non-`-X` ldflags injected when original had none (e.g. -extldflags) must still fail parity.
	rebuiltNonX := map[string]string{
		"CGO_ENABLED": "0",
		"-ldflags":    `"-s -w -extldflags=-static"`,
	}
	nonXDrifts := DiffGoBuildSettings(origNoLdflags, rebuiltNonX)
	require.Len(t, nonXDrifts, 1)
	assert.Equal(t, "-ldflags", nonXDrifts[0].Key)

	// Changed ldflags when original had ldflags must still fail parity.
	origWithLdflags := map[string]string{"CGO_ENABLED": "0", "-ldflags": `"-s -w"`}
	rebuiltDiffLdflags := map[string]string{"CGO_ENABLED": "0", "-ldflags": `"-X pkg.Ver=1.0"`}
	diffLdflags := DiffGoBuildSettings(origWithLdflags, rebuiltDiffLdflags)
	require.Len(t, diffLdflags, 1)
	assert.Equal(t, "-ldflags", diffLdflags[0].Key)

	// Implicit architecture defaults: pre-Go 1.23 ARM64 binaries omit GOARM64,
	// while Go 1.23+ explicitly records GOARM64=v8.0; likewise GOAMD64=v1 and GO386=sse2.
	assert.Empty(t, DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0"},
		map[string]string{"CGO_ENABLED": "0", "GOARM64": "v8.0", "GOAMD64": "v1", "GO386": "sse2"},
	))
	armDrifts := DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0"},
		map[string]string{"CGO_ENABLED": "0", "GOARM64": "v8.2"},
	)
	require.Len(t, armDrifts, 1)
	assert.Equal(t, "GOARM64", armDrifts[0].Key)

	// GO386 softfloat -> sse2 drift must be caught as hard drift.
	go386Drifts := DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0", "GO386": "softfloat"},
		map[string]string{"CGO_ENABLED": "0", "GO386": "sse2"},
	)
	require.Len(t, go386Drifts, 1)
	assert.Equal(t, "GO386", go386Drifts[0].Key)

	// GOARM legacy shorthand normalization (Go 1.22+): 5 == 5,softfloat, 6 == 6,hardfloat, 7 == 7,hardfloat.
	assert.Empty(t, DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0", "GOARM": "5"},
		map[string]string{"CGO_ENABLED": "0", "GOARM": "5,softfloat"},
	))
	assert.Empty(t, DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0", "GOARM": "6"},
		map[string]string{"CGO_ENABLED": "0", "GOARM": "6,hardfloat"},
	))
	assert.Empty(t, DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0", "GOARM": "7"},
		map[string]string{"CGO_ENABLED": "0", "GOARM": "7,hardfloat"},
	))
	// Genuine GOARM float-ABI mismatch must still fail parity.
	goarmDrifts := DiffGoBuildSettings(
		map[string]string{"CGO_ENABLED": "0", "GOARM": "7,softfloat"},
		map[string]string{"CGO_ENABLED": "0", "GOARM": "7,hardfloat"},
	)
	require.Len(t, goarmDrifts, 1)
	assert.Equal(t, "GOARM", goarmDrifts[0].Key)

	// DefaultGODEBUG: newly added keys are allowed, but missing or changed existing keys are reported.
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

func TestGoCompilerPolicyAndArchitecture(t *testing.T) {
	original := &provenance.BinaryInfo{Path: "/app", GoVersion: "go1.23.1", BuildSettings: map[string]string{"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1"}}
	image, err := goCompilerImage(original.GoVersion, "patch")
	require.NoError(t, err)
	require.Equal(t, "golang:1.23", image)
	image, err = goCompilerImage(original.GoVersion, "minor")
	require.NoError(t, err)
	require.Equal(t, "golang:1", image)
	_, err = goCompilerImage("devel", "patch")
	require.Error(t, err)
	candidate := *original
	candidate.GoVersion = "go1.23.2"
	require.NoError(t, verifyGoBuildParity(original, &candidate, "patch"))
	candidate.GoVersion = "go1.24.1"
	require.Error(t, verifyGoBuildParity(original, &candidate, "patch"))
	require.NoError(t, verifyGoBuildParity(original, &candidate, "minor"))
	candidate.GoVersion = "go1.22.10"
	require.Error(t, verifyGoBuildParity(original, &candidate, "minor"))
	candidate.GoVersion = "go1.23.2"
	candidate.BuildSettings = map[string]string{"GOOS": "linux", "GOARCH": "arm64", "GOARM64": "v8.0"}
	require.ErrorContains(t, verifyGoBuildParity(original, &candidate, "patch"), "GOARCH")
	candidate.BuildSettings = map[string]string{"GOOS": "darwin", "GOARCH": "amd64"}
	require.ErrorContains(t, verifyGoBuildParity(original, &candidate, "patch"), "GOOS")
	candidate.BuildSettings = map[string]string{"GOOS": "linux", "GOARCH": "amd64", "GOEXPERIMENT": "boringcrypto"}
	require.ErrorContains(t, verifyGoBuildParity(original, &candidate, "patch"), "GOEXPERIMENT")
	candidate.BuildSettings = nil
	require.ErrorContains(t, verifyGoBuildParity(original, &candidate, "patch"), "missing build settings")
}

func TestGoArchitectureLevels(t *testing.T) {
	for _, tc := range []struct{ key, implicit, explicit string }{
		{"GOPPC64", "power8", "power9"},
		{"GORISCV64", "rva20u64", "rva22u64"},
	} {
		def := map[string]string{tc.key: tc.implicit}
		nonDefault := map[string]string{tc.key: tc.explicit}
		require.Empty(t, DiffGoBuildSettings(nil, def))
		require.Empty(t, DiffGoBuildSettings(def, nil))
		require.Len(t, DiffGoBuildSettings(nonDefault, def), 1)
		require.Len(t, DiffGoBuildSettings(nonDefault, nil), 1)
	}
}

func TestGoParityRejectsCGOFlagDrift(t *testing.T) {
	for _, key := range []string{"CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS"} {
		t.Run(key, func(t *testing.T) {
			original := &provenance.BinaryInfo{Path: "/app", BuildSettings: map[string]string{"CGO_ENABLED": "1", key: "-fpack-struct=1"}}
			rebuilt := &provenance.BinaryInfo{BuildSettings: map[string]string{"CGO_ENABLED": "1"}}
			require.ErrorContains(t, verifyGoBuildParity(original, rebuilt, ""), key)
			rebuilt.BuildSettings[key] = "-fpack-struct=2"
			require.ErrorContains(t, verifyGoBuildParity(original, rebuilt, ""), key)
			rebuilt.BuildSettings[key] = original.BuildSettings[key]
			require.NoError(t, verifyGoBuildParity(original, rebuilt, ""))
		})
	}
}

func TestGoFIPSParity(t *testing.T) {
	binary := func(module, defaults string) *provenance.BinaryInfo {
		settings := map[string]string{"GOOS": "linux", "DefaultGODEBUG": defaults}
		if module != "" {
			settings["GOFIPS140"] = module
		}
		return &provenance.BinaryInfo{Path: "/app", BuildSettings: settings}
	}
	const on = "fips140=on"
	for _, tc := range []struct {
		name          string
		before, after *provenance.BinaryInfo
		wantErr       string
	}{
		{"unchanged", binary("latest", on), binary("latest", on), ""},
		{"omitted to off", binary("", ""), binary("off", "fips140=off"), ""},
		{"off to omitted", binary("off", "fips140=off"), binary("", ""), ""},
		{"lost module", binary("latest", on), binary("", ""), "GOFIPS140"},
		{"disabled", binary("latest", on), binary("off", on), "GOFIPS140"},
		{"changed snapshot", binary("v1.0.0-c2097c7c", on), binary("v1.26.0-cd900eea", on), "GOFIPS140"},
		{"enabled", binary("", ""), binary("latest", on), "GOFIPS140"},
		{"lost runtime default", binary("latest", on), binary("latest", ""), "DefaultGODEBUG:fips140"},
		{"relaxed runtime default", binary("latest", "fips140=only"), binary("latest", on), "DefaultGODEBUG:fips140"},
		{"unrelated default stays advisory", binary("latest", "fips140=on,httpmuxgo121=1"), binary("latest", on), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyGoBuildParity(tc.before, tc.after, "")
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

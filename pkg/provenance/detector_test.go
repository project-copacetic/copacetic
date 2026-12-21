package provenance

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseGoVersionOutput(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []*BinaryInfo
	}{
		{
			name: "single binary with full info",
			input: `=== BINARY: /coredns ===
/target/coredns: go1.20.7
	path	github.com/coredns/coredns
	mod	github.com/coredns/coredns	v1.11.1	h1:abc123
	dep	github.com/miekg/dns	v1.1.55	h1:def456
	dep	golang.org/x/net	v0.18.0	h1:ghi789
	build	-buildmode=exe
	build	CGO_ENABLED=0
	build	GOOS=linux
	build	GOARCH=amd64
	build	vcs=git
	build	vcs.revision=abc123def456
	build	vcs.time=2023-10-01T12:00:00Z
	build	vcs.modified=false

`,
			expected: []*BinaryInfo{
				{
					Path:       "/coredns",
					GoVersion:  "go1.20.7",
					ModulePath: "github.com/coredns/coredns",
					Main:       "github.com/coredns/coredns@v1.11.1",
					Dependencies: map[string]string{
						"github.com/miekg/dns": "v1.1.55",
						"golang.org/x/net":     "v0.18.0",
					},
					BuildSettings: map[string]string{
						"-buildmode":  "exe",
						"CGO_ENABLED": "0",
						"GOOS":        "linux",
						"GOARCH":      "amd64",
					},
					VCS: map[string]string{
						"vcs":          "git",
						"vcs.revision": "abc123def456",
						"vcs.time":     "2023-10-01T12:00:00Z",
						"vcs.modified": "false",
					},
				},
			},
		},
		{
			name: "multiple binaries",
			input: `=== DEBUG: /target contents ===
total 123456

=== DEBUG: bins found ===
/target/app1 /target/app2

=== BINARY: /app1 ===
/target/app1: go1.21.5
	path	github.com/example/app1
	mod	github.com/example/app1	v1.0.0	h1:abc
	build	CGO_ENABLED=0

=== BINARY: /app2 ===
/target/app2: go1.22.0
	path	github.com/example/app2
	mod	github.com/example/app2	v2.0.0	h1:def
	dep	github.com/pkg/errors	v0.9.1	h1:xyz
	build	CGO_ENABLED=1

`,
			expected: []*BinaryInfo{
				{
					Path:          "/app1",
					GoVersion:     "go1.21.5",
					ModulePath:    "github.com/example/app1",
					Main:          "github.com/example/app1@v1.0.0",
					Dependencies:  map[string]string{},
					BuildSettings: map[string]string{"CGO_ENABLED": "0"},
					VCS:           map[string]string{},
				},
				{
					Path:       "/app2",
					GoVersion:  "go1.22.0",
					ModulePath: "github.com/example/app2",
					Main:       "github.com/example/app2@v2.0.0",
					Dependencies: map[string]string{
						"github.com/pkg/errors": "v0.9.1",
					},
					BuildSettings: map[string]string{"CGO_ENABLED": "1"},
					VCS:           map[string]string{},
				},
			},
		},
		{
			name: "binary with NOT_GO_BINARY marker",
			input: `=== BINARY: /bin/sh ===
NOT_GO_BINARY

=== BINARY: /app ===
/target/app: go1.21.0
	path	github.com/example/app
	mod	github.com/example/app	v1.0.0	h1:abc

`,
			expected: []*BinaryInfo{
				{
					Path:          "/app",
					GoVersion:     "go1.21.0",
					ModulePath:    "github.com/example/app",
					Main:          "github.com/example/app@v1.0.0",
					Dependencies:  map[string]string{},
					BuildSettings: map[string]string{},
					VCS:           map[string]string{},
				},
			},
		},
		{
			name: "binary with ldflags",
			input: `=== BINARY: /myapp ===
/target/myapp: go1.21.0
	path	github.com/example/myapp
	mod	github.com/example/myapp	v1.0.0	h1:abc
	build	-ldflags=-s -w -X main.version=1.0.0

`,
			expected: []*BinaryInfo{
				{
					Path:          "/myapp",
					GoVersion:     "go1.21.0",
					ModulePath:    "github.com/example/myapp",
					Main:          "github.com/example/myapp@v1.0.0",
					Dependencies:  map[string]string{},
					BuildSettings: map[string]string{"-ldflags": "-s -w -X main.version=1.0.0"},
					VCS:           map[string]string{},
				},
			},
		},
		{
			name:     "empty output",
			input:    "",
			expected: nil,
		},
		{
			name: "only debug output no binaries",
			input: `=== DEBUG: /target contents ===
total 0

=== DEBUG: bins found ===

`,
			expected: nil,
		},
		{
			name: "binary without Go version line",
			input: `=== BINARY: /corrupt ===
some garbage output

=== BINARY: /valid ===
/target/valid: go1.21.0
	path	github.com/example/valid

`,
			expected: []*BinaryInfo{
				{
					Path:          "/valid",
					GoVersion:     "go1.21.0",
					ModulePath:    "github.com/example/valid",
					Dependencies:  map[string]string{},
					BuildSettings: map[string]string{},
					VCS:           map[string]string{},
				},
			},
		},
	}

	detector := NewDetector()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := detector.parseGoVersionOutput(tt.input)

			if tt.expected == nil {
				assert.Nil(t, result)
				return
			}

			require.Len(t, result, len(tt.expected))

			for i, expected := range tt.expected {
				actual := result[i]
				assert.Equal(t, expected.Path, actual.Path, "Path mismatch for binary %d", i)
				assert.Equal(t, expected.GoVersion, actual.GoVersion, "GoVersion mismatch for binary %d", i)
				assert.Equal(t, expected.ModulePath, actual.ModulePath, "ModulePath mismatch for binary %d", i)
				assert.Equal(t, expected.Main, actual.Main, "Main mismatch for binary %d", i)
				assert.Equal(t, expected.Dependencies, actual.Dependencies, "Dependencies mismatch for binary %d", i)
				assert.Equal(t, expected.BuildSettings, actual.BuildSettings, "BuildSettings mismatch for binary %d", i)
				assert.Equal(t, expected.VCS, actual.VCS, "VCS mismatch for binary %d", i)
			}
		})
	}
}

func TestConvertBinaryInfoToBuildInfo(t *testing.T) {
	tests := []struct {
		name     string
		input    *BinaryInfo
		expected *BuildInfo
	}{
		{
			name:     "nil input",
			input:    nil,
			expected: nil,
		},
		{
			name: "full binary info",
			input: &BinaryInfo{
				Path:       "/coredns",
				GoVersion:  "go1.20.7",
				ModulePath: "github.com/coredns/coredns",
				Dependencies: map[string]string{
					"github.com/miekg/dns": "v1.1.55",
					"golang.org/x/net":     "v0.18.0",
				},
				BuildSettings: map[string]string{
					"CGO_ENABLED": "0",
					"GOOS":        "linux",
					"GOARCH":      "amd64",
					"-ldflags":    "-s -w",
					"-tags":       "netgo",
				},
				VCS: map[string]string{
					"vcs.revision": "abc123def456",
				},
			},
			expected: &BuildInfo{
				GoVersion:  "1.20.7",
				ModulePath: "github.com/coredns/coredns",
				CGOEnabled: false,
				Dependencies: map[string]string{
					"github.com/miekg/dns": "v1.1.55",
					"golang.org/x/net":     "v0.18.0",
				},
				BuildFlags: []string{"-ldflags=-s -w", "-tags=netgo"},
				BuildArgs: map[string]string{
					"GOOS":          "linux",
					"GOARCH":        "amd64",
					"_sourceCommit": "abc123def456",
					"_sourceRepo":   "https://github.com/coredns/coredns",
				},
			},
		},
		{
			name: "CGO enabled",
			input: &BinaryInfo{
				Path:       "/app",
				GoVersion:  "go1.21.0",
				ModulePath: "github.com/example/app",
				BuildSettings: map[string]string{
					"CGO_ENABLED": "1",
				},
				Dependencies: map[string]string{},
				VCS:          map[string]string{},
			},
			expected: &BuildInfo{
				GoVersion:    "1.21.0",
				ModulePath:   "github.com/example/app",
				CGOEnabled:   true,
				Dependencies: map[string]string{},
				BuildFlags:   []string{"-buildvcs=false"},
				BuildArgs: map[string]string{
					"_sourceRepo": "https://github.com/example/app",
				},
			},
		},
		{
			name: "k8s.io module path",
			input: &BinaryInfo{
				Path:          "/app",
				GoVersion:     "go1.21.0",
				ModulePath:    "k8s.io/autoscaler/cluster-autoscaler",
				Dependencies:  map[string]string{},
				BuildSettings: map[string]string{},
				VCS:           map[string]string{},
			},
			expected: &BuildInfo{
				GoVersion:    "1.21.0",
				ModulePath:   "k8s.io/autoscaler/cluster-autoscaler",
				CGOEnabled:   false,
				Dependencies: map[string]string{},
				BuildFlags:   []string{"-buildvcs=false"},
				BuildArgs: map[string]string{
					"_sourceRepo": "https://github.com/kubernetes/autoscaler",
				},
			},
		},
		{
			name: "golang.org/x module path",
			input: &BinaryInfo{
				Path:          "/app",
				GoVersion:     "go1.21.0",
				ModulePath:    "golang.org/x/tools/gopls",
				Dependencies:  map[string]string{},
				BuildSettings: map[string]string{},
				VCS:           map[string]string{},
			},
			expected: &BuildInfo{
				GoVersion:    "1.21.0",
				ModulePath:   "golang.org/x/tools/gopls",
				CGOEnabled:   false,
				Dependencies: map[string]string{},
				BuildFlags:   []string{"-buildvcs=false"},
				BuildArgs: map[string]string{
					"_sourceRepo": "https://github.com/golang/tools",
				},
			},
		},
		{
			name: "subpackage binary with Main field",
			input: &BinaryInfo{
				Path:       "/bin/amtool",
				GoVersion:  "go1.20.7",
				ModulePath: "github.com/prometheus/alertmanager/cmd/amtool",
				Main:       "github.com/prometheus/alertmanager@(devel)",
				Dependencies: map[string]string{
					"golang.org/x/net": "v0.10.0",
				},
				BuildSettings: map[string]string{
					"CGO_ENABLED": "0",
					"GOOS":        "linux",
					"GOARCH":      "arm64",
				},
				VCS: map[string]string{
					"vcs.revision": "abc123",
				},
			},
			expected: &BuildInfo{
				GoVersion:   "1.20.7",
				ModulePath:  "github.com/prometheus/alertmanager",
				MainPackage: "./cmd/amtool",
				CGOEnabled:  false,
				Dependencies: map[string]string{
					"golang.org/x/net": "v0.10.0",
				},
				BuildArgs: map[string]string{
					"GOOS":          "linux",
					"GOARCH":        "arm64",
					"_sourceCommit": "abc123",
					"_sourceRepo":   "https://github.com/prometheus/alertmanager",
				},
			},
		},
	}

	detector := NewDetector()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := detector.ConvertBinaryInfoToBuildInfo(tt.input)

			if tt.expected == nil {
				assert.Nil(t, result)
				return
			}

			require.NotNil(t, result)
			assert.Equal(t, tt.expected.GoVersion, result.GoVersion)
			assert.Equal(t, tt.expected.ModulePath, result.ModulePath)
			assert.Equal(t, tt.expected.MainPackage, result.MainPackage)
			assert.Equal(t, tt.expected.CGOEnabled, result.CGOEnabled)
			assert.Equal(t, tt.expected.Dependencies, result.Dependencies)
			assert.Equal(t, tt.expected.BuildFlags, result.BuildFlags)

			// Check BuildArgs - expected values should be present
			for k, v := range tt.expected.BuildArgs {
				assert.Equal(t, v, result.BuildArgs[k], "BuildArgs[%s] mismatch", k)
			}
		})
	}
}

func TestConvertBinaryInfoToBuildInfoWithLabels(t *testing.T) {
	detector := NewDetector()

	t.Run("OCI labels fill missing VCS info", func(t *testing.T) {
		bi := &BinaryInfo{
			Path:       "/nginx-ingress-controller",
			GoVersion:  "go1.25.3",
			ModulePath: "k8s.io/ingress-nginx/cmd/nginx",
			Main:       "k8s.io/ingress-nginx@(devel)",
			Dependencies: map[string]string{
				"golang.org/x/net": "v0.46.0",
			},
			BuildSettings: map[string]string{
				"CGO_ENABLED": "0",
				"GOOS":        "linux",
				"GOARCH":      "amd64",
				"-trimpath":   "true",
			},
			VCS: map[string]string{},
		}
		labels := map[string]string{
			"org.opencontainers.image.revision": "52c0a83ac9bc72e9",
			"org.opencontainers.image.source":   "https://github.com/kubernetes/ingress-nginx",
		}

		result := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, labels)
		require.NotNil(t, result)
		assert.Equal(t, "52c0a83ac9bc72e9", result.BuildArgs["_sourceCommit"])
		// Source repo derived from module path takes precedence
		assert.Equal(t, "https://github.com/kubernetes/ingress-nginx", result.BuildArgs["_sourceRepo"])
	})

	t.Run("VCS info takes precedence over OCI labels", func(t *testing.T) {
		bi := &BinaryInfo{
			Path:          "/app",
			GoVersion:     "go1.21.0",
			ModulePath:    "github.com/example/app",
			Dependencies:  map[string]string{},
			BuildSettings: map[string]string{},
			VCS: map[string]string{
				"vcs.revision": "from-binary",
			},
		}
		labels := map[string]string{
			"org.opencontainers.image.revision": "from-label",
		}

		result := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, labels)
		require.NotNil(t, result)
		assert.Equal(t, "from-binary", result.BuildArgs["_sourceCommit"])
	})

	t.Run("nil labels behaves like ConvertBinaryInfoToBuildInfo", func(t *testing.T) {
		bi := &BinaryInfo{
			Path:          "/app",
			GoVersion:     "go1.21.0",
			ModulePath:    "github.com/example/app",
			Dependencies:  map[string]string{},
			BuildSettings: map[string]string{},
			VCS:           map[string]string{},
		}

		result := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
		require.NotNil(t, result)
		assert.Equal(t, "", result.BuildArgs["_sourceCommit"])
	})
}

func TestRetryScript(t *testing.T) {
	script := retryScript("go mod download", 3)

	// Verify the script contains key elements
	assert.Contains(t, script, "max_retry=3")
	assert.Contains(t, script, "go mod download")
	assert.Contains(t, script, "sleep $delay")
	assert.Contains(t, script, "retry=$((retry+1))")
}

func TestStripOuterQuotes(t *testing.T) {
	cases := []struct{ in, want string }{
		{`"-s -w -X main.version=1.0"`, `-s -w -X main.version=1.0`},
		{`'single quoted'`, `single quoted`},
		{`no quotes`, `no quotes`},
		{`""`, ``},
		{`''`, ``},
		{`"unterminated`, `"unterminated`},
		{`unterminated"`, `unterminated"`},
		{`"`, `"`},
		{``, ``},
		{`a`, `a`},
		{`"mixed'`, `"mixed'`},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, stripOuterQuotes(tc.in), "input=%q", tc.in)
	}
}

func TestConvertBinaryInfoToBuildInfo_StripsLdflagsQuotes(t *testing.T) {
	detector := NewDetector()
	bi := &BinaryInfo{
		Path:       "/coredns",
		GoVersion:  "go1.21.0",
		ModulePath: "github.com/coredns/coredns",
		BuildSettings: map[string]string{
			"CGO_ENABLED": "0",
			// go version -m reports ldflags with literal outer quotes —
			// detector must strip them so `go build` does not reject the flag.
			"-ldflags": `"-s -w -X github.com/coredns/coredns/coremain.GitCommit=ae2bbc2"`,
		},
	}
	result := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
	require.NotNil(t, result)
	require.Len(t, result.BuildFlags, 2) // -ldflags + -buildvcs=false (no VCS info)
	assert.Equal(t, `-ldflags=-s -w -X github.com/coredns/coredns/coremain.GitCommit=ae2bbc2`, result.BuildFlags[0],
		"detector must strip outer quotes from ldflags")
}

func TestBinaryReplacementEvidence(t *testing.T) {
	bins := NewDetector().parseGoVersionOutput(`=== BINARY: /app ===
/target/app: go1.25.1
 dep example.org/a v1.2.1
 => example.org/a v1.2.0
 dep example.org/b v1.2.1
 => ../local (devel)
 dep example.org/c v1.2.1
 => fork.org/c v1.2.2
`)
	require.Len(t, bins, 1)
	assert.Equal(t, map[string]string{"example.org/a": "v1.2.0"}, bins[0].Dependencies)
}

func TestConvertAndConstructBuildCommand_PreservesAndValidatesBuildSettings(t *testing.T) {
	detector := NewDetector()
	rebuilder := NewRebuilder()

	t.Run("forwards GOAMD64, GOEXPERIMENT, and -buildmode=pie", func(t *testing.T) {
		bi := &BinaryInfo{
			Path:       "/app/server",
			GoVersion:  "go1.23.1",
			ModulePath: "example.com/app",
			BuildSettings: map[string]string{
				"CGO_ENABLED": "0",
				"GOOS":        "linux",
				"GOARCH":      "amd64",
				"GOAMD64":     "v2",
				"GOARM64":     "v8.2", // mismatched arch — must not be forwarded
				"GOPPC64":     "power9", "GORISCV64": "rva22u64",
				"GOEXPERIMENT": "boringcrypto,rangefunc",
				"-buildmode":   "pie",
			},
			VCS: map[string]string{"vcs.revision": "deadbeef"},
		}
		buildInfo := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
		require.NotNil(t, buildInfo)
		assert.Equal(t, "v2", buildInfo.BuildArgs["GOAMD64"])
		assert.Empty(t, buildInfo.BuildArgs["GOARM64"], "arch-mismatched GOARM64 must not be forwarded for amd64")
		assert.Equal(t, "boringcrypto,rangefunc", buildInfo.BuildArgs["GOEXPERIMENT"])
		assert.Contains(t, buildInfo.BuildFlags, "-buildmode=pie")

		cmd, _, err := rebuilder.constructBuildCommandParts(buildInfo, "go", "/out/server")
		require.NoError(t, err)
		assert.Contains(t, cmd, "GOAMD64=v2")
		assert.Contains(t, cmd, "GOEXPERIMENT=boringcrypto,rangefunc")
		assert.Contains(t, cmd, "-buildmode=pie")
		assert.NotContains(t, cmd, "GOARM64=")
		assert.NotContains(t, cmd, "GOPPC64=")
		assert.NotContains(t, cmd, "GORISCV64=")
	})

	t.Run("forwards settings for matching architectures", func(t *testing.T) {
		cases := []struct {
			arch, key, val string
		}{
			{"386", "GO386", "softfloat"},
			{"arm", "GOARM", "7,softfloat"},
			{"arm64", "GOARM64", "v8.2,lse,crypto"},
			{"ppc64le", "GOPPC64", "power9"},
			{"ppc64", "GOPPC64", "power10"},
			{"riscv64", "GORISCV64", "rva22u64"},
			{"riscv64", "GORISCV64", "rva23u64"},
		}
		for _, tc := range cases {
			bi := &BinaryInfo{
				Path:       "/app/bin",
				GoVersion:  "go1.23.1",
				ModulePath: "example.com/app",
				BuildSettings: map[string]string{
					"GOOS":   "linux",
					"GOARCH": tc.arch,
					tc.key:   tc.val,
				},
				VCS: map[string]string{"vcs.revision": "deadbeef"},
			}
			buildInfo := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
			cmd, _, err := rebuilder.constructBuildCommandParts(buildInfo, "go", "/out/bin")
			require.NoError(t, err)
			assert.Contains(t, cmd, tc.key+"="+tc.val)
		}
	})

	t.Run("preserves GOFIPS140 without duplicating the compiler-generated snapshot tag", func(t *testing.T) {
		for _, tc := range []struct{ module, tags, wantTags string }{
			{"latest", "netgo", "netgo"},
			{"off", "netgo", "netgo"},
			{"v1.0.0", "fips140v1.0", ""},
			{"v1.0.0-c2097c7c", "netgo,fips140v1.0", "netgo"},
			{"v1.26.0-cd900eea", "netgo,fips140v1.26,fips140v1.26", "netgo,fips140v1.26"},
		} {
			bi := &BinaryInfo{BuildSettings: map[string]string{"GOFIPS140": tc.module, "-tags": tc.tags}}
			buildInfo := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
			cmd, _, err := rebuilder.constructBuildCommandParts(buildInfo, "go", "/out/bin")
			require.NoError(t, err)
			require.Contains(t, cmd, "GOFIPS140="+tc.module+" ")
			if tc.wantTags == "" {
				require.NotContains(t, cmd, "-tags=")
			} else {
				require.Contains(t, buildInfo.BuildFlags, "-tags="+tc.wantTags)
			}
		}
	})

	t.Run("rejects unsafe or invalid build settings before shell eval", func(t *testing.T) {
		for _, tc := range []struct{ key, val string }{
			{"GOAMD64", "v2;id"},
			{"GO386", "sse2$(whoami)"},
			{"GOARM", "7,weird"},
			{"GOFIPS140", "latest unexpected"},
			{"GOFIPS140", "../v1.0.0"},
			{"GOFIPS140", "v1.0.0-invalid"},
			{"GOPPC64", "power11"},
			{"GORISCV64", "rva21u64"},
			{"GOARM64", "v8.2;rm -rf /"},
			{"GOEXPERIMENT", "boringcrypto;touch /tmp/pwn"},
		} {
			buildInfo := &BuildInfo{
				BuildArgs: map[string]string{
					"GOOS":   "linux",
					"GOARCH": "amd64",
					tc.key:   tc.val,
				},
			}
			_, _, err := rebuilder.constructBuildCommandParts(buildInfo, "go", "/out/bin")
			require.Error(t, err, "must reject invalid %s=%q", tc.key, tc.val)
		}
	})

	t.Run("omits default exe and unsupported non-executable buildmodes", func(t *testing.T) {
		for _, mode := range []string{"exe", "c-shared", "plugin"} {
			bi := &BinaryInfo{
				Path:          "/app/bin",
				GoVersion:     "go1.23.1",
				ModulePath:    "example.com/app",
				BuildSettings: map[string]string{"-buildmode": mode},
				VCS:           map[string]string{"vcs.revision": "deadbeef"},
			}
			buildInfo := detector.ConvertBinaryInfoToBuildInfoWithLabels(bi, nil)
			for _, f := range buildInfo.BuildFlags {
				assert.NotContains(t, f, "-buildmode=")
			}
		}
	})
}

func TestCompilerExperimentVersion(t *testing.T) {
	for _, version := range []string{"go1.26.11-X:boringcrypto", "go1.26.11 X:boringcrypto"} {
		bins := NewDetector().parseGoVersionOutput("=== BINARY: /app ===\n/target/app: " + version + "\n build GOOS=linux\n")
		require.Len(t, bins, 1)
		require.Equal(t, "go1.26.11", bins[0].GoVersion)
		require.Equal(t, "boringcrypto", bins[0].BuildSettings["GOEXPERIMENT"])
	}
}

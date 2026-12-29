package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/solver/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseGoRelease(t *testing.T) {
	for in, want := range map[string]string{
		"go1.21.5":                           "go1.21.5",
		"1.21.5":                             "go1.21.5",
		"v1.21.5":                            "go1.21.5",
		"go1.20":                             "go1.20",
		"go1.21.5 X:boringcrypto":            "go1.21.5",
		"1.21.9 (Red Hat 1.21.9-1.el9_4)":    "go1.21.9",
		"go1.21.5-bigcorp":                   "go1.21.5",
		"1.22rc1":                            "go1.22rc1",
		"1.22.0-rc.1":                        "go1.22rc1",
		"1.22.0-0":                           "go1.22.0",
		"devel go1.23-abcdef Thu Jan 1 1970": "",
		"1.21.9, 1.22.2":                     "",
		"":                                   "",
		"go1.21.5;id":                        "",
		"unknown":                            "",
	} {
		assert.Equal(t, want, ParseGoRelease(in), "input %q", in)
	}
}

func TestSelectToolchain(t *testing.T) {
	tests := []struct {
		name, version, level string
		want                 goToolchain
		wantErr              bool
	}{
		{"no level keeps the release", "1.21.5", "", goToolchain{release: "go1.21.5"}, false},
		{"no level, experiment suffix", "1.21.5 X:boringcrypto", "", goToolchain{release: "go1.21.5"}, false},
		{"no level, unknown version", "", "", goToolchain{env: "local"}, false},
		{"patch stays in the minor version", "1.21.5", "patch", goToolchain{env: "local", image: "golang:1.21", release: "go1.21"}, false},
		{"patch with release candidate", "1.22rc1", "patch", goToolchain{env: "local", image: "golang:1.22", release: "go1.22"}, false},
		{"patch, unknown version", "", "patch", goToolchain{}, true},
		{"minor uses the latest Go", "1.21.5", "minor", goToolchain{env: "local"}, false},
		{"major uses the latest Go", "1.21.5", "major", goToolchain{env: "local"}, false},
		{"unknown level", "1.21.5", "other", goToolchain{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectToolchain(tt.version, tt.level)
			assert.Equal(t, tt.wantErr, err != nil)
			assert.Equal(t, tt.want, got)
		})
	}
	assert.False(t, goToolchain{release: "go1.17"}.supportsBuildVCS())
	assert.True(t, goToolchain{release: "go1.18"}.supportsBuildVCS())
	assert.True(t, goToolchain{}.supportsBuildVCS())
}

// rebuildOps returns the image sources and the build command of the LLB that rebuilds a binary.
func rebuildOps(t *testing.T, goVersion, level string) (images []string, buildPrefix, chosenFrom string) {
	t.Helper()
	target := llb.Scratch()
	_, result, err := NewRebuilder().RebuildBinary(&RebuildContext{
		Strategy: RebuildStrategyHeuristic,
		BuildInfo: &BuildInfo{
			GoVersion:  goVersion,
			ModulePath: "github.com/org/app",
			BuildFlags: []string{"-buildvcs=false"},
			BuildArgs:  map[string]string{},
		},
		GoVCSURL:            "https://github.com/org/app@v1.0.0",
		ToolchainPatchLevel: level,
	}, map[string]string{"golang.org/x/net": "v0.23.0"}, nil, &target, "/usr/bin/app")
	require.NoError(t, err)
	def, err := result.BuildState.Marshal(t.Context())
	require.NoError(t, err)
	for _, raw := range def.Def {
		var op pb.Op
		require.NoError(t, op.UnmarshalVT(raw))
		if src := op.GetSource(); src != nil {
			images = append(images, src.Identifier)
		}
		if exec := op.GetExec(); exec != nil && slices.Contains(exec.Meta.Args, chooseToolchainScript) {
			chosenFrom = exec.Meta.Args[len(exec.Meta.Args)-1]
		}
		if file := op.GetFile(); file != nil {
			for _, action := range file.Actions {
				if mk := action.GetMkfile(); mk != nil && mk.Path == "/tmp/copa_build_prefix" {
					buildPrefix = string(mk.Data)
				}
			}
		}
	}
	return images, buildPrefix, chosenFrom
}

func TestRebuildBinaryToolchain(t *testing.T) {
	images, build, from := rebuildOps(t, "1.21.5", "")
	assert.NotContains(t, images, "docker-image://docker.io/library/golang:1.21")
	assert.Equal(t, "go1.21.5", from)
	assert.Contains(t, build, "GOTOOLCHAIN=$(cat "+chosenToolchainFile+") ")
	assert.Contains(t, build, "/usr/local/go/bin/go build")
	assert.Contains(t, build, "-buildvcs=false")

	images, build, from = rebuildOps(t, "1.17.3", "patch")
	assert.Empty(t, from)
	assert.Contains(t, images, "docker-image://docker.io/library/golang:1.17")
	assert.Contains(t, build, "GOTOOLCHAIN=local ")
	assert.Contains(t, build, toolchainDir+"/bin/go build")
	assert.NotContains(t, build, "-buildvcs", "Go 1.17 does not know the flag")

	// The image is a constant, so an unknown Go version does not prevent a rebuild.
	_, build, _ = rebuildOps(t, "", "")
	assert.Contains(t, build, "GOTOOLCHAIN=local ")
}

func TestChooseToolchainScript(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	for _, tt := range []struct{ name, selected, versions, want string }{
		{"the original release is enough", "go1.21.5", "go 1.21.5 1.21.13", "go1.21.5"},
		{"latest patch of the minor version that is needed", "go1.23.0", "go 1.21.13 1.23rc1 1.23.0 1.23.9 1.23.12 1.24.0", "go1.23.12"},
		{"the release list is unavailable", "go1.23.0", "", "go1.23.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakeGo := filepath.Join(dir, "go")
			script := "#!/bin/sh\ncase \"$1\" in env) echo " + tt.selected + " ;; list) echo '" + tt.versions + "' ;; esac\n"
			require.NoError(t, os.WriteFile(fakeGo, []byte(script), 0o700)) //nolint:gosec // test executable
			out := filepath.Join(dir, "chosen")
			cmd := exec.Command("sh", "-c", strings.ReplaceAll(chooseToolchainScript, chosenToolchainFile, out), "choose", fakeGo, "go1.21.5") //nolint:gosec // test script
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, string(output))
			got, err := os.ReadFile(out)
			require.NoError(t, err)
			assert.Equal(t, tt.want+"\n", string(got))
		})
	}
}

// The workspace of a nested module is in a directory above it.
func TestDropToolchainScript(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not available")
	}
	root := t.TempDir()
	module := filepath.Join(root, "services", "app")
	require.NoError(t, os.MkdirAll(module, 0o755))
	goWork, goMod := filepath.Join(root, "go.work"), filepath.Join(module, "go.mod")
	require.NoError(t, os.WriteFile(goWork, []byte("go 1.21.0\n\ntoolchain go1.21.5\n\nuse ./services/app\n"), 0o600))
	require.NoError(t, os.WriteFile(goMod, []byte("module example.org/app\n\ngo 1.21.0\n\ntoolchain go1.21.5\n"), 0o600))

	cmd := exec.Command("sh", "-c", dropToolchainScript, "copa-toolchain", goBin)
	cmd.Dir = module
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	for _, file := range []string{goWork, goMod} {
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.NotContains(t, string(content), "toolchain", file)
	}
}

package langmgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePythonWheelTags(t *testing.T) {
	rhel8Glibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 28, Arch: "x86_64"}
	bullseyeGlibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 31, Arch: "x86_64"}
	bookwormGlibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 36, Arch: "x86_64"}
	alpineMusl := PythonTargetABI{Libc: "musl", Major: 1, Minor: 2, Arch: "x86_64"}

	require.NoError(t, ValidatePythonWheelTags("demo", []string{"py3-none-any"}, PythonTargetABI{}))
	require.Error(t, ValidatePythonWheelTags("demo", nil, PythonTargetABI{}))
	require.Error(t, ValidatePythonWheelTags("demo", []string{"py3..py2-none-any"}, PythonTargetABI{}))
	require.NoError(t, ValidatePythonWheelTags("demo", []string{"py2.py3-none-any"}, PythonTargetABI{}))
	tests := []struct {
		name    string
		tags    []string
		abi     PythonTargetABI
		wantErr string
	}{
		{
			name: "pure python wheel passes on any target",
			tags: []string{"py3-none-any"},
			abi:  alpineMusl,
		},
		{
			name:    "manylinux_2_34 rejected on RHEL8 glibc 2.28 (cryptography 44.0.1+)",
			tags:    []string{"cp39-abi3-manylinux_2_34_x86_64"},
			abi:     rhel8Glibc,
			wantErr: "requires glibc >= 2.34, target has 2.28",
		},
		{
			name:    "manylinux_2_34 rejected on Debian bullseye glibc 2.31",
			tags:    []string{"cp39-abi3-manylinux_2_34_x86_64"},
			abi:     bullseyeGlibc,
			wantErr: "requires glibc >= 2.34, target has 2.31",
		},
		{
			name: "manylinux_2_34 accepted on Debian bookworm glibc 2.36",
			tags: []string{"cp39-abi3-manylinux_2_34_x86_64"},
			abi:  bookwormGlibc,
		},
		{
			name: "manylinux_2_28 accepted on RHEL8 glibc 2.28",
			tags: []string{"cp39-abi3-manylinux_2_28_x86_64"},
			abi:  rhel8Glibc,
		},
		{
			name: "legacy manylinux2014 accepted on RHEL8 glibc 2.28",
			tags: []string{"cp311-cp311-manylinux2014_x86_64"},
			abi:  rhel8Glibc,
		},
		{
			name:    "manylinux wheel rejected on Alpine musl",
			tags:    []string{"cp39-abi3-manylinux_2_28_x86_64"},
			abi:     alpineMusl,
			wantErr: "requires glibc, target uses musl",
		},
		{
			name: "musllinux_1_2 accepted on Alpine musl 1.2",
			tags: []string{"cp311-cp311-musllinux_1_2_x86_64"},
			abi:  alpineMusl,
		},
		{
			name:    "unproven bare linux_x86_64 rejected on known glibc target",
			tags:    []string{"cp311-cp311-linux_x86_64"},
			abi:     bullseyeGlibc,
			wantErr: "unproven linux_<arch> wheel tag",
		},
		{
			name: "multi-tag wheel passes if any tag is compatible",
			tags: []string{"cp39-abi3-manylinux_2_34_x86_64", "cp39-abi3-manylinux_2_28_x86_64"},
			abi:  rhel8Glibc,
		},
		{
			name: "unknown target libc rejects native wheels",
			tags: []string{"cp39-abi3-manylinux_2_34_x86_64"},
			abi:  PythonTargetABI{}, wantErr: "unknown target libc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePythonWheelTags("cryptography", tc.tags, tc.abi)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
		})
	}
}

func TestCompressedWheelPlatforms(t *testing.T) {
	// Single Tag emitted by maturin for the orjson 3.10.16 ARM64 wheel.
	const tag = "cp311-cp311-manylinux_2_17_aarch64.manylinux2014_aarch64"
	arm := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 36, Arch: "aarch64"}
	require.NoError(t, ValidatePythonWheelTags("orjson", []string{tag}, arm))
	for _, abi := range []PythonTargetABI{
		{Libc: "glibc", Major: 2, Minor: 36, Arch: "x86_64"},
		{Libc: "glibc", Major: 2, Minor: 16, Arch: "aarch64"},
		{Libc: "musl", Major: 1, Minor: 2, Arch: "aarch64"},
		{},
	} {
		require.Error(t, ValidatePythonWheelTags("orjson", []string{tag}, abi))
	}
	require.NoError(t, ValidatePythonWheelTags("demo", []string{"cp311-cp311-manylinux_2_38_aarch64.manylinux2014_aarch64"}, arm))
	require.ErrorContains(t, ValidatePythonWheelTags("demo", []string{tag + "."}, arm), "malformed wheel tag")
	require.Error(t, ValidatePythonWheelTags("demo", []string{"cp311-cp311-manylinux2014_x86_64.any"}, arm))
}

func TestParseTargetABIOutput(t *testing.T) {
	abi := ParseTargetABIOutput("glibc 2.31 x86_64\n")
	assert.Equal(t, PythonTargetABI{Libc: "glibc", Major: 2, Minor: 31, Arch: "x86_64"}, abi)

	musl := ParseTargetABIOutput("musl 1.2 aarch64")
	assert.Equal(t, PythonTargetABI{Libc: "musl", Major: 1, Minor: 2, Arch: "aarch64"}, musl)
}

func TestInspectStagedWheels(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	root := t.TempDir()
	result := filepath.Join(root, "tags.json")
	abi := PythonTargetABI{Libc: "musl", Major: 1, Minor: 2, Arch: "x86_64"}
	check := func() error {
		out, err := exec.Command(python, "-I", "-S", "-c", inspectStagedWheels, root, result).CombinedOutput()
		require.NoError(t, err, string(out))
		data, err := os.ReadFile(result)
		require.NoError(t, err)
		return validateStagedWheelTags(data, abi)
	}
	write := func(dir, headers string) {
		p := filepath.Join(root, dir+".dist-info")
		require.NoError(t, os.MkdirAll(p, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(p, "WHEEL"), []byte("Wheel-Version: 1.0\r\n"+headers+"\r\n"), 0o600))
	}
	require.ErrorContains(t, check(), "no staged wheel metadata")
	write("demo-1", "Tag: py3-none-any")
	require.NoError(t, check())
	for _, header := range []string{"Tag:", "Tag: ", "tag:\t"} {
		write("demo-2", header+"cp39-abi3-manylinux_2_34_x86_64")
		require.ErrorContains(t, check(), "requires glibc")
	}
	write("demo-2", "Generator: demo")
	require.ErrorContains(t, check(), "missing wheel tags")
	write("demo-2", "Tag: py3-none-any\r\nTag:")
	require.ErrorContains(t, check(), "malformed wheel tag")
	write("demo-2", "Tag: cp39-abi3-manylinux_2_34_x86_64\r\nTag: cp39-abi3-musllinux_1_2_x86_64")
	require.NoError(t, check())
}

func TestPythonToolingImageState_BindsTargetPlatform(t *testing.T) {
	arm64 := ispec.Platform{OS: "linux", Architecture: "arm64"}
	pm := &pythonManager{
		config: &buildkit.Config{Platform: &arm64},
	}
	st := pm.toolingImageState("docker.io/library/python:3.11-slim").Run(
		llb.Args([]string{"pip", "install", "--target", "/copa-pkgs", "urllib3==1.26.17"}),
	).Root()

	// Marshal with host platform amd64 (mirroring ExtractFileFromState); every op
	// in the tooling graph must still carry linux/arm64.
	def, err := st.Marshal(t.Context(), llb.LinuxAmd64)
	require.NoError(t, err)
	require.NotEmpty(t, def.Def)

	foundArm64 := false
	for _, dt := range def.Def {
		if strings.Contains(string(dt), "arm64") {
			foundArm64 = true
		}
		assert.NotContains(t, string(dt), "amd64", "tooling LLB ops must not fall back to host amd64")
	}
	assert.True(t, foundArm64, "tooling LLB ops must target configured arm64 platform")
}

func TestToolingWheelsUseTargetArchitecture(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		platform                        *ispec.Platform
		probe, compatible, incompatible string
	}{
		{"32-bit x86 on a 64-bit kernel", &ispec.Platform{OS: "linux", Architecture: "386"}, "glibc 2.31 x86_64", "manylinux_2_17_i686", "manylinux_2_17_x86_64"},
		{"32-bit ARM on a 64-bit kernel", &ispec.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, "musl 1.2 aarch64", "musllinux_1_2_armv7l", "musllinux_1_2_aarch64"},
		{"ARM v6 is not v7", &ispec.Platform{OS: "linux", Architecture: "arm", Variant: "v6"}, "glibc 2.31 armv7l", "manylinux_2_17_armv6l", "manylinux_2_17_armv7l"},
		{"ARM64 with no uname", &ispec.Platform{OS: "linux", Architecture: "arm64"}, "glibc 2.31", "manylinux2014_aarch64", "manylinux2014_x86_64"},
		{"no target platform", nil, "glibc 2.31 x86_64", "manylinux2014_x86_64", "manylinux2014_i686"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string][]byte{"/copa-target-abi": []byte(tc.probe)}
			gateway := &fakeGatewayClient{ref: &fakeGatewayReference{reads: new(int), files: files}}
			pm := pythonManager{config: &buildkit.Config{Client: gateway, Platform: tc.platform}}
			state := llb.Scratch()
			validate := func(tag string) error {
				files["/copa-staged-wheel-tags.json"] = []byte(`{"demo.dist-info":["cp311-cp311-` + tag + `"]}`)
				return pm.validateToolingStagedWheels(t.Context(), &state, &state)
			}
			require.NoError(t, validate(tc.compatible))
			require.ErrorContains(t, validate(tc.incompatible), "arch ")
			delete(files, "/copa-target-abi")
			require.ErrorContains(t, validate(tc.compatible), "unknown target libc")
		})
	}
}

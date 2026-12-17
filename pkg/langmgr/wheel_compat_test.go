package langmgr

import (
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

func TestParseTargetABIOutputAndStagedWheelTags(t *testing.T) {
	abi := ParseTargetABIOutput("glibc 2.31 x86_64\n")
	assert.Equal(t, PythonTargetABI{Libc: "glibc", Major: 2, Minor: 31, Arch: "x86_64"}, abi)

	musl := ParseTargetABIOutput("musl 1.2 aarch64")
	assert.Equal(t, PythonTargetABI{Libc: "musl", Major: 1, Minor: 2, Arch: "aarch64"}, musl)

	staged := ParseStagedWheelTags([]byte("cryptography\tcp39-abi3-manylinux_2_34_x86_64\nurllib3\tpy3-none-any\n"))
	assert.Equal(t, []string{"cp39-abi3-manylinux_2_34_x86_64"}, staged["cryptography"])
	assert.Equal(t, []string{"py3-none-any"}, staged["urllib3"])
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

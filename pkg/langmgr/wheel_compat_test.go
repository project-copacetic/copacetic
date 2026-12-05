package langmgr

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePythonWheelTags(t *testing.T) {
	rhel8Glibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 28, Arch: "x86_64"}
	bullseyeGlibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 31, Arch: "x86_64"}
	bookwormGlibc := PythonTargetABI{Libc: "glibc", Major: 2, Minor: 36, Arch: "x86_64"}
	alpineMusl := PythonTargetABI{Libc: "musl", Major: 1, Minor: 2, Arch: "x86_64"}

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
			name: "unknown target libc does not falsely reject",
			tags: []string{"cp39-abi3-manylinux_2_34_x86_64"},
			abi:  PythonTargetABI{},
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

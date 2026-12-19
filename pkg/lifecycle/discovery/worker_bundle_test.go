//go:build copa_workers

package discovery

import (
	"bytes"
	"debug/elf"
	"io"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBundledWorkers(t *testing.T) {
	workers := packaged()
	for arch, machine := range map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64} {
		t.Run(arch, func(t *testing.T) {
			w, ok := workers.mounts[arch]
			require.True(t, ok)
			_, err := w.Open("../copa")
			require.ErrorIs(t, err, fs.ErrNotExist)
			r, err := w.Open("copa")
			require.NoError(t, err)
			data, err := io.ReadAll(r)
			require.NoError(t, r.Close())
			require.NoError(t, err)
			require.Equal(t, w.size, int64(len(data)))
			bin, err := elf.NewFile(bytes.NewReader(data))
			require.NoError(t, err)
			require.Equal(t, machine, bin.Machine)
			for _, prog := range bin.Progs {
				require.NotEqual(t, elf.PT_INTERP, prog.Type, "worker must be static")
			}
		})
	}
}

package discovery

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPELibraryIdentification(t *testing.T) {
	for _, tc := range []struct {
		name       string
		magic      uint16
		dll, valid bool
		unknown    bool
	}{
		{"/renamed", 0x10b, true, true, false},
		{"/lib.dll", 0x20b, true, true, false},
		{"/app.dll", 0x20b, false, true, true},
		{"/corrupt.dll", 0x20b, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 1024)
			copy(data, "MZ")
			le := binary.LittleEndian
			le.PutUint32(data[60:], 128)
			if tc.valid {
				copy(data[128:], "PE\x00\x00")
			}
			size := uint16(224)
			if tc.magic == 0x20b {
				size = 240
			}
			flags := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE)
			if tc.dll {
				flags |= pe.IMAGE_FILE_DLL
			}
			_, err := binary.Encode(data[132:], le, pe.FileHeader{NumberOfSections: 1, SizeOfOptionalHeader: size, Characteristics: flags})
			require.NoError(t, err)
			le.PutUint16(data[152:], tc.magic)
			var m metadata
			inspectMetadata(t, &m, tc.name, data)
			inv := m.result()
			require.Empty(t, inv.Components)
			require.Equal(t, tc.unknown, len(inv.Gaps) != 0)
		})
	}
}

func TestPythonSharedLibraryWithEntryPoint(t *testing.T) {
	for _, tc := range []struct {
		name           string
		interp, soname bool
		want           int
	}{
		{"/renamed", false, true, 0}, {"/looks-like-libpython.so", true, true, 1}, {"/static-pie", false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 512)
			le := binary.LittleEndian
			put := func(at int, v any) { _, err := binary.Encode(data[at:], le, v); require.NoError(t, err) }
			h := elf.Header64{Type: uint16(elf.ET_DYN), Entry: 64, Phoff: 64, Phentsize: 56, Phnum: 2}
			copy(h.Ident[:], elf.ELFMAG)
			h.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
			h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
			put(0, h)
			put(64, elf.Prog64{Type: uint32(elf.PT_DYNAMIC), Off: 200, Filesz: 32})
			if tc.interp {
				put(120, elf.Prog64{Type: uint32(elf.PT_INTERP)})
			}
			if tc.soname {
				put(200, elf.Dyn64{Tag: int64(elf.DT_SONAME), Val: 1})
			}
			copy(data[280:], "Py_Main\x00libpython2.7.so.1.0\x00")
			var m metadata
			inspectMetadata(t, &m, tc.name, data)
			inv := m.result()
			require.Len(t, inv.Components, tc.want)
			require.Empty(t, inv.Gaps)
		})
	}
}

func TestELFLibrary32BigEndian(t *testing.T) {
	data := make([]byte, 512)
	order := binary.BigEndian
	put := func(at int, v any) { _, err := binary.Encode(data[at:], order, v); require.NoError(t, err) }
	h := elf.Header32{Type: uint16(elf.ET_DYN), Entry: 256, Phoff: 52, Phentsize: 32, Phnum: 1}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	put(0, h)
	put(52, elf.Prog32{Type: uint32(elf.PT_DYNAMIC), Off: 96, Filesz: 24})
	put(96, elf.Dyn32{Tag: int32(elf.DT_SONAME), Val: 1})
	file := io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))
	require.Equal(t, sharedObject, binaryHeader(data[:64], file))
	put(104, elf.Dyn32{Tag: int32(elf.DT_FLAGS_1), Val: uint32(elf.DF_1_PIE)})
	require.Equal(t, elfProgram, binaryHeader(data[:64], file))
	put(104, elf.Dyn32{})
	h.Phnum = 65535
	put(0, h)
	require.Equal(t, elfProgram, binaryHeader(data[:64], file), "invalid tables must not suppress executable probes")
}

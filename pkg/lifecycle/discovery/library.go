package discovery

import (
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"io"
	"math"
	"slices"
)

// A DLL is a PE image too. Require the NT signature, COFF flags and a
// plausible optional header rather than excluding files by extension.
func peLibrary(r *io.SectionReader, dos []byte) bool {
	if len(dos) < 64 || string(dos[:2]) != "MZ" {
		return false
	}
	le := binary.LittleEndian
	off := int64(le.Uint32(dos[60:]))
	var header [26]byte // signature, file header, optional header magic
	if _, err := r.ReadAt(header[:], off); err != nil || off < 64 || string(header[:4]) != "PE\x00\x00" {
		return false
	}
	var f pe.FileHeader
	_, err := binary.Decode(header[4:], le, &f)
	const flags = pe.IMAGE_FILE_DLL | pe.IMAGE_FILE_EXECUTABLE_IMAGE
	if err != nil || f.Characteristics&flags != flags || f.NumberOfSections == 0 || off+24+int64(f.SizeOfOptionalHeader)+40*int64(f.NumberOfSections) > r.Size() {
		return false
	}
	switch le.Uint16(header[24:]) {
	case 0x10b:
		return f.SizeOfOptionalHeader >= 224
	case 0x20b:
		return f.SizeOfOptionalHeader >= 240
	}
	return false
}

// Some shared libraries (notably libpython) have a nonzero ELF entry point.
// A SONAME without an interpreter or PIE flag identifies a library. Read only
// bounded tables; stripped files need not have any section headers.
func elfLibrary(r *io.SectionReader, h []byte, order binary.ByteOrder) bool {
	if len(h) < 64 || order.Uint16(h[16:]) != uint16(elf.ET_DYN) {
		return false
	}
	word, stride := 8, 56
	offset, info := order.Uint64(h[32:]), h[54:]
	switch h[elf.EI_CLASS] {
	case byte(elf.ELFCLASS32):
		word, stride = 4, 32
		offset, info = uint64(order.Uint32(h[28:])), h[42:]
	case byte(elf.ELFCLASS64):
	default:
		return false
	}
	count := int(order.Uint16(info[2:]))
	if int(order.Uint16(info)) != stride || count == 0 || count > 128 || offset > math.MaxInt64 {
		return false
	}
	programs := make([]byte, count*stride)
	if _, err := r.ReadAt(programs, int64(offset)); err != nil {
		return false
	}
	var off, size uint64
	for p := range slices.Chunk(programs, stride) {
		switch order.Uint32(p) {
		case uint32(elf.PT_INTERP):
			return false
		case uint32(elf.PT_DYNAMIC):
			off, size = elfWord(p[word:], word, order), elfWord(p[4*word:], word, order)
		}
	}
	return libraryTags(r, order, word, off, size)
}

func libraryTags(r *io.SectionReader, order binary.ByteOrder, word int, off, size uint64) bool {
	if size == 0 || size > 64<<10 || off > math.MaxInt64 || int(size)%(2*word) != 0 {
		return false
	}
	table := make([]byte, size)
	if _, err := r.ReadAt(table, int64(off)); err != nil {
		return false
	}
	soname := false
	for entry := range slices.Chunk(table, 2*word) {
		value := elfWord(entry[word:], word, order)
		switch elfWord(entry, word, order) {
		case uint64(elf.DT_NULL):
			return soname
		case uint64(elf.DT_SONAME):
			soname = value != 0
		case uint64(elf.DT_FLAGS_1):
			if value&uint64(elf.DF_1_PIE) != 0 {
				return false
			}
		}
	}
	return false
}

func elfWord(b []byte, width int, order binary.ByteOrder) uint64 {
	if width == 4 {
		return uint64(order.Uint32(b))
	}
	return order.Uint64(b)
}

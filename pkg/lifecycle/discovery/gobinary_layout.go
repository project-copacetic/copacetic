package discovery

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"math"
)

// The debug readers may expand a compressed ELF name table or copy a name
// once per symbol. A byte budget alone cannot bound that work. Check only
// those tables, leaving executable and build info parsing to debug/buildinfo.
func boundedObject(r io.ReaderAt) bool {
	var h [64]byte
	if _, err := r.ReadAt(h[:], 0); err != nil {
		return false
	}
	switch {
	case string(h[:4]) == elf.ELFMAG:
		var order binary.ByteOrder = binary.LittleEndian
		if elf.Data(h[elf.EI_DATA]) == elf.ELFDATA2MSB {
			order = binary.BigEndian
		}
		if elf.Class(h[elf.EI_CLASS]) == elf.ELFCLASS32 {
			var header elf.Header32
			if _, err := binary.Decode(h[:], order, &header); err != nil {
				return false
			}
			if !boundedELFCounts(header.Phnum, header.Shnum, header.Shstrndx) {
				return false
			}
			off := int64(header.Shoff) + int64(header.Shstrndx)*int64(header.Shentsize)
			var names elf.Section32
			return readObjectRecord(r, off, order, &names) && names.Flags&uint32(elf.SHF_COMPRESSED) == 0 && names.Size <= 64<<10
		}
		var header elf.Header64
		if _, err := binary.Decode(h[:], order, &header); err != nil {
			return false
		}
		if !boundedELFCounts(header.Phnum, header.Shnum, header.Shstrndx) || header.Shoff > math.MaxInt64 {
			return false
		}
		off := int64(header.Shoff) + int64(header.Shstrndx)*int64(header.Shentsize)
		var names elf.Section64
		return off >= 0 && readObjectRecord(r, off, order, &names) && names.Flags&uint64(elf.SHF_COMPRESSED) == 0 && names.Size <= 64<<10
	case string(h[:2]) == "MZ":
		off := int64(binary.LittleEndian.Uint32(h[0x3c:])) + 4
		var header pe.FileHeader
		if !readObjectRecord(r, off, binary.LittleEndian, &header) || header.NumberOfSections > 1024 || header.NumberOfSymbols > 65536 {
			return false
		}
		if header.PointerToSymbolTable == 0 {
			return true
		}
		table := int64(header.PointerToSymbolTable) + int64(header.NumberOfSymbols)*pe.COFFSymbolSize
		var size uint32
		if table > math.MaxUint32 || !readObjectRecord(r, table, binary.LittleEndian, &size) || size < 4 {
			return false
		}
		return boundedSymbolNames(r, table+4, size-4)
	}
	switch binary.BigEndian.Uint32(h[:]) {
	case macho.Magic32, macho.Magic64:
		return boundedMachO(r, h[:], binary.BigEndian)
	case 0xcefaedfe, 0xcffaedfe:
		return boundedMachO(r, h[:], binary.LittleEndian)
	}
	return false
}

func readObjectRecord(r io.ReaderAt, off int64, order binary.ByteOrder, record any) bool {
	return binary.Read(io.NewSectionReader(r, off, int64(binary.Size(record))), order, record) == nil
}

func boundedELFCounts(programs, sections, names uint16) bool {
	return programs <= 1024 && sections <= 1024 && names > 0 && names < sections
}

func boundedMachO(r io.ReaderAt, data []byte, order binary.ByteOrder) bool {
	var h macho.FileHeader
	n, err := binary.Decode(data, order, &h)
	if err != nil || h.Cmdsz > 256<<10 || h.Ncmd > 1024 {
		return false
	}
	if h.Magic == macho.Magic64 {
		n += 4
	}
	cmds := make([]byte, h.Cmdsz)
	if _, err := r.ReadAt(cmds, int64(n)); err != nil {
		return false
	}
	var symbols uint64
	for range h.Ncmd {
		if len(cmds) < 8 {
			return false
		}
		length := order.Uint32(cmds[4:])
		if length < 8 || uint64(length) > uint64(len(cmds)) {
			return false
		}
		if macho.LoadCmd(order.Uint32(cmds)) == macho.LoadCmdSymtab {
			var s macho.SymtabCmd
			if _, err := binary.Decode(cmds[:length], order, &s); err != nil {
				return false
			}
			symbols += uint64(s.Nsyms)
			if symbols > 65536 || !boundedSymbolNames(r, int64(s.Stroff), s.Strsize) {
				return false
			}
		}
		cmds = cmds[length:]
	}
	return true
}

// At most 65,536 symbols of at most 1 KiB each, even if every entry
// points at the same long name in the string table.
func boundedSymbolNames(r io.ReaderAt, off int64, size uint32) bool {
	if size > 4<<20 {
		return false
	}
	data := make([]byte, size)
	if _, err := r.ReadAt(data, off); err != nil {
		return false
	}
	for name := range bytes.SplitSeq(data, []byte{0}) {
		if len(name) > 1024 {
			return false
		}
	}
	return true
}

package discovery

import (
	"bytes"
	"cmp"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	purl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

// GoDetector reads linker metadata, including stripped and pre-Go 1.18 executables.
type GoDetector struct{}

type goProbe struct {
	ctx    context.Context
	file   *io.SectionReader
	budget int
	magic  bool
	err    error
}

func (GoDetector) Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error) {
	p := goProbe{ctx: ctx, file: io.NewSectionReader(r, 0, size), budget: 16 << 20}
	info, err := p.buildInfo()
	// debug/buildinfo masks I/O errors and treats non-Go objects as errors.
	if fail := cmp.Or(ctx.Err(), p.err); fail != nil || !p.magic {
		return nil, fail
	}
	if err != nil {
		return nil, fmt.Errorf("read Go build info: %w", err)
	}
	return goComponents(ctx, info)
}

// The debug readers explicitly permit panics on malformed objects.
func (p *goProbe) buildInfo() (info *debug.BuildInfo, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("malformed executable metadata")
		}
	}()
	if p.file.Size() < 64 || !p.boundedObject() {
		p.magic = false
		return nil, nil
	}
	return buildinfo.Read(p)
}

func (p *goProbe) ReadAt(buf []byte, off int64) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	if len(buf) > min(p.budget, 4<<20) {
		err := errors.New("exceeded Go build info read limit")
		if p.magic {
			p.err = err
		}
		return 0, err
	}
	p.budget -= len(buf)
	n, err := p.file.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		p.err = err
	}
	buf = buf[:n]
	p.magic = p.magic || bytes.Contains(buf, []byte("\xff Go buildinf:"))
	if p.magic && (bytes.Count(buf, []byte{'\n'}) > 65536 || bytes.Count(buf, []byte{'\t'}) > 4*65536) {
		p.err = errors.New("oversized Go build info")
		return 0, p.err
	}
	return n, err
}

// Bound what debug/buildinfo can expand *beyond* the read budget: compressed
// section strings in ELF and names copied once per symbol in PE and Mach-O.
func (p *goProbe) boundedObject() bool {
	var h [64]byte
	if _, err := p.ReadAt(h[:], 0); err != nil {
		return false
	}
	le := binary.LittleEndian
	switch {
	case string(h[:4]) == elf.ELFMAG:
		return p.boundedELF(h[:])
	case string(h[:2]) == "MZ":
		var f pe.FileHeader
		if !readRecord(p, int64(le.Uint32(h[0x3c:]))+4, le, &f) || f.NumberOfSections > 1024 || f.NumberOfSymbols > 65536 {
			return false
		}
		table := int64(f.PointerToSymbolTable) + int64(f.NumberOfSymbols)*pe.COFFSymbolSize
		var size uint32
		return f.PointerToSymbolTable == 0 ||
			(table <= math.MaxUint32 && readRecord(p, table, le, &size) && size >= 4 && p.symbolNames(table+4, size-4))
	}
	for _, order := range []binary.ByteOrder{le, binary.BigEndian} {
		switch order.Uint32(h[:]) {
		case macho.Magic32, macho.Magic64:
			return p.boundedMachO(h[:], order)
		}
	}
	return false
}

func readRecord[T uint32 | pe.FileHeader | elf.Section32 | elf.Section64](p *goProbe, off int64, order binary.ByteOrder, dest *T) bool {
	return binary.Read(io.NewSectionReader(p, off, int64(binary.Size(dest))), order, dest) == nil
}

func elfNames[T elf.Section32 | elf.Section64](p *goProbe, order binary.ByteOrder, programs, sections, index, stride uint16, table int64, dest *T) bool {
	off := table + int64(index)*int64(stride)
	return max(programs, sections) <= 1024 && index > 0 && index < sections && off >= table && readRecord(p, off, order, dest)
}

func (p *goProbe) boundedELF(data []byte) bool {
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(data[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	if elf.Class(data[elf.EI_CLASS]) == elf.ELFCLASS32 {
		var h elf.Header32
		var s elf.Section32
		_, err := binary.Decode(data, order, &h)
		return err == nil && elfNames(p, order, h.Phnum, h.Shnum, h.Shstrndx, h.Shentsize, int64(h.Shoff), &s) &&
			s.Flags&uint32(elf.SHF_COMPRESSED) == 0 && s.Size <= 64<<10
	}
	var h elf.Header64
	var s elf.Section64
	_, err := binary.Decode(data, order, &h)
	return err == nil && h.Shoff <= math.MaxInt64 && elfNames(p, order, h.Phnum, h.Shnum, h.Shstrndx, h.Shentsize, int64(h.Shoff), &s) &&
		s.Flags&uint64(elf.SHF_COMPRESSED) == 0 && s.Size <= 64<<10
}

func (p *goProbe) boundedMachO(data []byte, order binary.ByteOrder) bool {
	var h macho.FileHeader
	n, err := binary.Decode(data, order, &h)
	if err != nil || h.Ncmd > 1024 {
		return false
	}
	if h.Magic == macho.Magic64 {
		n += 4
	}
	cmds, err := metadataBytes(p.ctx, io.NewSectionReader(p, int64(n), int64(h.Cmdsz)), 256<<10)
	var symbols uint64
	for range h.Ncmd {
		var cmd struct{ Kind, Size uint32 }
		if _, err := binary.Decode(cmds, order, &cmd); err != nil || cmd.Size < 8 || uint64(cmd.Size) > uint64(len(cmds)) {
			return false
		}
		if macho.LoadCmd(cmd.Kind) == macho.LoadCmdSymtab {
			var s macho.SymtabCmd
			_, err := binary.Decode(cmds[:cmd.Size], order, &s)
			symbols += uint64(s.Nsyms)
			if err != nil || symbols > 65536 || !p.symbolNames(int64(s.Stroff), s.Strsize) {
				return false
			}
		}
		cmds = cmds[cmd.Size:]
	}
	return err == nil
}

func (p *goProbe) symbolNames(off int64, size uint32) bool {
	data, err := metadataBytes(p.ctx, io.NewSectionReader(p, off, int64(size)), 4<<20)
	for name := range bytes.SplitSeq(data, []byte{0}) {
		if len(name) > 1024 {
			return false
		}
	}
	return err == nil
}

func goComponents(ctx context.Context, info *debug.BuildInfo) ([]Component, error) {
	v := info.GoVersion
	if len(v) > 4096 || !utf8.ValidString(v) || strings.ContainsAny(v, "\x00\t\n\r") {
		return nil, errors.New("invalid Go version")
	}
	out := []Component{{Type: lifecycle.Runtime, Name: "go", Version: v, Evidence: "Go build info"}}
	if info.Main.Path != "" {
		out = append(out, goModule(info.Main, "Go main module"))
	}
	for _, dep := range info.Deps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if dep.Path != "" {
			out = append(out, goModule(*dep, "Go dependency"))
		}
	}
	return out, nil
}

func goModule(m debug.Module, evidence string) Component {
	if repl := m.Replace; repl != nil {
		// Never publish a local path or the version it replaced.
		evidence += " replacement"
		m.Version = ""
		if repl.Version != "" && repl.Version != "(devel)" && module.CheckPath(repl.Path) == nil {
			m = *repl
		}
	}
	v := m.Version
	if module.CanonicalVersion(v) != v || module.CheckPath(m.Path) != nil || module.IsZeroPseudoVersion(v) {
		v = ""
	}
	ns, pkg := path.Split(m.Path)
	u := purl.NewPackageURL(purl.TypeGolang, strings.TrimSuffix(ns, "/"), pkg, v, nil, "")
	return Component{Type: lifecycle.Library, Name: strings.Clone(m.Path), Version: strings.Clone(v), Ecosystem: purl.TypeGolang, Private: v == "", Evidence: evidence, PURL: u.String()}
}

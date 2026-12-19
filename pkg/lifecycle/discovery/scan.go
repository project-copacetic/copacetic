// Package discovery inventories an image without executing its contents.
package discovery

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/tonistiigi/fsutil"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

type Component = lifecycle.Component

type BinaryDetector interface {
	Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error)
}

type Inventory struct {
	Components []Component `json:"components"`
	Gaps       []string    `json:"gaps"`
}

// Per-walk evidence. Only the binary probes are keyed by content, not path.
type metadata struct {
	Inventory
	retained                    int
	owned                       map[string]string
	installedDeb, directPython  map[string]bool
	mergedUsr                   map[string]bool
	debFiles                    map[string][]string
	frameworks                  map[string]int
	nodeLaunchers, unidentified []string
	binaries                    map[[sha256.Size]byte][]Component
	lastGoFile                  fs.FileInfo
	lastGo                      []Component
	buffer, window              []byte
}

func (m *metadata) gap(name string, err error) {
	switch {
	case err == nil:
		return
	case len(m.Gaps) < 100:
		m.Gaps = append(m.Gaps, fmt.Sprintf("%s: %v", name, err))
	case len(m.Gaps) == 100:
		m.Gaps = append(m.Gaps, "Additional inspection gaps omitted.")
	}
}

// The same immutable walk serves both mounts and gateway references.
type tree interface {
	entries(string) ([]fs.DirEntry, error)
	rootLink(fs.DirEntry) (string, error)
	open(string) (reader, error)
}
type reader interface {
	io.ReaderAt
	io.Closer
}
type (
	mount   struct{ *os.Root }
	gateway struct {
		ctx context.Context
		ref gw.Reference
	}
)

func (m mount) entries(dir string) ([]fs.DirEntry, error) {
	return fs.ReadDir(m.FS(), path.Clean(dir[1:]))
}
func (m mount) rootLink(e fs.DirEntry) (string, error) { return m.Readlink(e.Name()) }

// ReadDir already carries the symlink target; do not resolve it with StatFile.
func (gateway) rootLink(e fs.DirEntry) (string, error) {
	info, err := e.Info()
	if err != nil {
		return "", err
	}
	st, ok := info.(*fsutil.StatInfo)
	if !ok {
		return "", fs.ErrInvalid
	}
	return st.Linkname, nil
}

func (m mount) open(name string) (reader, error)   { return m.Open(name[1:]) }
func (g gateway) open(name string) (reader, error) { return gatewayFile{g.ctx, g.ref, name}, nil }
func (gatewayFile) Close() error                   { return nil }

func ScanRoot(ctx context.Context, dir string) (Inventory, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Inventory{}, err
	}
	defer root.Close()
	return walk(ctx, mount{root}), nil
}

func ScanGateway(ctx context.Context, ref gw.Reference) Inventory {
	return walk(ctx, gateway{ctx, ref})
}

func (g gateway) entries(dir string) ([]fs.DirEntry, error) {
	stats, err := g.ref.ReadDir(g.ctx, gw.ReadDirRequest{Path: dir})
	entries := make([]fs.DirEntry, 0, len(stats))
	for _, st := range stats {
		if g.ctx.Err() != nil {
			break
		}
		e := &fsutil.StatInfo{Stat: st}
		if fs.ValidPath(e.Name()) && e.Name() != "." {
			entries = append(entries, fs.FileInfoToDirEntry(e))
		}
	}
	return entries, err
}

func walk(ctx context.Context, im tree) Inventory {
	var m metadata
	dirs := []string{"/"}
	for len(dirs) > 0 && ctx.Err() == nil {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		entries, err := im.entries(dir)
		m.gap(dir, err)
		for _, e := range entries {
			if ctx.Err() != nil {
				break
			}
			name := path.Join(dir, e.Name())
			switch {
			case e.IsDir():
				dirs = append(dirs, name)
			case dir == "/" && e.Type()&fs.ModeSymlink != 0:
				m.gap(name, m.recordUsrLink(im, e))
			case e.Type().IsRegular(): // Never follow symlinks or open devices.
				m.gap(name, m.scan(ctx, im, name, e))
			}
		}
	}
	m.gap("/", ctx.Err())
	return m.result()
}

// Only a direct root alias such as /bin -> usr/bin establishes equivalence.
// Never walk through a symlink or infer an alias just because a file is absent.
func (m *metadata) recordUsrLink(im tree, e fs.DirEntry) error {
	switch e.Name() {
	case "bin", "sbin", "lib", "lib32", "lib64", "libx32":
	default:
		return nil
	}
	target, err := im.rootLink(e)
	if err != nil {
		return err
	}
	if target == "usr/"+e.Name() || target == "/usr/"+e.Name() {
		if m.mergedUsr == nil {
			m.mergedUsr = make(map[string]bool)
		}
		m.mergedUsr[e.Name()] = true
	}
	return nil
}

func (m *metadata) scan(ctx context.Context, im tree, name string, e fs.DirEntry) error {
	st, err := e.Info()
	if err != nil || st.Size() <= 0 {
		return err
	}
	r, err := im.open(name)
	if err != nil {
		return err
	}
	defer r.Close()
	return m.file(ctx, name, st.Mode(), io.NewSectionReader(r, 0, st.Size()))
}

// The enclosing SectionReader bounds offsets and lengths to the stat size.
type gatewayFile struct {
	ctx  context.Context
	ref  gw.Reference
	name string
}

func (f gatewayFile) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for chunk := range slices.Chunk(b, 1<<20) {
		if err := f.ctx.Err(); err != nil {
			return n, err
		}
		if off < 0 || int64(int(off)) != off {
			return n, fs.ErrInvalid
		}
		part, err := f.ref.ReadFile(f.ctx, gw.ReadRequest{Filename: f.name, Range: &gw.FileRange{Offset: int(off), Length: len(chunk)}})
		if err != nil {
			return n, err
		}
		if len(part) != len(chunk) {
			return n, io.ErrUnexpectedEOF
		}
		n += copy(chunk, part)
		off += int64(len(part))
	}
	return n, nil
}

func metadataBytes(ctx context.Context, r *io.SectionReader, limit int64) ([]byte, error) {
	if r.Size() < 0 || r.Size() > limit {
		return nil, errMetadataLimit
	}
	data := make([]byte, r.Size())
	for chunk := range slices.Chunk(data, 1<<20) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(r, chunk); err != nil {
			return nil, err
		}
	}
	return data, ctx.Err()
}

// A file can supply both path evidence (e.g. an installed framework DLL) and binary evidence.
func (m *metadata) file(ctx context.Context, name string, mode fs.FileMode, r *io.SectionReader) error {
	h := make([]byte, min(64, r.Size()))
	if _, err := r.ReadAt(h, 0); err != nil {
		return err
	}
	m.gap(name, m.inspect(ctx, name, r, r.Size()))
	var found []Component
	var err error
	switch kind := binaryHeader(h, r); kind {
	case elfProgram, otherProgram:
		found, err = m.detect(ctx, r, kind)
		// Probe bundles and Go metadata first, including in renamed PE images.
		if err == nil && len(found) == 0 && !peLibrary(r, h) {
			return m.keepPath(&m.unidentified, name, 16)
		}
	case sharedObject:
		found, err = (GoDetector{}).Detect(ctx, r, r.Size())
	case ordinaryFile:
		if !strings.HasSuffix(name, dotnetDeps) && !strings.HasSuffix(name, dotnetConfig) {
			if mode&0o111 != 0 && !bytes.HasPrefix(h, []byte("#!")) && bytes.IndexByte(h, 0) >= 0 {
				return m.keepPath(&m.unidentified, name, 16)
			}
			return nil
		}
		data, readErr := metadataBytes(ctx, r, maxDotnetManifest)
		if readErr != nil {
			return readErr
		}
		found, err = dotnetManifest(name, data)
	}
	m.gap(name, err)
	for _, c := range found {
		c.Paths = []string{name}
		if err := m.add(&c); err != nil {
			return err
		}
	}
	return nil
}

type binaryKind uint8

const (
	ordinaryFile binaryKind = iota
	sharedObject
	elfProgram
	otherProgram
)

// A shared library can have execute permission. Look for ET_EXEC or a PIE entry point.
func binaryHeader(h []byte, r *io.SectionReader) binaryKind {
	if len(h) < 4 {
		return ordinaryFile
	}
	switch binary.BigEndian.Uint32(h) {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe: // Mach-O
		return otherProgram
	case 0x7f454c46: // ELF
		if len(h) < 32 {
			return otherProgram
		}
		var order binary.ByteOrder = binary.LittleEndian
		if h[5] == 2 {
			order = binary.BigEndian
		}
		entry := order.Uint64(h[24:])
		if h[4] == 1 {
			entry = uint64(order.Uint32(h[24:]))
		}
		if order.Uint16(h[16:]) == 2 || entry != 0 && !elfLibrary(r, h, order) {
			return elfProgram
		}
		return sharedObject
	}
	if string(h[:2]) == "MZ" {
		return otherProgram
	}
	return ordinaryFile
}

func (m *metadata) detect(ctx context.Context, r *io.SectionReader, kind binaryKind) ([]Component, error) {
	probes := []BinaryDetector{GoDetector{}, DotnetDetector{}}
	if r.Size() > 8<<20 {
		return m.probe(ctx, r, r.Size(), kind, probes)
	}
	// Random access is cheap on the worker, but costs an RPC per read on
	// the gateway. Only the latter needs to buffer a small Go executable.
	src, _, _ := r.Outer()
	if f, local := src.(*os.File); local {
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		// Reuse adjacent hard links, never just a matching size or header.
		if m.lastGoFile != nil && os.SameFile(info, m.lastGoFile) {
			return m.lastGo, nil
		}
		found, err := (GoDetector{}).Detect(ctx, r, r.Size())
		if err != nil {
			return nil, err
		}
		if len(found) > 0 {
			m.lastGoFile, m.lastGo = info, found
			return found, nil
		}
		probes = []BinaryDetector{DotnetDetector{}}
	}
	return m.buffered(ctx, r, kind, probes)
}

func (m *metadata) buffered(ctx context.Context, r *io.SectionReader, kind binaryKind, probes []BinaryDetector) ([]Component, error) {
	m.buffer = slices.Grow(m.buffer, int(r.Size()))
	data := m.buffer[:r.Size()]
	if _, err := r.ReadAt(data, 0); err != nil {
		return nil, err
	}
	key := sha256.Sum256(data)
	if cached, ok := m.binaries[key]; ok {
		return cached, nil
	}
	if max(len(m.binaries), len(m.Components)) >= maxComponents || m.reserve(64) != nil {
		return nil, errMetadataLimit
	}
	found, err := m.probe(ctx, bytes.NewReader(data), r.Size(), kind, probes)
	if err != nil {
		return found, err
	}
	// Charge the cache independently of each installation.
	for i := range found {
		if err := m.reserve(componentCost(&found[i])); err != nil {
			return nil, err
		}
	}
	m.binaries[key] = found
	return found, nil
}

func (m *metadata) probe(ctx context.Context, r io.ReaderAt, size int64, kind binaryKind, probes []BinaryDetector) ([]Component, error) {
	for _, d := range probes {
		if found, err := d.Detect(ctx, r, size); err != nil || len(found) > 0 {
			return found, err
		}
	}
	if kind != elfProgram {
		return nil, nil
	}
	if size > maxRuntimeBinary {
		return nil, errMetadataLimit
	}
	// Carry the suffix locally: don't reread remote bytes or mistake a window boundary for EOF.
	const window, overlap = 1 << 20, 256
	m.window = slices.Grow(m.window, window+overlap+1)
	var h interpreterHints
	for off := int64(0); ctx.Err() == nil; off += window {
		carry := min(off, overlap)
		b := m.window[:carry+min(window, size-off)]
		if _, err := r.ReadAt(b[carry:], off); err != nil {
			return nil, err
		}
		if off+window >= size {
			h.observe(append(b, 0))
			break
		}
		if h.observe(b) {
			break
		}
		copy(m.window[:overlap], b[len(b)-overlap:])
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := Component{Type: lifecycle.Runtime}
	switch {
	case h.pythonMain:
		c.Name, c.Version, c.Evidence = pythonRuntime, h.python, "CPython entry point and interpreter series"
	case h.nodeMain && (h.node != "" || h.libnode):
		c.Name, c.Version, c.Evidence = nodeRuntime, h.node, "Node.js ELF symbols and release"
	default:
		return nil, nil
	}
	return []Component{c}, nil
}

const (
	pythonVersionPart = `([23]\.\d{1,3})`
	nodeVersion       = `(\d{1,4}\.\d{1,4}\.\d{1,4})`
)

var (
	pythonMarkers = []*regexp.Regexp{
		regexp.MustCompile(`libpython` + pythonVersionPart + `[dmut]{0,4}\.so(?:\.\d{1,5}){0,2}\x00`),
		regexp.MustCompile(`python` + pythonVersionPart + `[dmut]{0,4}\x00`),
		regexp.MustCompile(`lib/python` + pythonVersionPart + `\x00`),
		regexp.MustCompile(`Python ` + pythonVersionPart + `\.\d{1,5}\x00`),
	}
	nodeArchive = regexp.MustCompile(`^` + nodeVersion + `/node-v` + nodeVersion + `(?:-headers)?\.tar\.\w{1,16}\x00`)
	nodeBanner  = regexp.MustCompile(`Node\.js v` + nodeVersion + `[\x00\r\n ]`)
	nodeSONAME  = regexp.MustCompile(`\x00libnode\.so\.\d{1,5}\x00`)
)

type interpreterHints struct {
	python, node                  string
	pythonMain, nodeMain, libnode bool
}

// Match only standalone interpreter strings, not mentions in a warning or
// example path. Literal prefixes keep searches through binary padding cheap.
func pythonSeries(b []byte) string {
	var series string
	for _, marker := range pythonMarkers {
		for off := 0; off < len(b); {
			match := marker.FindSubmatchIndex(b[off:])
			if match == nil {
				break
			}
			start := off + match[0]
			// A window can start mid-sentence. The overlap retains the real delimiter.
			if start > 0 && b[start-1] == 0 {
				series = string(b[off+match[2] : off+match[3]])
				b = b[:start]
				break
			}
			off += match[1]
		}
	}
	return series
}

// Node embeds its release URL as a NUL-delimited string in the executable.
// Match the whole string, not a URL embedded in another host's path.
func nodeReleaseVersion(b []byte) string {
	for {
		// Search for the literal first: NULs are common in binary padding.
		before, tail, ok := bytes.Cut(b, []byte("https://nodejs.org/download/release/v"))
		if !ok {
			return ""
		}
		b = tail
		if len(before) == 0 || before[len(before)-1] != 0 {
			continue
		}
		if match := nodeArchive.FindSubmatch(tail); match != nil && bytes.Equal(match[1], match[2]) {
			return string(match[1])
		}
	}
}

func (h *interpreterHints) observe(b []byte) bool {
	h.pythonMain = h.pythonMain || bytes.Contains(b, []byte("Py_Main\x00")) || bytes.Contains(b, []byte("Py_BytesMain\x00"))
	h.nodeMain = h.nodeMain || bytes.Contains(b, []byte("_ZN4node5StartEi")) || bytes.Contains(b, []byte("node_module_register\x00"))
	if !h.libnode && bytes.Contains(b, []byte("libnode.so.")) {
		h.libnode = nodeSONAME.Match(b)
	}
	if h.python == "" {
		h.python = pythonSeries(b)
	}
	if release := nodeReleaseVersion(b); release != "" {
		h.node = release
	} else if match := nodeBanner.FindSubmatch(b); match != nil {
		h.node = cmp.Or(h.node, string(match[1]))
	}
	return h.pythonMain && h.python != "" || h.nodeMain && h.node != ""
}

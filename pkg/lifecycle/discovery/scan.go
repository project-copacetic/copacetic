package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

// All formats are probed from bytes, never from a command in the input image.
// Keep the binary cache separate from the per-installation metadata pass.
type scanner struct {
	inv       Inventory
	meta      metadata
	binaries  map[[sha256.Size]byte][]Component
	detectors []BinaryDetector
	buffer    []byte
}

func newScanner() *scanner {
	return &scanner{binaries: make(map[[sha256.Size]byte][]Component), detectors: []BinaryDetector{GoDetector{}, DotnetDetector{}, &interpreterDetector{}}}
}

func (s *scanner) gap(name string, err error) {
	if len(s.inv.Gaps) < 100 {
		s.inv.Gaps = append(s.inv.Gaps, fmt.Sprintf("%s: %v", name, err))
	} else if len(s.inv.Gaps) == 100 {
		s.inv.Gaps = append(s.inv.Gaps, "Additional inspection gaps omitted.")
	}
}

func (s *scanner) finish(err error) Inventory {
	if err != nil {
		s.gap("/", err)
	}
	s.meta.finish(&s.inv)
	s.inv.Components = combineRuntimeManifests(s.inv.Components)
	return s.inv
}

func (s *scanner) add(name string, components []Component) {
	for _, c := range components {
		c.Paths = []string{name}
		if c.Name == pythonRuntime && c.Type == lifecycle.Runtime && c.Version == "" {
			match := pythonInterpreter.FindStringSubmatch(path.Base(name))
			if match == nil {
				s.gap(name, fmt.Errorf("missing Python interpreter version"))
				continue
			}
			c.Version = match[1]
		}
		if c.Name == nodeRuntime && c.Type == lifecycle.Runtime && c.Version == "" {
			if err := s.meta.reserve(64 + len(name)); err != nil {
				s.gap(name, err)
				return
			}
			s.meta.nodeLaunchers = append(s.meta.nodeLaunchers, name)
			continue
		}
		if err := s.meta.add(&c); err != nil {
			s.gap(name, err)
			return
		}
	}
}

func (s *scanner) inspect(ctx context.Context, name string, mode fs.FileMode, size int64, r io.ReaderAt) {
	if size <= 0 {
		return
	}
	header := make([]byte, min(64, size))
	if _, err := r.ReadAt(header, 0); err != nil {
		s.gap(name, err)
		return
	}
	if err := s.meta.inspect(ctx, name, r, size); err != nil {
		s.gap(name, err)
	}
	candidate, executable := binaryHeader(header)
	if !candidate && (strings.HasSuffix(name, dotnetDeps) || strings.HasSuffix(name, dotnetConfig)) {
		if size > maxDotnetManifest {
			s.gap(name, fmt.Errorf("manifest exceeds 32 MiB"))
			return
		}
		data := make([]byte, size)
		if _, err := r.ReadAt(data, 0); err != nil {
			s.gap(name, err)
			return
		}
		components, err := dotnetManifest(name, data)
		if err != nil {
			s.gap(name, err)
		}
		s.add(name, components)
	}
	if !candidate {
		if mode.Perm()&0o111 != 0 && !bytes.HasPrefix(header, []byte("#!")) && bytes.IndexByte(header, 0) >= 0 {
			s.gap(name, fmt.Errorf("unidentified executable"))
		}
		return
	}
	components, err := s.detect(ctx, r, size)
	if err != nil {
		s.gap(name, err)
	} else if len(components) == 0 && executable {
		s.gap(name, fmt.Errorf("unidentified executable"))
	}
	s.add(name, components)
}

// A shared library can have execute permissions too. An ELF executable or PIE
// normally has an entry point; do not report every .so as an unknown program.
func binaryHeader(h []byte) (candidate, executable bool) {
	if len(h) < 4 {
		return false, false
	}
	switch binary.BigEndian.Uint32(h) {
	case 0x7f454c46:
		if len(h) < 32 {
			return true, true
		}
		var order binary.ByteOrder = binary.LittleEndian
		if h[5] == 2 {
			order = binary.BigEndian
		}
		entry := order.Uint64(h[24:])
		if h[4] == 1 {
			entry = uint64(order.Uint32(h[24:]))
		}
		return true, order.Uint16(h[16:]) == 2 || entry != 0
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe:
		return true, true
	default:
		return string(h[:2]) == "MZ", true
	}
}

func (s *scanner) detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error) {
	// Reuse a bounded buffer so small remote files are transferred once,
	// not for every detector and every object-header read.
	n := min(size, 8<<20)
	if int64(cap(s.buffer)) < n {
		s.buffer = make([]byte, n)
	}
	hash := sha256.New()
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		block := s.buffer[:min(n, size-off)]
		if _, err := r.ReadAt(block, off); err != nil {
			return nil, err
		}
		hash.Write(block)
		off += int64(len(block))
	}
	if size == n {
		r = bytes.NewReader(s.buffer[:n])
	}
	key := [sha256.Size]byte(hash.Sum(nil))
	if cached, ok := s.binaries[key]; ok {
		return cached, nil
	}
	if len(s.binaries) >= 100_000 || len(s.meta.components) >= 100_000 {
		return nil, errMetadataLimit
	}
	if err := s.meta.reserve(64); err != nil {
		return nil, err
	}
	for _, detector := range s.detectors {
		components, err := detector.Detect(ctx, r, size)
		if err != nil {
			return components, err
		}
		if len(components) > 0 {
			// Charge the cache independently of the installations: even if
			// adding a path fails, this slice lives for the whole walk.
			for i := range components {
				if err := s.meta.reserve(componentCost(&components[i])); err != nil {
					return nil, err
				}
			}
			s.binaries[key] = components
			return components, nil
		}
	}
	s.binaries[key] = nil
	return nil, nil
}

// ScanRoot is the worker-side entry point. WalkDir does not follow symlinks;
// os.Root additionally confines all file opens to the read-only mount.
func ScanRoot(ctx context.Context, dir string) (Inventory, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Inventory{}, err
	}
	defer root.Close()
	s := newScanner()
	err = fs.WalkDir(root.FS(), ".", func(rel string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := path.Join("/", rel)
		if err != nil {
			s.gap(name, err)
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			s.gap(name, err)
			return nil
		}
		f, err := root.Open(rel)
		if err != nil {
			s.gap(name, err)
			return nil
		}
		defer f.Close()
		s.inspect(ctx, name, info.Mode(), info.Size(), f)
		return nil
	})
	return s.finish(err), nil
}

// ScanGateway is the shell-free fallback for workers unable to run Copa.
func ScanGateway(ctx context.Context, ref gw.Reference) Inventory {
	s := newScanner()
	dirs := []string{"/"}
	for len(dirs) > 0 && ctx.Err() == nil {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		entries, err := ref.ReadDir(ctx, gw.ReadDirRequest{Path: dir})
		if err != nil {
			s.gap(dir, err)
			continue
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				break
			}
			base := path.Base(entry.Path)
			if base == "." || base == ".." || base == "/" {
				continue
			}
			name := path.Join(dir, base)
			mode := fs.FileMode(entry.Mode)
			switch {
			case mode.IsDir():
				dirs = append(dirs, name)
			case mode.IsRegular():
				s.inspect(ctx, name, mode, entry.Size, &gatewayFile{ctx: ctx, ref: ref, name: name, size: entry.Size})
			}
		}
	}
	return s.finish(ctx.Err())
}

type gatewayFile struct {
	ctx  context.Context
	ref  gw.Reference
	name string
	size int64
}

func (f *gatewayFile) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	n := 0
	for n < len(b) {
		if err := f.ctx.Err(); err != nil {
			return n, err
		}
		if off >= f.size || int64(int(off)) != off {
			return n, io.EOF
		}
		length := min(int64(len(b)-n), f.size-off, 1<<20)
		part, err := f.ref.ReadFile(f.ctx, gw.ReadRequest{Filename: f.name, Range: &gw.FileRange{Offset: int(off), Length: int(length)}})
		if err != nil {
			return n, err
		}
		if int64(len(part)) != length {
			return n, io.ErrUnexpectedEOF
		}
		n += copy(b[n:], part)
		off += length
	}
	return n, nil
}

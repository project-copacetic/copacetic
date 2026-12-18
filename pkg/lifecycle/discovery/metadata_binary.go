package discovery

import (
	"bytes"
	"context"
	"io"
	"regexp"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

var (
	pythonSeries = regexp.MustCompile(`(?:libpython|python|Python )([23]\.\d{1,3})(?:[dmut]*\.so|[dmut]*\x00|/|\.\d+)`)
	nodeRelease  = regexp.MustCompile(`https://nodejs\.org/download/release/v(\d{1,4}\.\d{1,4}\.\d{1,4})/node-v(\d{1,4}\.\d{1,4}\.\d{1,4})(?:-headers)?\.tar\.\w+`)
	nodeBanner   = regexp.MustCompile(`Node\.js v(\d{1,4}\.\d{1,4}\.\d{1,4})[\x00\r\n ]`)
	nodeSONAME   = regexp.MustCompile(`\x00libnode\.so\.\d{1,5}\x00`)
)

type interpreterDetector struct{ binaryBuffer []byte }

// Scan executables in bounded overlapping windows. Runtime entry points and
// version strings can be far apart (e.g. .dynstr and .rodata) or straddle a
// window. No generic semver, build environment, or directory implies a runtime.
func (m *interpreterDetector) Detect(ctx context.Context, file io.ReaderAt, size int64) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if size < 32 {
		return nil, nil
	}
	var header [32]byte
	if _, err := file.ReadAt(header[:], 0); err != nil {
		return nil, err
	}
	if _, executable := binaryHeader(header[:]); !executable || string(header[:4]) != "\x7fELF" {
		return nil, nil
	}
	r := io.NewSectionReader(file, 0, size)
	if r.Size() > maxRuntimeBinary {
		return nil, errMetadataLimit
	}
	const overlap = 256
	if len(m.binaryBuffer) == 0 {
		m.binaryBuffer = make([]byte, (1<<20)+overlap+1)
	}
	var python, node string
	var pythonMain, nodeMain, libnode bool
	var carry int
	for left := r.Size(); left > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunk := m.binaryBuffer[:carry+min(int(left), 1<<20)]
		n, err := io.ReadFull(r, chunk[carry:])
		if err != nil {
			return nil, err
		}
		left -= int64(n)
		if left == 0 {
			chunk = append(chunk, 0) // EOF, not an intermediate chunk boundary, terminates a string.
		}
		pythonMain = pythonMain || bytes.Contains(chunk, []byte("Py_BytesMain\x00")) || bytes.Contains(chunk, []byte("Py_Main\x00"))
		if python == "" && (bytes.Contains(chunk, []byte(pythonRuntime)) || bytes.Contains(chunk, []byte("Python "))) {
			if match := pythonSeries.FindSubmatch(chunk); match != nil {
				python = string(match[1])
			}
		}
		nodeMain = nodeMain || bytes.Contains(chunk, []byte("_ZN4node5StartEi")) || bytes.Contains(chunk, []byte("node_module_register\x00"))
		libnode = libnode || nodeSONAME.Match(chunk)
		if bytes.Contains(chunk, []byte("nodejs.org/download/release/")) {
			if match := nodeRelease.FindSubmatch(chunk); match != nil && bytes.Equal(match[1], match[2]) {
				node = string(match[1])
			}
		}
		if node == "" && bytes.Contains(chunk, []byte("Node.js v")) {
			if match := nodeBanner.FindSubmatch(chunk); match != nil {
				node = string(match[1])
			}
		}
		if pythonMain && python != "" || nodeMain && node != "" {
			break
		}
		carry = min(overlap, len(chunk))
		copy(m.binaryBuffer, chunk[len(chunk)-carry:])
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// An entry point without a version is only a hint. Its installation
	// path or package owner must corroborate it *after* digest deduplication.
	c := Component{Type: lifecycle.Runtime}
	switch {
	case pythonMain:
		c.Name, c.Version, c.Evidence = pythonRuntime, python, "CPython entry point and interpreter series"
	case nodeMain && (node != "" || libnode):
		c.Name, c.Version, c.Evidence = nodeRuntime, node, "Node.js ELF symbols and release"
	default:
		return nil, nil
	}
	return []Component{c}, nil
}

package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// DotnetDetector reads apphost bundles without extracting or running the app.
type DotnetDetector struct{}

// Microsoft.NET.HostModel/Bundle/Bundler.cs: an Int64 header offset followed
// by this signature in the native host. A zero offset is an unbundled apphost.
var bundleSignature = []byte{
	0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
	0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
	0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
	0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
}

func (DotnetDetector) Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error) {
	// The signature is in the host, not the (potentially huge) payload.
	marker, err := findBundleSignature(ctx, r, min(size, 32<<20))
	if err != nil || marker < 0 {
		return nil, err
	}
	if marker < 8 {
		return nil, errors.New("missing .NET bundle offset")
	}
	var offset int64
	if err := binary.Read(io.NewSectionReader(r, marker-8, 8), binary.LittleEndian, &offset); err != nil {
		return nil, fmt.Errorf("read .NET bundle offset: %w", err)
	}
	if offset == 0 {
		return nil, nil
	}
	start := marker + int64(len(bundleSignature))
	if offset < start || offset >= size {
		return nil, errors.New("invalid .NET bundle offset")
	}
	return readDotnetBundle(ctx, r, size, start, offset)
}

// Overlap the windows so a marker can straddle two reads.
func findBundleSignature(ctx context.Context, r io.ReaderAt, limit int64) (int64, error) {
	if err := ctx.Err(); err != nil || limit < int64(len(bundleSignature)) {
		return -1, err
	}
	buf := make([]byte, min(limit, 1<<20))
	for start := int64(0); ; start += int64(len(buf) - len(bundleSignature) + 1) {
		chunk := buf[:min(int64(len(buf)), limit-start)]
		if _, err := r.ReadAt(chunk, start); err != nil {
			return -1, err
		}
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		if i := bytes.Index(chunk, bundleSignature); i >= 0 {
			return start + int64(i), nil
		}
		if int64(len(chunk)) == limit-start {
			return -1, nil
		}
	}
}

// Manifest.cs and FileEntry.cs use little-endian integers, and UTF-8 strings
// with a 7-bit encoded length. The table follows the embedded file contents.
type bundleLocation struct{ Offset, Size int64 }

type bundleHeader struct {
	Major, Minor uint32
	Count        int32
}

type bundleIndex struct {
	Deps, Config bundleLocation
	Flags        uint64
}

func readDotnetBundle(ctx context.Context, r io.ReaderAt, size, start, offset int64) ([]Component, error) {
	table := bufio.NewReaderSize(io.NewSectionReader(r, offset, min(size-offset, 8<<20)), 64<<10)
	var header bundleHeader
	if err := binary.Read(table, binary.LittleEndian, &header); err != nil {
		return nil, fmt.Errorf("read .NET bundle header: %w", err)
	}
	if header.Minor != 0 || (header.Major != 1 && header.Major != 2 && header.Major != 6) || header.Count <= 0 || header.Count > 65536 {
		return nil, errors.New("invalid or unsupported .NET bundle header")
	}
	if _, err := bundleString(table); err != nil { // Bundle ID.
		return nil, err
	}
	var index bundleIndex
	if header.Major >= 2 {
		if err := binary.Read(table, binary.LittleEndian, &index); err != nil {
			return nil, fmt.Errorf("read .NET bundle index: %w", err)
		}
	}
	var deps, config bundleLocation
	for range header.Count {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var loc bundleLocation
		if err := binary.Read(table, binary.LittleEndian, &loc); err != nil {
			return nil, fmt.Errorf("read .NET bundle entry: %w", err)
		}
		var compressed int64
		if header.Major >= 6 {
			if err := binary.Read(table, binary.LittleEndian, &compressed); err != nil {
				return nil, fmt.Errorf("read .NET compressed size: %w", err)
			}
		}
		stored := loc.Size
		if compressed != 0 {
			stored = compressed
		}
		// The SDK emits files in table order, sometimes with alignment gaps.
		if loc.Offset < start || loc.Size < 0 || stored < 0 || stored > offset-loc.Offset {
			return nil, errors.New("invalid .NET bundle file range")
		}
		start = loc.Offset + stored
		kind, err := table.ReadByte()
		if err != nil || kind > 5 {
			return nil, errors.New("invalid .NET bundle file type")
		}
		name, err := bundleString(table)
		if err != nil {
			return nil, err
		}
		// .NET Core 3 (v1) labels every file Unknown. Later versions give
		// the app's two manifests distinct types and explicit locations.
		switch {
		case kind == 3 || (header.Major == 1 && strings.HasSuffix(name, dotnetDeps)):
			if deps.Offset != 0 || !strings.HasSuffix(name, dotnetDeps) || compressed != 0 {
				return nil, errors.New("invalid .NET deps.json entry")
			}
			deps = loc
		case kind == 4 || (header.Major == 1 && strings.HasSuffix(name, dotnetConfig)):
			if config.Offset != 0 || !strings.HasSuffix(name, dotnetConfig) || compressed != 0 {
				return nil, errors.New("invalid .NET runtimeconfig.json entry")
			}
			config = loc
		}
	}
	if header.Major >= 2 && (index.Deps != deps || index.Config != config) {
		return nil, errors.New("inconsistent .NET bundle manifest locations")
	}
	return readBundleManifests(ctx, r, config, deps)
}

func readBundleManifests(ctx context.Context, r io.ReaderAt, config, deps bundleLocation) ([]Component, error) {
	var components []Component
	for _, manifest := range []struct {
		name string
		loc  bundleLocation
	}{{dotnetConfig, config}, {dotnetDeps, deps}} {
		if manifest.loc.Offset == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if manifest.loc.Size > maxDotnetManifest || (manifest.name == dotnetConfig && manifest.loc.Size > maxDotnetConfig) {
			return nil, errors.New("oversized .NET bundle manifest")
		}
		data := make([]byte, manifest.loc.Size)
		if _, err := r.ReadAt(data, manifest.loc.Offset); err != nil {
			return nil, fmt.Errorf("read .NET bundle manifest: %w", err)
		}
		found, err := dotnetManifest(manifest.name, data)
		if err != nil {
			return nil, err
		}
		for i := range found {
			found[i].Evidence = ".NET single-file " + found[i].Evidence
		}
		components = append(components, found...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return components, nil
}

func bundleString(r *bufio.Reader) (string, error) {
	// The native bundle reader permits at most two bytes for path lengths.
	prefix, err := r.Peek(2)
	n, used := binary.Uvarint(prefix)
	if err != nil || used <= 0 || n == 0 || n > 4096 {
		return "", errors.New("invalid .NET bundle string length")
	}
	if _, err := r.Discard(used); err != nil {
		return "", err
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", errors.New("invalid .NET bundle string")
	}
	return string(data), nil
}

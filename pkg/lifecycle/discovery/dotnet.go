package discovery

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	purl "github.com/package-url/packageurl-go"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

const (
	includedEvidence  = "runtimeconfig.json includedFrameworks"
	packEvidence      = "deps.json runtime pack"
	dotnetConfig      = ".runtimeconfig.json"
	dotnetDeps        = ".deps.json"
	maxDotnetManifest = 32 << 20
	maxDotnetConfig   = 1 << 20
)

var (
	// Microsoft.NET.HostModel/Bundle/Bundler.cs: the host stores the Int64 header offset just before this signature.
	bundleSignature = []byte("\x8b\x12\x02\xb9\x6a\x61\x20\x38\x72\x7b\x93\x02\x14\xd7\xa0\x32\x13\xf5\xb9\xe6\xef\xae\x33\x18\xee\x3b\x2d\xce\x24\xb3\x6a\xae")
	dotnetVersion   = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}(-[a-zA-Z0-9.-]+)?(\+[a-zA-Z0-9.-]+)?$`)
	corePack        = regexp.MustCompile(`^(runtimepack\.)?microsoft\.netcore\.app\.runtime\..`)
)

func dotnetRuntime(version, evidence string) Component {
	return Component{Type: lifecycle.Runtime, Name: dotnetRuntimeName, Version: version, Evidence: evidence}
}

func dotnetManifest(name string, data []byte) ([]Component, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if strings.HasSuffix(name, dotnetDeps) {
		var deps struct {
			Libraries *dotnetLibraries `json:"libraries"`
		}
		if len(data) > maxDotnetManifest || json.Unmarshal(data, &deps) != nil || deps.Libraries == nil {
			return nil, errors.New("invalid or oversized .NET deps.json")
		}
		return *deps.Libraries, nil
	}
	if !strings.HasSuffix(name, dotnetConfig) {
		return nil, nil
	}
	// Only includedFrameworks describes an installed runtime, not framework(s) or tfm.
	var config struct {
		Options *struct {
			Included []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"includedFrameworks"`
		} `json:"runtimeOptions"`
	}
	if len(data) > maxDotnetConfig || json.Unmarshal(data, &config) != nil || config.Options == nil {
		return nil, errors.New("invalid or oversized .NET runtimeconfig.json")
	}
	var out []Component
	for _, f := range config.Options.Included {
		if f.Name == "" || !dotnetVersion.MatchString(f.Version) {
			return nil, errors.New("invalid .NET included framework")
		}
		if strings.EqualFold(f.Name, "Microsoft.NETCore.App") {
			out = append(out, dotnetRuntime(f.Version, includedEvidence))
		}
	}
	return out, nil
}

// Stream libraries in manifest order and stop before an oversized object can allocate a map.
type dotnetLibraries []Component

func (libs *dotnetLibraries) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return errors.New("expected .NET libraries object")
	}
	for count := 0; dec.PeekKind() != '}'; count++ {
		var key string
		var lib struct {
			Type string `json:"type"`
		}
		if count >= 65536 || json.UnmarshalDecode(dec, &key) != nil || json.UnmarshalDecode(dec, &lib) != nil {
			return errors.New("invalid or oversized .NET libraries")
		}
		name, version, _ := strings.Cut(key, "/")
		kind := strings.ToLower(lib.Type)
		isPackage := kind == "package"
		if min(len(kind), len(name), len(version)) == 0 {
			return errors.New("invalid .NET library")
		}
		if !isPackage && kind != "runtimepack" {
			continue
		}
		if max(len(name), len(version)) > maxMetadataField || !dotnetVersion.MatchString(version) || strings.ContainsAny(name, " \t\r\n\x00\\") {
			return errors.New("invalid .NET library identity")
		}
		if corePack.MatchString(strings.ToLower(name)) {
			*libs = append(*libs, dotnetRuntime(version, packEvidence))
		}
		if isPackage {
			u := purl.NewPackageURL(purl.TypeNuget, "", name, version, nil, "")
			*libs = append(*libs, Component{Type: lifecycle.Library, Ecosystem: purl.TypeNuget, Name: name, Version: version, PURL: u.String(), Evidence: "deps.json package"})
		}
	}
	_, err := dec.ReadToken()
	return err
}

// A shared framework already lists its own manifests among its marker paths.
// An unrelated application manifest in that directory is a separate install.
func runtimeManifestBase(c *Component) string {
	if c.Type != lifecycle.Runtime || c.Name != dotnetRuntimeName {
		return ""
	}
	if c.Evidence != packEvidence && c.Evidence != includedEvidence && !strings.HasPrefix(c.Evidence, "shared ") {
		return ""
	}
	for _, file := range c.Paths {
		if base, ok := strings.CutSuffix(file, dotnetDeps); ok {
			return base
		}
		if base, ok := strings.CutSuffix(file, dotnetConfig); ok {
			return base
		}
	}
	return ""
}

// Merge evidence only for adjacent manifests with matching versions and ownership.
func combineRuntimeManifests(components []Component) []Component {
	type installation struct {
		base, version string
		owner         lifecycle.Owner
	}
	seen := make(map[installation]int)
	out := components[:0]
	for _, c := range components {
		key := installation{runtimeManifestBase(&c), c.Version, c.Owner}
		if key.base != "" {
			if i, ok := seen[key]; ok {
				mergeRuntimeEvidence(&out[i], &c)
				continue
			}
			seen[key] = len(out)
		}
		out = append(out, c)
	}
	return out
}

func mergeRuntimeEvidence(prev, c *Component) {
	for _, file := range c.Paths {
		if !slices.Contains(prev.Paths, file) {
			prev.Paths = append(prev.Paths, file)
		}
	}
	if !strings.Contains(prev.Evidence, c.Evidence) {
		prev.Evidence += " and " + c.Evidence
	}
}

// DotnetDetector reads the apphost's manifest table without extracting any payloads.
type DotnetDetector struct{}

func (DotnetDetector) Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error) {
	// Overlap windows by the signature plus its offset. Zero marks a plain apphost.
	const window = 1 << 20
	limit, marker := min(size, 32<<20), int64(len(bundleSignature))
	if limit < marker || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	buf := make([]byte, min(limit, window))
	for end := int64(0); end < limit; {
		start := max(0, end-marker-8)
		end = min(start+window, limit)
		chunk := buf[:end-start]
		if _, err := r.ReadAt(chunk, start); err != nil || ctx.Err() != nil {
			return nil, cmp.Or(err, ctx.Err())
		}
		i := bytes.Index(chunk, bundleSignature)
		if i < 0 {
			continue
		}
		if i < 8 {
			return nil, errors.New("missing .NET bundle offset")
		}
		var offset int64
		if _, err := binary.Decode(chunk[i-8:i], binary.LittleEndian, &offset); err != nil || offset == 0 {
			return nil, err
		}
		return dotnetBundle(ctx, r, size, start+int64(i)+marker, offset)
	}
	return nil, nil
}

// File types 3 and 4 occupy the same two slots in the v2+ index.
type bundleFiles [2]struct{ Offset, Size int64 }

var (
	bundleManifests = [...]struct {
		suffix string
		limit  int64
	}{{dotnetDeps, maxDotnetManifest}, {dotnetConfig, maxDotnetConfig}}
	// FileEntry.cs: int64 offset and size, plus compressed size from v6.
	bundleFields = map[uint32]int{1: 2, 2: 2, 6: 3}
)

func dotnetBundle(ctx context.Context, r io.ReaderAt, size, start, offset int64) ([]Component, error) {
	if offset < start || offset >= size {
		return nil, errors.New("invalid .NET bundle offset")
	}
	t := bufio.NewReaderSize(io.NewSectionReader(r, offset, min(size-offset, 8<<20)), 64<<10)
	var header struct{ Major, Minor, Count uint32 }
	var index struct {
		Files bundleFiles
		Flags uint64
	}
	if err := binary.Read(t, binary.LittleEndian, &header); err != nil {
		return nil, err
	}
	if header.Minor != 0 || bundleFields[header.Major] == 0 || header.Count == 0 || header.Count > 65536 {
		return nil, errors.New("invalid or unsupported .NET bundle header")
	}
	if bundleString(t) == "" || (header.Major >= 2 && binary.Read(t, binary.LittleEndian, &index) != nil) {
		return nil, errors.New("invalid .NET bundle ID or index")
	}
	var files bundleFiles
	for range header.Count {
		start = files.entry(t, header.Major, start, offset)
		if start < 0 || ctx.Err() != nil {
			return nil, cmp.Or(ctx.Err(), errors.New("invalid .NET bundle entry"))
		}
	}
	if header.Major >= 2 && files != index.Files {
		return nil, errors.New("inconsistent .NET bundle manifest locations")
	}
	return files.components(ctx, r)
}

// The SDK writes files in order, sometimes with alignment gaps. For v6 DLLs
// advance by the compressed size, never allocate their uncompressed size.
func (f *bundleFiles) entry(r *bufio.Reader, major uint32, start, end int64) int64 {
	var fields [3]int64
	if binary.Read(r, binary.LittleEndian, fields[:bundleFields[major]]) != nil {
		return -1
	}
	off, size, compressed := fields[0], fields[1], fields[2]
	stored := cmp.Or(compressed, size)
	kind, err := r.ReadByte()
	name := bundleString(r)
	if err != nil || kind > 5 || name == "" || off < start || min(size, stored) < 0 || stored > end-off {
		return -1
	}
	for i, manifest := range bundleManifests {
		matches := strings.HasSuffix(name, manifest.suffix)
		if int(kind) == 3+i || (major == 1 && matches) {
			if f[i].Offset != 0 || !matches || compressed != 0 {
				return -1
			}
			f[i].Offset, f[i].Size = off, size
			break
		}
	}
	return off + stored
}

// The native reader accepts nonempty UTF-8 strings with a 1- or 2-byte length.
func bundleString(r *bufio.Reader) string {
	prefix, err := r.Peek(2)
	n, k := binary.Uvarint(prefix)
	if err != nil || k <= 0 || n > 4096 {
		return ""
	}
	data, err := r.Peek(k + int(n))
	if err != nil || !utf8.Valid(data[k:]) || bytes.IndexByte(data[k:], 0) >= 0 {
		return ""
	}
	value := string(data[k:])
	_, _ = r.Discard(len(data)) // Peek guarantees these bytes are buffered.
	return value
}

func (f bundleFiles) components(ctx context.Context, r io.ReaderAt) ([]Component, error) {
	var out []Component
	for i, manifest := range slices.Backward(bundleManifests[:]) { // Config evidence first.
		loc := f[i]
		if loc.Offset == 0 {
			continue
		}
		data, err := metadataBytes(ctx, io.NewSectionReader(r, loc.Offset, loc.Size), manifest.limit)
		if err != nil {
			return nil, err
		}
		found, err := dotnetManifest(manifest.suffix, data)
		if err != nil {
			return nil, err
		}
		for j := range found {
			found[j].Evidence = ".NET single-file " + found[j].Evidence
		}
		out = append(out, found...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

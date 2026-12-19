package discovery

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"testing/fstest"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/knqyf263/go-rpmdb/pkg/bdb"
	purl "github.com/package-url/packageurl-go"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
	"modernc.org/sqlite/vfs"
)

const (
	maxRPMHeader  = 32 << 20
	rpmFileStates = 1029 // RPMTAG_FILESTATES
)

var errRPM = errors.New("invalid RPM database")

func (m *metadata) rpmManifest(ctx context.Context, file string, r *io.SectionReader) error {
	return packageRecords(ctx, r, func(s *bufio.Scanner) error {
		fields := strings.SplitN(s.Text(), "\t", 7)
		if len(fields) < 2 {
			return errPackageRecord
		}
		version := fields[1]
		if len(fields) >= 6 && fields[5] != "(none)" && fields[5] != "0" {
			if _, err := strconv.ParseUint(fields[5], 10, 32); err != nil {
				return errPackageRecord
			}
			version = fields[5] + ":" + version
		}
		return m.osPackage(file, "RPM container manifest", purl.TypeRPM, strings.Clone(fields[0]), strings.Clone(version))
	})
}

// go-rpmdb's ListPackages allocates using untrusted slot/blob/tag counts and
// traverses overflow chains in a separate goroutine. Use its page decoders and
// RPM tags, but enforce the image bounds before every slice or allocation.
func (m *metadata) rpm(ctx context.Context, file string, r *io.SectionReader) error {
	data, err := metadataBytes(ctx, r, maxRPMDB)
	if err != nil {
		return err
	}
	remaining := len(data)
	visit := func(blob []byte) error {
		if len(blob) > min(remaining, maxRPMHeader) || ctx.Err() != nil {
			return cmp.Or(ctx.Err(), errRPM)
		}
		remaining -= len(blob)
		return m.rpmHeader(ctx, file, blob)
	}
	switch {
	case bytes.HasPrefix(data, []byte("SQLite format 3\x00")):
		return rpmSQLite(ctx, data, visit)
	case bytes.HasPrefix(data, []byte("RpmP")):
		return rpmNDB(ctx, data, visit)
	default:
		return rpmBDB(ctx, data, visit)
	}
}

func (m *metadata) rpmHeader(ctx context.Context, file string, blob []byte) error {
	f := rpmFields{text: make(map[uint32]string), paths: make(map[uint32][]string)}
	if err := f.read(ctx, blob); err != nil {
		return err
	}
	bases, dirs := f.paths[rpmdb.RPMTAG_BASENAMES], f.paths[rpmdb.RPMTAG_DIRNAMES]
	if len(f.text) != 3 || len(f.indexes) != 4*len(bases) || f.states != nil && len(f.states) != len(bases) {
		return errRPM
	}
	name := f.text[rpmdb.RPMTAG_NAME]
	version := f.text[rpmdb.RPMTAG_VERSION] + "-" + f.text[rpmdb.RPMTAG_RELEASE]
	if f.epoch != 0 {
		version = strconv.FormatUint(uint64(f.epoch), 10) + ":" + version
	}
	if err := m.osPackage(file, "RPM database", purl.TypeRPM, name, version); err != nil {
		return err
	}
	for i, base := range bases {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.states != nil && f.states[i] != 0 {
			continue // Only RPMFILE_STATE_NORMAL is installed.
		}
		index := binary.BigEndian.Uint32(f.indexes[i*4:])
		if uint64(index) >= uint64(len(dirs)) || !strings.HasSuffix(dirs[index], "/") || strings.Contains(base, "/") {
			return errRPM
		}
		if err := m.own(name, dirs[index]+base); err != nil {
			return err
		}
	}
	return nil
}

// Only the selected identity and ownership fields survive decoding.
type rpmFields struct {
	text            map[uint32]string
	paths           map[uint32][]string
	epoch           uint32
	indexes, states []byte
}

// Validate the index before decoding the selected fields. A count bounds
// both the allocation and the minimum bytes required in the data store.
func (f *rpmFields) read(ctx context.Context, blob []byte) error {
	be := binary.BigEndian
	var header struct{ Tags, Size uint32 }
	_, err := binary.Decode(blob, be, &header)
	start := 8 + 16*int64(header.Tags)
	if err != nil || header.Tags > 4096 || start+int64(header.Size) != int64(len(blob)) {
		return errRPM
	}
	kinds := map[uint32]uint32{
		rpmdb.RPMTAG_NAME:       rpmdb.RPM_STRING_TYPE,
		rpmdb.RPMTAG_VERSION:    rpmdb.RPM_STRING_TYPE,
		rpmdb.RPMTAG_RELEASE:    rpmdb.RPM_STRING_TYPE,
		rpmdb.RPMTAG_EPOCH:      rpmdb.RPM_INT32_TYPE,
		rpmdb.RPMTAG_DIRINDEXES: rpmdb.RPM_INT32_TYPE,
		rpmdb.RPMTAG_BASENAMES:  rpmdb.RPM_STRING_ARRAY_TYPE,
		rpmdb.RPMTAG_DIRNAMES:   rpmdb.RPM_STRING_ARRAY_TYPE,
		rpmFileStates:           rpmdb.RPM_CHAR_TYPE,
	}
	for e := range slices.Chunk(blob[8:start], 16) {
		tag, typ, off, count := be.Uint32(e), be.Uint32(e[4:]), be.Uint32(e[8:]), be.Uint32(e[12:])
		if off > header.Size {
			return errRPM
		}
		kind, wanted := kinds[tag]
		if !wanted {
			continue
		}
		kinds[tag] = 0 // Reject a repeated tag.
		available := header.Size - off
		if typ == rpmdb.RPM_INT32_TYPE {
			available /= 4
		}
		if kind == 0 || kind != typ || count > min(available, 250_000) {
			return errRPM
		}
		if err := f.decode(ctx, tag, count, blob[start+int64(off):]); err != nil {
			return err
		}
	}
	return nil
}

func (f *rpmFields) decode(ctx context.Context, tag, count uint32, v []byte) error {
	switch tag {
	case rpmdb.RPMTAG_NAME, rpmdb.RPMTAG_VERSION, rpmdb.RPMTAG_RELEASE:
		text, _, ok := bytes.Cut(v, []byte{0})
		if count != 1 || !ok || len(text) == 0 || len(text) > maxMetadataField {
			return errRPM
		}
		f.text[tag] = string(text)
	case rpmdb.RPMTAG_EPOCH:
		if count != 1 {
			return errRPM
		}
		f.epoch = binary.BigEndian.Uint32(v)
	case rpmdb.RPMTAG_DIRINDEXES:
		f.indexes = v[:count*4]
	case rpmFileStates:
		f.states = v[:count]
	case rpmdb.RPMTAG_BASENAMES, rpmdb.RPMTAG_DIRNAMES:
		values := make([]string, count)
		for i := range values {
			part, rest, ok := bytes.Cut(v, []byte{0})
			if !ok || len(part) > maxMetadataPath || ctx.Err() != nil {
				return cmp.Or(ctx.Err(), errRPM)
			}
			values[i] = string(part)
			v = rest
		}
		f.paths[tag] = values
	}
	return nil
}

// NDB slots start after the 32-byte file header. Both the slots and the
// blocks they address are 16 bytes; the slot table is measured in 4 KiB pages.
func rpmNDB(ctx context.Context, data []byte, visit func([]byte) error) error {
	le := binary.LittleEndian
	var header struct{ _, Version, _, SlotPages uint32 }
	_, err := binary.Decode(data, le, &header)
	end := int64(header.SlotPages) * 4096
	if err != nil || header.Version != 0 || end == 0 || end > int64(len(data)) {
		return errRPM
	}
	for slot := range slices.Chunk(data[32:end], 16) {
		if ctx.Err() != nil || string(slot[:4]) != "Slot" {
			return cmp.Or(ctx.Err(), errRPM)
		}
		id := le.Uint32(slot[4:])
		if id == 0 {
			continue
		}
		start, size := int64(le.Uint32(slot[8:]))*16, int64(le.Uint32(slot[12:]))*16
		if start < end || size < 16 || start+size > int64(len(data)) {
			return errRPM
		}
		block := data[start : start+size]
		length := int64(le.Uint32(block[12:]))
		if string(block[:4]) != "BlbS" || le.Uint32(block[4:]) != id || length > size-16 {
			return errRPM
		}
		if err := visit(block[16 : 16+length]); err != nil {
			return err
		}
	}
	return nil
}

func rpmBDB(ctx context.Context, data []byte, visit func([]byte) error) error {
	meta, err := bdb.ParseHashMetadataPage(data)
	if err != nil || meta.PageSize < 512 || meta.PageSize > 65536 || bits.OnesCount32(meta.PageSize) != 1 ||
		(int64(meta.LastPageNo)+1)*int64(meta.PageSize) != int64(len(data)) {
		return errRPM
	}
	size := int(meta.PageSize)
	used := make([]bool, len(data)/size)
	for page := range slices.Chunk(data[size:], size) {
		indexes, err := bdbIndexes(page, meta.Swapped)
		if err != nil || ctx.Err() != nil {
			return cmp.Or(ctx.Err(), errRPM)
		}
		for _, i := range indexes {
			if int(i) >= size {
				return errRPM
			}
			if page[i] != bdb.HashOffIndexPageType {
				continue // Inline package counter.
			}
			blob, err := bdbOverflow(ctx, meta, data, used, page[i:])
			if err != nil {
				return err
			}
			if err := visit(blob); err != nil {
				return err
			}
		}
	}
	return nil
}

// HashPageValueIndexes slices with uint16 arithmetic. Check in int first.
func bdbIndexes(page []byte, swapped bool) ([]uint16, error) {
	h, err := bdb.ParseHashPage(page, swapped)
	if err != nil || h.PageType != bdb.HashPageType && h.PageType != bdb.HashUnsortedPageType {
		return nil, err
	}
	if bdb.PageHeaderSize+int(h.NumEntries)*bdb.HashIndexEntrySize >= len(page) {
		return nil, errRPM
	}
	return bdb.HashPageValueIndexes(page, h.NumEntries, swapped)
}

// Each overflow page may contribute to exactly one record, once.
func bdbOverflow(ctx context.Context, meta *bdb.HashMetadataPage, data []byte, used []bool, ref []byte) ([]byte, error) {
	entry, err := bdb.ParseHashOffPageEntry(ref, meta.Swapped)
	if err != nil || entry.Length > maxRPMHeader || entry.Length == 0 {
		return nil, errRPM
	}
	var blob []byte
	size := int(meta.PageSize)
	for n := entry.PageNo; n != 0; {
		if n > meta.LastPageNo || used[n] || ctx.Err() != nil {
			return nil, cmp.Or(ctx.Err(), errRPM)
		}
		used[n] = true
		part := data[int(n)*size : (int(n)+1)*size]
		h, err := bdb.ParseHashPage(part, meta.Swapped)
		if err != nil || h.PageType != bdb.OverflowPageType {
			return nil, errRPM
		}
		part = part[bdb.PageHeaderSize:]
		length := len(part)
		if h.NextPageNo == 0 {
			length = int(h.FreeAreaOffset)
		}
		if length > len(part) || len(blob)+length > int(entry.Length) {
			return nil, errRPM
		}
		blob = append(blob, part[:length]...)
		n = h.NextPageNo
	}
	if len(blob) != int(entry.Length) {
		return nil, errRPM
	}
	return blob, nil
}

// SQLite sees only the already-bounded image file, never a host path, sibling
// database, journal, or WAL. The VFS is read-only and unique to this scan.
func rpmSQLite(ctx context.Context, data []byte, visit func([]byte) error) error {
	name, files, err := vfs.New(fstest.MapFS{rpmSQLiteName: {Data: data}})
	if err != nil {
		return err
	}
	defer files.Close()
	db, err := sql.Open("sqlite", "file:"+rpmSQLiteName+"?mode=ro&immutable=1&_defensive=1&_pragma=trusted_schema(OFF)&vfs="+name)
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, maxRPMHeader); err != nil {
		return err
	}
	// Do not run a view or evaluate a generated column from an image.
	const schema = `SELECT 1 FROM pragma_table_list('Packages') WHERE type='table' AND schema='main'
		AND EXISTS (SELECT 1 FROM pragma_table_xinfo('Packages') WHERE name='blob' AND hidden=0)`
	var ok int
	if err := conn.QueryRowContext(ctx, schema).Scan(&ok); err != nil {
		return cmp.Or(ctx.Err(), errRPM)
	}
	rows, err := conn.QueryContext(ctx, `SELECT blob FROM main.Packages NOT INDEXED`)
	if err != nil {
		return cmp.Or(ctx.Err(), errRPM)
	}
	defer rows.Close()
	for rows.Next() {
		var blob sql.RawBytes
		if err := rows.Scan(&blob); err != nil {
			return cmp.Or(ctx.Err(), errRPM)
		}
		if err := visit(blob); err != nil {
			return err
		}
	}
	return rows.Err()
}

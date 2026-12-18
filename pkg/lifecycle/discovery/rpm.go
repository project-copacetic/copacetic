package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	purl "github.com/package-url/packageurl-go"
)

const maxRPMHeader = 32 << 20

var errRPM = errors.New("invalid RPM database")

func (m *metadata) rpmManifest(ctx context.Context, file string, r *io.SectionReader) error {
	return packageLines(ctx, r, func(line string) error {
		if line == "" {
			return nil
		}
		fields := strings.SplitN(line, "\t", 7)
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
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(blob) > remaining || len(blob) > maxRPMHeader {
			return errRPM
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

// RPM database values start with two big-endian counts, a 16-byte index
// per tag, then the data store. Decode only identity and ownership tags.
func (m *metadata) rpmHeader(ctx context.Context, file string, blob []byte) error {
	be := binary.BigEndian
	if len(blob) < 8 {
		return errRPM
	}
	n := be.Uint32(blob)
	if n > 4096 || 8+16*int(n) > len(blob) {
		return errRPM
	}
	data := blob[8+16*n:]
	if uint64(be.Uint32(blob[4:])) != uint64(len(data)) {
		return errRPM
	}
	var name, version, release string
	var epoch uint32
	var bases, dirs []string
	var indexes, states []byte
	seen := make(map[uint32]bool)
	for i := range n {
		e := blob[8+16*i:]
		tag, typ, off, count := be.Uint32(e), be.Uint32(e[4:]), be.Uint32(e[8:]), be.Uint32(e[12:])
		if uint64(off) > uint64(len(data)) {
			return errRPM
		}
		v := data[off:]
		if seen[tag] {
			return errRPM
		}
		switch tag {
		case rpmdb.RPMTAG_NAME, rpmdb.RPMTAG_VERSION, rpmdb.RPMTAG_RELEASE:
			value, _, ok := bytes.Cut(v, []byte{0})
			if !ok || typ != rpmdb.RPM_STRING_TYPE || count != 1 || len(value) > maxMetadataField {
				return errRPM
			}
			switch tag {
			case rpmdb.RPMTAG_NAME:
				name = string(value)
			case rpmdb.RPMTAG_VERSION:
				version = string(value)
			case rpmdb.RPMTAG_RELEASE:
				release = string(value)
			}
		case rpmdb.RPMTAG_EPOCH:
			if typ != rpmdb.RPM_INT32_TYPE || count != 1 || len(v) < 4 {
				return errRPM
			}
			epoch = be.Uint32(v)
		case rpmdb.RPMTAG_DIRINDEXES:
			if typ != rpmdb.RPM_INT32_TYPE || uint64(count)*4 > uint64(len(v)) {
				return errRPM
			}
			indexes = v[:count*4]
		case 1029: // RPMTAG_FILESTATES: only RPMFILE_STATE_NORMAL is installed.
			if typ != rpmdb.RPM_CHAR_TYPE || uint64(count) > uint64(len(v)) {
				return errRPM
			}
			states = v[:count]
		case rpmdb.RPMTAG_BASENAMES, rpmdb.RPMTAG_DIRNAMES:
			if typ != rpmdb.RPM_STRING_ARRAY_TYPE || count > 250_000 || uint64(count) > uint64(len(v)) {
				return errRPM
			}
			values := make([]string, 0, count)
			for range count {
				part, rest, ok := bytes.Cut(v, []byte{0})
				if !ok || len(part) > maxMetadataPath {
					return errRPM
				}
				values = append(values, string(part))
				v = rest
			}
			if tag == rpmdb.RPMTAG_BASENAMES {
				bases = values
			} else {
				dirs = values
			}
		default:
			continue
		}
		seen[tag] = true
	}
	if name == "" || version == "" || release == "" || len(indexes) != 4*len(bases) || states != nil && len(states) != len(bases) {
		return errRPM
	}
	version += "-" + release
	if epoch != 0 {
		version = strconv.FormatUint(uint64(epoch), 10) + ":" + version
	}
	if err := m.osPackage(file, "RPM database", purl.TypeRPM, name, version); err != nil {
		return err
	}
	for i, base := range bases {
		if err := ctx.Err(); err != nil {
			return err
		}
		if states != nil && states[i] != 0 {
			continue
		}
		index := be.Uint32(indexes[i*4:])
		if uint64(index) >= uint64(len(dirs)) || !strings.HasSuffix(dirs[index], "/") || strings.Contains(base, "/") {
			return errRPM
		}
		if err := m.own(name, dirs[index]+base); err != nil {
			return err
		}
	}
	return nil
}

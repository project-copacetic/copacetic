package discovery

import (
	"context"
	"encoding/binary"

	"github.com/knqyf263/go-rpmdb/pkg/bdb"
)

// NDB slots start after the 32-byte file header. Both the slots and the
// blocks they address are 16 bytes; the slot table is measured in 4 KiB pages.
func rpmNDB(ctx context.Context, data []byte, visit func([]byte) error) error {
	le := binary.LittleEndian
	if len(data) < 4096 || le.Uint32(data[4:]) != 0 {
		return errRPM
	}
	end := int64(le.Uint32(data[12:])) * 4096
	if end == 0 || end > int64(len(data)) {
		return errRPM
	}
	for off := int64(32); off < end; off += 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		slot := data[off:]
		if string(slot[:4]) != "Slot" {
			return errRPM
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
	if err != nil || meta.PageSize < 512 || meta.PageSize > 65536 || meta.PageSize&(meta.PageSize-1) != 0 {
		return errRPM
	}
	size := int(meta.PageSize)
	if (int64(meta.LastPageNo)+1)*int64(size) != int64(len(data)) {
		return errRPM
	}
	used := make([]bool, len(data)/size)
	for off := size; off < len(data); off += size {
		if err := ctx.Err(); err != nil {
			return err
		}
		page := data[off : off+size]
		h, err := bdb.ParseHashPage(page, meta.Swapped)
		if err != nil {
			return errRPM
		}
		if h.PageType != bdb.HashPageType && h.PageType != bdb.HashUnsortedPageType {
			continue
		}
		if bdb.PageHeaderSize+int(h.NumEntries)*bdb.HashIndexEntrySize >= size {
			return errRPM
		}
		indexes, err := bdb.HashPageValueIndexes(page, h.NumEntries, meta.Swapped)
		if err != nil {
			return errRPM
		}
		for _, i := range indexes {
			if int(i) >= size {
				return errRPM
			}
			if page[i] != bdb.HashOffIndexPageType {
				continue // Inline entry containing the package counter.
			}
			entry, err := bdb.ParseHashOffPageEntry(page[i:], meta.Swapped)
			if err != nil || entry.Length > maxRPMHeader || entry.Length == 0 {
				return errRPM
			}
			var blob []byte
			for n := entry.PageNo; n != 0; {
				if n > meta.LastPageNo || used[n] {
					return errRPM // Out of range, repeated page, or cycle.
				}
				used[n] = true
				part := data[int(n)*size : (int(n)+1)*size]
				h, err := bdb.ParseHashPage(part, meta.Swapped)
				if err != nil || h.PageType != bdb.OverflowPageType {
					return errRPM
				}
				part = part[bdb.PageHeaderSize:]
				if h.NextPageNo == 0 {
					if int(h.FreeAreaOffset) > len(part) {
						return errRPM
					}
					part = part[:h.FreeAreaOffset]
				}
				if len(blob)+len(part) > int(entry.Length) {
					return errRPM
				}
				blob = append(blob, part...)
				n = h.NextPageNo
			}
			if len(blob) != int(entry.Length) {
				return errRPM
			}
			if err := visit(blob); err != nil {
				return err
			}
		}
	}
	return nil
}

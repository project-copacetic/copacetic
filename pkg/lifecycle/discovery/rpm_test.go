package discovery

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

func rpmFixtureSize(b []byte) uint16 {
	n := len(b)
	if n > 512 {
		panic("RPM fixture must fit in one test page")
	}
	return uint16(n)
}

func testRPMHeader() []byte {
	var index, store []byte
	for _, field := range []struct {
		tag, typ, count uint32
		value           string
	}{
		{1000, 6, 1, "demo\x00"},
		{1001, 6, 1, "8.1\x00"},
		{1002, 6, 1, "3.el9\x00"},
		{1003, 4, 1, "\x00\x00\x00\x02"},
		{1116, 4, 2, "\x00\x00\x00\x00\x00\x00\x00\x00"},
		{1117, 8, 2, "demo\x00removed\x00"},
		{1118, 8, 1, "/usr/bin/\x00"},
		{1029, 1, 2, "\x00\x02"},
	} {
		for _, n := range []uint32{field.tag, field.typ, uint32(rpmFixtureSize(store)), field.count} {
			index = binary.BigEndian.AppendUint32(index, n)
		}
		store = append(store, field.value...)
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(rpmFixtureSize(index)/16))
	header = binary.BigEndian.AppendUint32(header, uint32(rpmFixtureSize(store)))
	return append(append(header, index...), store...)
}

func testSQLiteRPM(t *testing.T, schema string, header []byte) []byte {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer db.Close()
	conn, err := db.Conn(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(t.Context(), schema)
	require.NoError(t, err)
	if header != nil {
		_, err = conn.ExecContext(t.Context(), "INSERT INTO Packages(blob) VALUES (?)", header)
		require.NoError(t, err)
	}
	var data []byte
	require.NoError(t, conn.Raw(func(driver any) error {
		serializer, ok := driver.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return errors.New("SQLite driver cannot serialize an in-memory database")
		}
		data, err = serializer.Serialize()
		return err
	}))
	return data
}

func testNDBRPM(header []byte) []byte {
	data := make([]byte, 4096+512)
	copy(data, "RpmP")
	data[12] = 1
	for i := 32; i < 4096; i += 16 {
		copy(data[i:], "Slot")
	}
	data[36], data[41], data[44] = 1, 1, 32
	copy(data[4096:], "BlbS\x01")
	binary.LittleEndian.PutUint32(data[4096+12:], uint32(rpmFixtureSize(header)))
	copy(data[4096+16:], header)
	return data
}

func testBDBRPM(header []byte) []byte {
	data := make([]byte, 3*512)
	le := binary.LittleEndian
	le.PutUint32(data[12:], 0x61561)
	le.PutUint32(data[20:], 512)
	data[25], data[32] = 8, 2
	hash, overflow := data[512:], data[1024:]
	hash[20], hash[25], hash[28] = 2, 13, 64
	hash[64], hash[68] = 3, 2
	le.PutUint32(hash[72:], uint32(rpmFixtureSize(header)))
	overflow[25] = 7
	le.PutUint16(overflow[22:], rpmFixtureSize(header))
	copy(overflow[26:], header)
	return data
}

func TestMetadataRPMDatabases(t *testing.T) {
	header := testRPMHeader()
	for file, data := range map[string][]byte{
		"/usr/lib/sysimage/rpm/rpmdb.sqlite": testSQLiteRPM(t, "CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB)", header),
		"/var/lib/rpm/Packages.db":           testNDBRPM(header),
		"/var/lib/rpm/Packages":              testBDBRPM(header),
	} {
		t.Run(file, func(t *testing.T) {
			var m metadata
			inspectMetadata(t, &m, file, data)
			inv := Inventory{Components: []Component{{Paths: []string{"/usr/bin/demo"}}, {Paths: []string{"/usr/bin/removed"}}}}
			m.finish(&inv)
			require.Len(t, inv.Components, 3)
			require.Equal(t, lifecycle.DistributionOwner, inv.Components[0].Owner)
			require.Empty(t, inv.Components[1].Owner)
			c := inv.Components[2]
			require.Equal(t, "demo", c.Name)
			require.Equal(t, "rpm", c.Ecosystem)
			require.Equal(t, "2:8.1-3.el9", c.Version)
			require.Equal(t, []string{file}, c.Paths)
		})
	}
	var m metadata
	inspectMetadata(t, &m, "/var/lib/rpmmanifest/container-manifest-2", []byte("demo\t8.1-3.el9\t0\t0\tvendor\t2\t100\tx86_64\t2\tdemo.src.rpm\n"))
	inv := m.result()
	require.Len(t, inv.Components, 1)
	require.Equal(t, "2:8.1-3.el9", inv.Components[0].Version)
}

func TestMetadataRPMOverflowPages(t *testing.T) {
	header := testRPMHeader()
	// Pad the data store so a valid header spans two overflow pages.
	const padding = 486
	binary.BigEndian.PutUint32(header[4:], binary.BigEndian.Uint32(header[4:])+padding)
	data := append(testBDBRPM(header), make([]byte, 512)...)
	data[32], data[1024+16], data[1536+25] = 3, 3, 7
	binary.LittleEndian.PutUint32(data[512+72:], padding+uint32(rpmFixtureSize(header)))
	binary.LittleEndian.PutUint16(data[1536+22:], rpmFixtureSize(header))
	var m metadata
	inspectMetadata(t, &m, "/var/lib/rpm/Packages", data)
	inv := m.result()
	require.Empty(t, inv.Gaps)
	require.Len(t, inv.Components, 1)
	require.Equal(t, "demo", inv.Components[0].Name)
}

func TestMetadataRPMRejectsInvalidBounds(t *testing.T) {
	header := testRPMHeader()
	cycle := testBDBRPM(header)
	cycle[1024+16] = 2
	// The first full page must fit, so only the cycle check fails.
	binary.LittleEndian.PutUint32(cycle[512+72:], 972)
	tooManyEntries := testBDBRPM(header)
	binary.LittleEndian.PutUint16(tooManyEntries[512+20:], 0xfffe)
	badOffset := testBDBRPM(header)
	binary.LittleEndian.PutUint16(badOffset[1024+22:], 512)
	badIndex := testBDBRPM(header)
	badIndex[512+29] = 255
	badSlot := testNDBRPM(header)
	badSlot[4096+15] = 255
	badCount := testNDBRPM(header)
	badCount[4096+16] = 127
	view := testSQLiteRPM(t, "CREATE VIEW Packages AS SELECT zeroblob(100) AS blob", nil)
	generated := testSQLiteRPM(t, "CREATE TABLE Packages(n INTEGER, blob BLOB AS (zeroblob(n)))", nil)
	for _, data := range [][]byte{cycle, tooManyEntries, badOffset, badIndex, badSlot, badCount, view, generated} {
		var m metadata
		err := m.inspect(t.Context(), "/var/lib/rpm/Packages", bytes.NewReader(data), int64(len(data)))
		require.ErrorIs(t, err, errRPM)
	}
}

func TestMetadataRPMHeaderBounds(t *testing.T) {
	for _, test := range []struct {
		name       string
		tag, field int
		value      uint32
	}{
		{"duplicate name", 1, 0, 1000},
		{"epoch type", 3, 4, 6},
		{"version offset", 1, 8, ^uint32(0)},
		{"index overflow", 4, 12, 1<<30 + 2},
		{"file count", 5, 12, ^uint32(0)},
		{"missing state", 7, 12, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			header := testRPMHeader()
			binary.BigEndian.PutUint32(header[8+16*test.tag+test.field:], test.value)
			data := testNDBRPM(header)
			var m metadata
			require.ErrorIs(t, m.inspect(t.Context(), "/var/lib/rpm/Packages.db", bytes.NewReader(data), int64(len(data))), errRPM)
			require.Empty(t, m.result().Components)
		})
	}
}

func TestMetadataRPMManifestRecords(t *testing.T) {
	const data = "\ninvalid\ndemo\t1.0-1\t0\t0\tvendor\t(none)\ninvalid\t1\t0\t0\tvendor\t4294967296\ndemo\t2.0-2"
	var m metadata
	err := m.inspect(t.Context(), "/var/lib/rpmmanifest/container-manifest-2", strings.NewReader(data), int64(len(data)))
	require.ErrorIs(t, err, errPackageRecord)
	inv := m.result()
	require.Len(t, inv.Components, 2)
	require.Equal(t, "1.0-1", inv.Components[0].Version)
	require.Equal(t, "2.0-2", inv.Components[1].Version)
}

package discovery

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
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
	file := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", file)
	require.NoError(t, err)
	_, err = db.Exec(schema)
	require.NoError(t, err)
	if header != nil {
		_, err = db.Exec("INSERT INTO Packages(blob) VALUES (?)", header)
		require.NoError(t, err)
	}
	require.NoError(t, db.Close())
	data, err := os.ReadFile(file)
	require.NoError(t, err)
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
	var inv Inventory
	m.finish(&inv)
	require.Len(t, inv.Components, 1)
	require.Equal(t, "2:8.1-3.el9", inv.Components[0].Version)
}

func TestMetadataRPMRejectsInvalidBounds(t *testing.T) {
	header := testRPMHeader()
	cycle := testBDBRPM(header)
	cycle[1024+16] = 2
	badIndex := testBDBRPM(header)
	badIndex[512+29] = 255
	badSlot := testNDBRPM(header)
	badSlot[4096+15] = 255
	badCount := testNDBRPM(header)
	badCount[4096+16] = 127
	view := testSQLiteRPM(t, "CREATE VIEW Packages AS SELECT zeroblob(100) AS blob", nil)
	for _, data := range [][]byte{cycle, badIndex, badSlot, badCount, view} {
		var m metadata
		err := m.inspect(t.Context(), "/var/lib/rpm/Packages", bytes.NewReader(data), int64(len(data)))
		require.ErrorIs(t, err, errRPM)
	}
}

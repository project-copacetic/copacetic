package discovery

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

func TestMetadataDebOwnership(t *testing.T) {
	const node = "Package: nodejs\nStatus: hold ok installed\nVersion: 1:22.1.0+dfsg-2\nArchitecture: amd64\n"
	const removed = "Package: gone\nStatus: deinstall ok config-files\nVersion: 1.2.3\n"
	files := []struct{ file, contents string }{
		{dpkgInfo + "nodejs:amd64.list", "/.\n/usr/bin\n/usr/bin/node\n/usr/bin/tool\n"},
		{dpkgInfo + "nodejs:arm64.list", "/usr/bin/unconfirmed\n"},
		{dpkgInfo + "gone.list", "/usr/bin/stale\n"},
		{dpkgStatusDir + "library.md5sums", "abcdef0123456789abcdef0123456789  app/node_modules/demo/package.json\n"},
		{dpkgStatusDir + "library", "Package: library\nVersion: 1.2.3-1"},
		{dpkgStatus, node + "\n" + removed},
		{"/app/node_modules/demo/package.json", `{"name":"demo","version":"1.2.3"}`},
	}
	for range 2 {
		var m metadata
		for _, item := range files {
			inspectMetadata(t, &m, item.file, []byte(item.contents))
		}
		inv := Inventory{Components: []Component{
			{Type: lifecycle.Runtime, Name: "go", Paths: []string{"/opt/app", "/usr/bin/tool"}},
			{Type: lifecycle.Library, Name: "x", Paths: []string{"/usr/bin/stale", "/usr/bin/unconfirmed", "/usr/bin/other"}},
		}}
		m.finish(&inv)
		require.Len(t, inv.Components, 6)
		require.Empty(t, inv.Components[1].Owner)
		for _, c := range inv.Components {
			if c.Name != "x" {
				require.Equal(t, lifecycle.DistributionOwner, c.Owner, c)
			}
			if c.Name == "nodejs" && c.Type == lifecycle.OSPackage {
				require.Equal(t, "deb", c.Ecosystem)
				require.Equal(t, "1:22.1.0+dfsg-2", c.Version)
			}
		}
		require.Equal(t, lifecycle.Runtime, inv.Components[5].Type)
		require.Equal(t, "22.1.0", inv.Components[5].Version)
		slices.Reverse(files)
	}
}

func TestMetadataAPKOwnership(t *testing.T) {
	var m metadata
	inspectMetadata(t, &m, "/usr/bin/python3.12", metadataELF("\x00Py_Main\x00"))
	inspectMetadata(t, &m, "/opt/python3.12", metadataELF("\x00Py_Main\x00"))
	inspectMetadata(t, &m, "/lib/apk/db/installed", []byte("P:python3\nV:3.12.1-r0\nF:usr/bin\nR:python3.12\n\nP:other\nV:1.2.3-r4\nF:app\nR:main"))
	inv := Inventory{Components: []Component{{Type: lifecycle.Library, Paths: []string{"/app/main"}}}}
	m.finish(&inv)
	require.Len(t, inv.Components, 5)
	require.Equal(t, lifecycle.DistributionOwner, inv.Components[0].Owner)
	require.Equal(t, lifecycle.DistributionOwner, inv.Components[1].Owner)
	require.Empty(t, inv.Components[2].Owner)
	require.Equal(t, "pkg:apk/python3@3.12.1-r0", inv.Components[3].PURL)
	require.Equal(t, "1.2.3-r4", inv.Components[4].Version)
}

func TestMetadataChiselOwnership(t *testing.T) {
	const wall = `{"jsonwall":"1.0","schema":"1.0","count":5}
{"kind":"content","slice":"demo_bins","path":"/bin/demo"}
{"kind":"package","name":"demo","version":"1.1-2ubuntu1","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","arch":"amd64"}
{"kind":"path","path":"/bin/demo","mode":"0755","slices":["demo_bins"]}
{"kind":"slice","name":"demo_bins"}
`
	writer, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	require.NoError(t, err)
	var m metadata
	inspectMetadata(t, &m, "/var/lib/chisel/manifest.wall", writer.EncodeAll([]byte(wall), nil))
	require.NoError(t, writer.Close())
	inv := Inventory{Components: []Component{{Paths: []string{"/bin/demo"}}}}
	m.finish(&inv)
	require.Len(t, inv.Components, 2)
	require.Equal(t, lifecycle.DistributionOwner, inv.Components[0].Owner)
	require.Equal(t, "pkg:deb/demo@1.1-2ubuntu1", inv.Components[1].PURL)
}

func TestMetadataMalformedRecordsAreNotOwners(t *testing.T) {
	var m metadata
	data := []byte("P:broken\nF:app\nR:bad\n\nP:valid\nV:1.0-r1\nF:app\nR:ok\nR:../bad\n")
	require.ErrorIs(t, m.inspect(t.Context(), "/usr/lib/apk/db/installed", bytes.NewReader(data), int64(len(data))), errPackageRecord)
	inv := Inventory{Components: []Component{{Paths: []string{"/app/bad", "/bad"}}, {Paths: []string{"/app/ok"}}}}
	m.finish(&inv)
	require.Empty(t, inv.Components[0].Owner)
	require.Equal(t, lifecycle.DistributionOwner, inv.Components[1].Owner)
	require.Equal(t, "valid", inv.Components[2].Name)
}

func TestMetadataPackageRecords(t *testing.T) {
	for _, test := range []struct{ file, bad, good string }{
		{
			dpkgStatus, "Package: broken\npAcKaGe: hidden\nVersion: 1\nStatus: install ok installed",
			"PACKAGE: python3-minimal\r\nVersion: 3.12.1-1\r\nStatus: hold ok installed\r\nDescription: demo\r\n Package: ignored",
		},
		{
			dpkgStatusDir + "python3", "Package: broken\nVersion: 1\nArchitecture: " + strings.Repeat("x", maxMetadataField+1),
			"Package: python3-minimal\nVersion: 3.12.1-1",
		},
		{
			"/lib/apk/db/installed", "P:broken\nV:1\nF:app\nR:broken\nV:2",
			"F:app\nR:python\nP:python3-minimal\nV:3.12.1-1",
		},
	} {
		t.Run(test.file, func(t *testing.T) {
			data := strings.Join([]string{"", test.good, test.bad, "", test.good}, "\n\n")
			var m metadata
			require.ErrorIs(t, m.inspect(t.Context(), test.file, strings.NewReader(data), int64(len(data))), errPackageRecord)
			inv := Inventory{Components: []Component{{Paths: []string{"/app/broken"}}}}
			m.finish(&inv)
			require.Len(t, inv.Components, 5)
			require.Empty(t, inv.Components[0].Owner)
			for _, c := range inv.Components[1:3] {
				require.Equal(t, lifecycle.OSPackage, c.Type)
				require.Equal(t, "python3-minimal", c.Name)
			}
			for _, c := range inv.Components[3:] {
				require.Equal(t, lifecycle.Runtime, c.Type)
				require.Equal(t, "python", c.Name)
				require.Equal(t, "3.12.1", c.Version)
			}
		})
	}
}

type cancelPackageRead struct {
	*strings.Reader
	cancel context.CancelFunc
}

func (r cancelPackageRead) ReadAt(buf []byte, off int64) (int, error) {
	r.cancel()
	return r.Reader.ReadAt(buf, off)
}

func TestMetadataPackageLimits(t *testing.T) {
	const apk = "/lib/apk/db/installed"
	const data = "P:demo\nV:1\nF:app\nR:demo"
	var m metadata
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.ErrorIs(t, m.inspect(ctx, apk, cancelPackageRead{strings.NewReader(data), cancel}, int64(len(data))), context.Canceled)
	require.ErrorIs(t, m.inspect(t.Context(), apk, nil, maxPackageDB+1), errMetadataLimit)
	tooLong := data + "\nD:" + strings.Repeat("x", 1<<20)
	require.Error(t, m.inspect(t.Context(), apk, strings.NewReader(tooLong), int64(len(tooLong))))
	m.retained = maxRetainedBytes - 80
	require.ErrorIs(t, m.inspect(t.Context(), apk, strings.NewReader(data), int64(len(data))), errMetadataLimit)
	inv := Inventory{Components: []Component{{Paths: []string{"/app/demo"}}}}
	m.finish(&inv)
	require.Len(t, inv.Components, 1)
	require.Empty(t, inv.Components[0].Owner)
}

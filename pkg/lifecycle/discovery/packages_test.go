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
			require.Len(t, inv.Components, 4, "repeated package records describe only one runtime")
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

func TestPythonRuntimePackageAliases(t *testing.T) {
	for _, binary := range []bool{false, true} {
		var m metadata
		for _, pkg := range []struct{ name, version string }{
			{"python3", "3.11.2-1"},
			{"python3-minimal", "3.11.2-1"},
			{"python3.11", "3.11.9-2"},
			{"python3.11-minimal", "3.11.9-2"},
			{"python3.12", "3.12.1-1"},
		} {
			inspectMetadata(t, &m, dpkgStatusDir+pkg.name, []byte("Package: "+pkg.name+"\nVersion: "+pkg.version))
		}
		if binary {
			inspectMetadata(t, &m, dpkgInfo+"python3.11-minimal.list", []byte("/usr/bin/python3.11\n"))
			inspectMetadata(t, &m, "/usr/bin/python3.11", metadataELF("Py_Main\x00libpython3.11.so\x00"))
		}
		inspectMetadata(t, &m, "/app/python", metadataELF("Py_Main\x00libpython3.11.so\x00"))
		inv := m.result()
		require.Empty(t, inv.Gaps)
		var versions []string
		var packages, bundled int
		for _, c := range inv.Components {
			switch {
			case c.Type == lifecycle.OSPackage:
				packages++
			case c.Owner == lifecycle.DistributionOwner:
				versions = append(versions, c.Version)
			default:
				bundled++
				require.Equal(t, []string{"/app/python"}, c.Paths)
			}
		}
		require.Equal(t, 5, packages)
		require.Equal(t, 1, bundled)
		require.ElementsMatch(t, []string{"3.11.9", "3.12.1"}, versions)
	}
}

func TestNodeRuntimeMultiplePackageSources(t *testing.T) {
	var m metadata
	inspectMetadata(t, &m, dpkgStatus, []byte("Package: nodejs\nStatus: install ok installed\nVersion: 18.20.4+dfsg-1\n"))
	inspectMetadata(t, &m, dpkgStatusDir+"nodejs", []byte("Package: nodejs\nVersion: 18.20.4+dfsg-1\n"))
	inspectMetadata(t, &m, dpkgInfo+"nodejs.list", []byte("/usr/bin/node\n"))
	inspectMetadata(t, &m, "/usr/bin/node", metadataELF("\x00_ZN4node5StartEiPPc\x00libnode.so.108\x00"))
	inv := m.result()
	require.Empty(t, inv.Gaps)
	require.Len(t, inv.Components, 3)
	require.Equal(t, "18.20.4", inv.Components[2].Version)
	require.ElementsMatch(t, []string{dpkgStatus, dpkgStatusDir + "nodejs", "/usr/bin/node"}, inv.Components[2].Paths)
}

func TestRuntimePackageConflicts(t *testing.T) {
	var m metadata
	for _, record := range []string{"python3.11\nVersion: 3.11.2", "python3.11-minimal\nVersion: 3.11.8", "nodejs\nVersion: 18.0.0", "nodejs\nVersion: 20.0.0"} {
		inspectMetadata(t, &m, dpkgStatus, []byte("Package: "+record+"\nStatus: install ok installed\n"))
	}
	inspectMetadata(t, &m, dpkgInfo+"nodejs.list", []byte("/usr/bin/node\n"))
	inspectMetadata(t, &m, "/usr/bin/node", metadataELF("\x00_ZN4node5StartEiPPc\x00libnode.so.108\x00"))
	inv := m.result()
	require.Equal(t, []string{"/usr/bin/node: missing Node.js version"}, inv.Gaps)
	var versions []string
	for _, c := range inv.Components {
		if c.Type == lifecycle.Runtime {
			versions = append(versions, c.Version)
			require.Equal(t, []string{dpkgStatus}, c.Paths)
		}
	}
	require.ElementsMatch(t, []string{"3.11", "18.0.0", "20.0.0"}, versions)
}

func TestRuntimeSeriesDisambiguatesOwner(t *testing.T) {
	var m metadata
	for _, version := range []string{"3.11.9", "3.12.1"} {
		inspectMetadata(t, &m, dpkgStatus, []byte("Package: python3\nStatus: install ok installed\nVersion: "+version+"\n"))
	}
	inspectMetadata(t, &m, dpkgInfo+"python3.list", []byte("/usr/bin/python3\n"))
	inspectMetadata(t, &m, "/usr/bin/python3", metadataELF("Py_Main\x00libpython3.11.so\x00"))
	inv := m.result()
	require.Empty(t, inv.Gaps)
	require.Len(t, inv.Components, 4)
	require.Equal(t, "3.11.9", inv.Components[2].Version)
	require.Equal(t, []string{"/usr/bin/python3"}, inv.Components[2].Paths)
	require.Equal(t, "3.12.1", inv.Components[3].Version)
}

func TestStatuslessFullDPKGInventory(t *testing.T) {
	var m metadata
	inspectMetadata(t, &m, dpkgStatus, []byte(`Package: zlib1g
Source: zlib
Version: 1:1.3.dfsg-3.1ubuntu2.3
Architecture: amd64

Package: libc6
Version: 2.39-1
Architecture: amd64

Package: removed
Status: deinstall ok config-files

Package: malformed
Status:
Version: 1.0
Architecture: amd64
`))
	inv := m.result()
	require.Len(t, inv.Components, 2)
	require.Equal(t, "zlib1g", inv.Components[0].Name)
	require.Equal(t, "1:1.3.dfsg-3.1ubuntu2.3", inv.Components[0].Version)
	require.Equal(t, "libc6", inv.Components[1].Name)
	require.Len(t, inv.Gaps, 1, "explicitly empty Status is not an omitted field")
}

func TestAPKVirtualPackageNames(t *testing.T) {
	var m metadata
	inspectMetadata(t, &m, "/lib/apk/db/installed", []byte("P:.python-rundeps\nV:20261216.025244\nA:noarch\nT:virtual meta package\n"))
	inv := m.result()
	require.Empty(t, inv.Gaps)
	require.Len(t, inv.Components, 1)
	require.Equal(t, "pkg:apk/.python-rundeps@20261216.025244", inv.Components[0].PURL)
	for _, name := range []string{".", "..", "../bad", "..bad"} {
		require.ErrorIs(t, m.osPackage("/db", "test", "apk", name, "1"), errPackageRecord)
	}
	require.ErrorIs(t, m.osPackage("/db", "test", "deb", ".hidden", "1"), errPackageRecord)
}

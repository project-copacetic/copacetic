package discovery

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

func inspectMetadata(t *testing.T, m *metadata, name string, data []byte) {
	t.Helper()
	m.gap(name, m.file(t.Context(), name, 0o644, io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))))
}

// Package tests can supply observed files before matching their owners.
func (m *metadata) finish(inv *Inventory) {
	m.Components = append(inv.Components, m.Components...)
	*inv = m.result()
}

func metadataELF(contents string) []byte {
	data := make([]byte, 64)
	copy(data, "\x7fELF\x02\x01")
	data[16] = 2 // ET_EXEC
	return append(data, contents...)
}

func TestMetadataRuntimeELF(t *testing.T) {
	for _, tc := range []struct{ file, body, name, version string }{
		{"/app/renamed", "\x00Py_BytesMain\x00libpython3.13.so.1.0\x00", "python", "3.13"},
		{"/custom/static", "\x00python3.10\x00Py_Main\x00", "python", "3.10"},
		{"/custom/renamed", "\x00lib/python2.7\x00Py_Main\x00", "python", "2.7"},
		{"/bin/python2.7", "\x00Py_Main\x00", "python", "2.7"},
		{"/opt/js", "\x00node_module_register\x00https://nodejs.org/download/release/v22.2.1/node-v22.2.1.tar.gz\x00", "nodejs", "22.2.1"},
		{"/opt/runtime", "\x00_ZN4node5StartEiPPc\x00" + strings.Repeat("a", 1<<20-90) + "\x00Node.js v20.0.0\x00", "nodejs", "20.0.0"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			var m metadata
			inspectMetadata(t, &m, tc.file, metadataELF(tc.body))
			inv := m.result()
			require.Empty(t, inv.Gaps)
			require.Len(t, inv.Components, 1)
			c := inv.Components[0]
			require.Equal(t, lifecycle.Runtime, c.Type)
			require.Equal(t, tc.name, c.Name)
			require.Equal(t, tc.version, c.Version)
			require.Equal(t, []string{tc.file}, c.Paths)
			require.NotEmpty(t, c.Evidence)
		})
	}
}

func TestMetadataIgnoresUncorroboratedHints(t *testing.T) {
	var m metadata
	for name, data := range map[string][]byte{
		"/usr/lib/python3.12/os.py":                      []byte("# orphan"),
		"/usr/local/include/node/node_version.h":         []byte("#define NODE_MAJOR_VERSION 22"),
		"/usr/local/bin/node":                            metadataELF("NODE_VERSION=v19.1.2\x00v19.1.2\x00Node.js v19.1.2\x00"),
		"/usr/bin/app":                                   metadataELF("\x00libpython3.15.so.1.0\x00"),
		"/app/python3.12":                                []byte("#!/bin/sh\necho python\n"),
		"/project/package.json":                          []byte(`{"name":"app","version":"1.2.3","engines":{"node":"22.0.0"}}`),
		"/app/node_modules/a/test/fixture/package.json":  []byte(`{"name":"fixture","version":"1.2.3"}`),
		"/app/shared/Microsoft.NETCore.App/7.0.2/readme": []byte("text"),
	} {
		inspectMetadata(t, &m, name, data)
	}
	inv := m.result()
	require.Empty(t, inv.Components)
}

func TestMetadataLibrariesPerInstallation(t *testing.T) {
	var m metadata
	const py = "Metadata-Version: 2.1\r\nName: Demo_..prOj\r\nVersion: 1.2.0rc1\r\nClassifier: Programming Language :: Python\r\nClassifier: Private :: Do Not Upload\r\n\r\nName: ignore\n"
	for _, file := range []string{
		"/env1/lib/python3.9/site-packages/demo.dist-info/METADATA",
		"/env2/lib/python3.11/site-packages/demo.egg-info/PKG-INFO",
		"/usr/lib/python3/dist-packages/demo.egg-info",
	} {
		inspectMetadata(t, &m, file, []byte(py))
	}
	inspectMetadata(t, &m, "/env1/pyvenv.cfg", []byte("home = /../../bin\nversion = 3.9.14\n"))
	inspectMetadata(t, &m, "/env2/pyvenv.cfg", []byte("version_info = 3.11.9.final.0"))
	inspectMetadata(t, &m, "/app/node_modules/a/node_modules/@scope/b/package.json", []byte(`{"name":"@Scope/B","version":"1.0.0","private":true}`))
	inspectMetadata(t, &m, "/usr/local/lib/node_modules/tool/package.json", []byte(`{"name":"Tool","version":"2.0.0-beta.1"}`))
	inv := m.result()
	require.Len(t, inv.Components, 7)
	for _, c := range inv.Components[:3] {
		require.True(t, c.Private)
		require.Equal(t, "demo-proj", c.Name)
		require.Equal(t, "pypi", c.Ecosystem)
		require.Equal(t, "pkg:pypi/demo-proj@1.2.0rc1", c.PURL)
		require.Len(t, c.Paths, 1)
	}
	require.Equal(t, "3.9.14", inv.Components[3].Version)
	require.Equal(t, "3.11.9", inv.Components[4].Version)
	require.Equal(t, "@scope/b", inv.Components[5].Name)
	require.Equal(t, "pkg:npm/%40scope/b@1.0.0", inv.Components[5].PURL)
	require.True(t, inv.Components[5].Private)
	require.Equal(t, "pkg:npm/tool@2.0.0-beta.1", inv.Components[6].PURL)
	require.False(t, inv.Components[6].Private)
}

func TestMetadataSharedFramework(t *testing.T) {
	const root = "/opt/dotnet/shared/Microsoft.NETCore.App/"
	var m metadata
	inspectMetadata(t, &m, root+"8.0.3/.version", []byte("commit\n8.0.3"))
	inspectMetadata(t, &m, root+"8.0.3/System.Private.CoreLib.dll", []byte("MZ"))
	inspectMetadata(t, &m, root+"9.0.1/libcoreclr.so", []byte("native"))
	inv := m.result()
	require.Len(t, inv.Components, 2)
	require.Equal(t, "dotnet", inv.Components[0].Name)
	require.Equal(t, "8.0.3", inv.Components[0].Version)
	require.Len(t, inv.Components[0].Paths, 2)
	require.Equal(t, "9.0.1", inv.Components[1].Version)
}

func TestMetadataMalformedAndBounded(t *testing.T) {
	for file, value := range map[string]string{
		"/env/pyvenv.cfg":                                          "home = /bin\nversion = bad",
		"/env/dup.egg-info":                                        "Name: one\nNAME: two\nVersion: 1.0",
		"/env/pkg.egg/EGG-INFO/PKG-INFO":                           "Name: one\nVersion: 1\nVersion: 2",
		"/env/pkg.dist-info/METADATA":                              "Name: bad name\nVersion: x",
		"/app/node_modules/pkg/package.json":                       `{"name":"test","version":"latest"}`,
		"/app/shared/Microsoft.NETCore.App/not-a-version/.version": "8.0.2",
		"/var/lib/chisel/manifest.wall":                            "bad data",
		"/var/lib/dpkg/status":                                     "Package: bad\nStatus: install ok installed",
		"/var/lib/dpkg/info/pkg.list":                              "/../target",
		"/lib/apk/db/installed":                                    "P:bad\nF:../../bin\nR:target",
		"/var/lib/rpm/Packages":                                    "bad data",
	} {
		var m metadata
		inspectMetadata(t, &m, file, []byte(value))
		inv := m.result()
		require.Empty(t, inv.Components, file)
		require.Len(t, inv.Gaps, 1, file)
		require.Contains(t, inv.Gaps[0], file)
	}
	var m metadata
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, m.inspect(ctx, dpkgStatus, nil, 1), context.Canceled)
	require.ErrorIs(t, m.inspect(t.Context(), "/var/lib/rpm/Packages", nil, maxRPMDB+1), errMetadataLimit)
	require.ErrorIs(t, m.inspect(t.Context(), "/app/node_modules/b/package.json", nil, maxMetadataFile+1), errMetadataLimit)
}

func TestMetadataPrivateSourcesStayLocalToInstallation(t *testing.T) {
	var m metadata
	for _, root := range []string{"/public", "/local"} {
		inspectMetadata(t, &m, root+"/test.dist-info/METADATA", []byte("Name: test\nVersion: 1.2.0\n\nClassifier: Private :: not a header"))
	}
	inspectMetadata(t, &m, "/local/test.dist-info/direct_url.json", []byte(`{"url":"file:///source"}`))
	inspectMetadata(t, &m, "/node_modules/example/package.json", []byte(`{"name":"example","version":"1.0.0","_resolved":"https://mirror.example/test"}`))
	inv := m.result()
	require.Len(t, inv.Components, 3)
	require.False(t, inv.Components[0].Private)
	require.True(t, inv.Components[1].Private)
	require.True(t, inv.Components[2].Private)
	require.NotContains(t, inv.Components[2].PURL, "mirror")
}

func TestMetadataNodeLauncherRequiresExactOwner(t *testing.T) {
	var m metadata
	for _, file := range []string{"/usr/bin/node", "/copied"} {
		inspectMetadata(t, &m, file, metadataELF("\x00_ZN4node5StartEiPPc\x00libnode.so.108\x00NODE_VERSION=98.7.6"))
	}
	inspectMetadata(t, &m, dpkgInfo+"nodejs.list", []byte("/usr/bin/node\n"))
	inspectMetadata(t, &m, dpkgStatus, []byte("Package: nodejs\nVersion: 18.20.4+dfsg-1\nStatus: install ok installed\n"))
	inv := m.result()
	require.Len(t, inv.Components, 2)
	require.Equal(t, "18.20.4", inv.Components[1].Version)
	require.Contains(t, inv.Components[1].Paths, "/usr/bin/node")
	require.Len(t, inv.Gaps, 1)
	require.Contains(t, inv.Gaps[0], "/copied")
}

func TestSharedFrameworkRuntimePack(t *testing.T) {
	const dir = "/opt/dotnet/shared/Microsoft.NETCore.App/8.0.3/"
	const deps = dir + "Microsoft.NETCore.App.deps.json"
	for _, tc := range []struct {
		version, owned string
		want           int
	}{{"8.0.3", "", 1}, {"8.0.3", deps, 1}, {"8.0.4", "", 2}, {"8.0.3", dir + ".version", 2}} {
		var m metadata
		inspectMetadata(t, &m, dir+".version", []byte("8.0.3"))
		inspectMetadata(t, &m, deps, []byte(`{"libraries":{"Microsoft.NETCore.App.Runtime.linux-x64/`+tc.version+`":{"type":"package"}}}`))
		if tc.owned != "" {
			m.owned[tc.owned] = "dotnet-runtime"
		}
		inv := m.result()
		require.Empty(t, inv.Gaps)
		require.Len(t, inv.Components, tc.want+1)
		require.ElementsMatch(t, []string{dir + ".version", deps}, inv.Components[0].Paths)
		require.Equal(t, lifecycle.Library, inv.Components[tc.want].Type)
		require.Equal(t, "Microsoft.NETCore.App.Runtime.linux-x64", inv.Components[tc.want].Name)
	}
}

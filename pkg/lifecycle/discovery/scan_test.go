package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

type directoryReference struct {
	gw.Reference
	root string
	t    *testing.T
}

func (d directoryReference) ReadDir(_ context.Context, req gw.ReadDirRequest) ([]*fstypes.Stat, error) {
	entries, err := os.ReadDir(filepath.Join(d.root, req.Path))
	if err != nil {
		return nil, err
	}
	var stats []*fstypes.Stat
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		st := &fstypes.Stat{Path: entry.Name(), Size: info.Size(), Mode: uint32(info.Mode())}
		if entry.Type()&os.ModeSymlink != 0 {
			st.Linkname, err = os.Readlink(filepath.Join(d.root, req.Path, entry.Name()))
			if err != nil {
				return nil, err
			}
		}
		stats = append(stats, st)
	}
	return stats, nil
}

func (d directoryReference) ReadFile(_ context.Context, req gw.ReadRequest) ([]byte, error) {
	require.NotNil(d.t, req.Range)
	require.LessOrEqual(d.t, req.Range.Length, 1<<20)
	file, err := os.Open(filepath.Join(d.root, req.Filename))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	b := make([]byte, req.Range.Length)
	_, err = file.ReadAt(b, int64(req.Range.Offset))
	return b, err
}

func TestLifecycleWorkerAndGatewayAgree(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "srv/.hidden")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "worker.runtimeconfig.json"), []byte(`{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.10"}]}}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "worker.deps.json"), []byte(`{"libraries":{"Demo/1.2.3":{"type":"package"}}}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "unknown"), []byte("\x7fELF\x00"), 0o600))
	require.NoError(t, os.Symlink("..", filepath.Join(dir, "loop")))
	worker, err := ScanRoot(t.Context(), root)
	require.NoError(t, err)
	gateway := ScanGateway(t.Context(), directoryReference{root: root, t: t})
	require.Equal(t, worker, gateway)
	require.Len(t, worker.Gaps, 1)
	require.Contains(t, worker.Gaps[0], "unknown")
	require.Len(t, worker.Components, 2)
	require.Equal(t, "Demo", worker.Components[0].Name)
	require.Equal(t, "dotnet", worker.Components[1].Name)
}

func TestLifecycleVerifiedDigestBeforeBinaryReuse(t *testing.T) {
	var s metadata
	for _, item := range []struct{ path, version string }{{"/a", "3.12"}, {"/data/.x/duplicate", "3.12"}, {"/b", "3.13"}} {
		inspectMetadata(t, &s, item.path, metadataELF("Py_Main\x00libpython"+item.version+".so"))
	}
	inv := s.result()
	require.Len(t, s.binaries, 2)
	require.Len(t, inv.Components, 3)
	require.Equal(t, []string{"/data/.x/duplicate"}, inv.Components[1].Paths)
	require.Equal(t, "3.12", inv.Components[1].Version)
	require.Equal(t, "3.13", inv.Components[2].Version)
}

func TestLifecycleRuntimeCopiesKeepIndependentEvidence(t *testing.T) {
	var s metadata
	// Identical dynamic launchers get a version only from their own installation.
	binary := metadataELF("\x00Py_Main\x00")
	for _, name := range []string{"/usr/bin/python3.10", "/opt/python3.11", "/app/unknown"} {
		inspectMetadata(t, &s, name, binary)
	}
	for name, data := range map[string]string{
		"/app/test.runtimeconfig.json": includedConfig,
		"/app/test.deps.json":          `{"libraries":{"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.11":{"type":"runtimepack"}}}`,
		"/opt/test.runtimeconfig.json": includedConfig,
	} {
		inspectMetadata(t, &s, name, []byte(data))
	}
	inv := s.result()
	require.Len(t, inv.Components, 4)
	require.Equal(t, "3.10", inv.Components[0].Version)
	require.Equal(t, "3.11", inv.Components[1].Version)
	require.Len(t, inv.Gaps, 1)
	require.Contains(t, inv.Gaps[0], "/app/unknown")
	require.Equal(t, 3, len(inv.Components[2].Paths)+len(inv.Components[3].Paths))
}

func TestLifecycleBundleCopiesKeepPathsAndOwnership(t *testing.T) {
	root := t.TempDir()
	data, _ := dotnetFixture(t, 6, includedConfig)
	for name, body := range map[string][]byte{
		"srv/.cache/worker": data, "opt/copy": data,
		"lib/apk/db/installed": []byte("P:worker\nV:1.0.0-r1\nF:srv/.cache\nR:worker\n"),
	} {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, body, 0o600))
	}
	worker, err := ScanRoot(t.Context(), root)
	require.NoError(t, err)
	gateway := ScanGateway(t.Context(), directoryReference{root: root, t: t})
	require.ElementsMatch(t, worker.Components, gateway.Components)
	require.Empty(t, worker.Gaps)
	require.Empty(t, gateway.Gaps)
	owners := map[string]lifecycle.Owner{}
	for _, c := range worker.Components {
		if c.Name == "dotnet" {
			owners[c.Paths[0]] = c.Owner
		}
	}
	require.Equal(t, map[string]lifecycle.Owner{"/srv/.cache/worker": lifecycle.DistributionOwner, "/opt/copy": ""}, owners)
}

func TestLifecycleBinaryCacheSharesInventoryLimit(t *testing.T) {
	var s metadata
	s.retained = maxRetainedBytes - 100
	data := metadataELF("Py_Main\x00libpython3.12.so")
	inspectMetadata(t, &s, "/worker", data)
	require.Empty(t, s.binaries)
	require.Empty(t, s.Components)
	require.Len(t, s.Gaps, 1)
	require.Contains(t, s.Gaps[0], errMetadataLimit.Error())
}

func TestLifecycleExecutableGapsWaitForPackageOwnership(t *testing.T) {
	for _, owned := range []bool{false, true} {
		var s metadata
		binary := metadataELF("ordinary utility")
		var list strings.Builder
		for i := range 150 {
			name := fmt.Sprintf("/usr/bin/tool%03d", i)
			inspectMetadata(t, &s, name, binary)
			fmt.Fprintln(&list, name)
		}
		if owned {
			inspectMetadata(t, &s, dpkgInfo+"tools.list", []byte(list.String()))
		}
		status := "Package: tools\nVersion: 1.0\nStatus: install ok installed\n\nPackage: damaged\nVersion: 1\nStatus: bogus\n"
		inspectMetadata(t, &s, dpkgStatus, []byte(status))
		inv := s.result()
		require.NotEmpty(t, inv.Gaps)
		require.Contains(t, inv.Gaps[0], dpkgStatus)
		if owned {
			require.Len(t, inv.Gaps, 1)
		} else {
			require.Len(t, inv.Gaps, 101)
			require.Contains(t, inv.Gaps[1], "/usr/bin/tool000: unidentified executable")
			require.Equal(t, "Additional inspection gaps omitted.", inv.Gaps[100])
		}
	}
}

// Simulate a large file whose payload must not be transferred for a probe.
type sparseProbe struct {
	prefix []byte
	read   int
}

func (r *sparseProbe) ReadAt(p []byte, off int64) (int, error) {
	r.read += len(p)
	if r.read > 4<<20 {
		return 0, io.ErrUnexpectedEOF
	}
	clear(p)
	if off < int64(len(r.prefix)) {
		copy(p, r.prefix[off:])
	}
	return len(p), nil
}

func TestLifecycleLargeFilesUseBoundedProbes(t *testing.T) {
	bundle, _ := dotnetFixture(t, 6, includedConfig)
	shared := metadataELF("shared library")
	shared[16] = 3
	for _, test := range []struct {
		name string
		data []byte
		want int
	}{{"shared", shared, 0}, {"bundle", bundle, 2}} {
		t.Run(test.name, func(t *testing.T) {
			r := &sparseProbe{prefix: test.data}
			var s metadata
			require.NoError(t, s.file(t.Context(), "/data/blob", 0o644, io.NewSectionReader(r, 0, 4<<30)))
			inv := s.result()
			require.Empty(t, inv.Gaps)
			require.Len(t, inv.Components, test.want)
			require.Less(t, r.read, 4<<20)
			require.Empty(t, s.binaries)
		})
	}
}

func TestLifecycleWorkerReturnsInventoryOnDeadline(t *testing.T) {
	root := t.TempDir()
	t.Setenv(workerDeadlineEnv, time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano))
	out := filepath.Join(t.TempDir(), "inventory.json")
	require.NoError(t, runWorker(root, out))
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var inv Inventory
	require.NoError(t, json.Unmarshal(data, &inv))
	require.Len(t, inv.Gaps, 1)
	require.Contains(t, inv.Gaps[0], context.DeadlineExceeded.Error())
}

func TestLocalGoProbeSkipsFullBuffer(t *testing.T) {
	if testing.Short() {
		t.Skip("builds stripped Go fixture")
	}
	root := t.TempDir()
	tool := goFixture(t)
	for _, name := range []string{"original", "renamed"} {
		file := filepath.Join(root, name)
		require.NoError(t, os.WriteFile(file, tool, 0o600))
		require.NoError(t, os.Truncate(file, 8<<20))
	}
	require.NoError(t, os.Link(filepath.Join(root, "original"), filepath.Join(root, "original-link")))
	dir, err := os.OpenRoot(root)
	require.NoError(t, err)
	defer dir.Close()
	src := mount{dir}
	entries, err := src.entries("/")
	require.NoError(t, err)
	var m metadata
	for _, e := range entries {
		require.NoError(t, m.scan(t.Context(), src, "/"+e.Name(), e))
	}
	require.Empty(t, m.Gaps)
	require.Len(t, m.Components, 3)
	require.Equal(t, []string{"/original"}, m.Components[0].Paths)
	require.Equal(t, []string{"/original-link"}, m.Components[1].Paths)
	require.Equal(t, []string{"/renamed"}, m.Components[2].Paths)
	require.Zero(t, cap(m.buffer), "Go build metadata should not require buffering and hashing 8 MiB")
	gateway := ScanGateway(t.Context(), directoryReference{root: root, t: t})
	require.ElementsMatch(t, m.Components, gateway.Components)
	require.Empty(t, gateway.Gaps)
}

func TestPythonSeriesFirstEvidence(t *testing.T) {
	for _, tc := range []struct{ data, want string }{
		{"Python 3.11.9\x00libpython3.10.so\x00", "3.11"},
		{"libpython3.10.so\x00Python 3.11.9\x00", "3.10"},
		{"python tool\x00Python documentation\x00python3.12\x00", "3.12"},
		{"python3.12/example\x00python3.1000/\x00Python 4.0.0\x00", ""},
	} {
		var h interpreterHints
		require.False(t, h.observe([]byte("\x00"+tc.data)), "a version alone is not runtime evidence")
		require.Equal(t, tc.want, h.python)
		if tc.want != "" {
			require.True(t, h.observe([]byte("Py_Main\x00Python 2.7.0\x00")))
			require.Equal(t, tc.want, h.python)
		}
	}
	var m metadata
	inspectMetadata(t, &m, "/worker", metadataELF("Py_Main\x00"+strings.Repeat("x", 1<<20-80)+"\x00Python 3.10.7\x00"))
	require.Len(t, m.Components, 1)
	require.Equal(t, "3.10", m.Components[0].Version)
}

func TestNodeReleaseRequiresCompleteEmbeddedURL(t *testing.T) {
	const release = "https://nodejs.org/download/release/v22.2.1/node-v22.2.1-headers.tar.gz"
	for _, tc := range []struct{ value, want string }{
		{release, "22.2.1"},
		{"https://example.org/" + release, ""},
		{release + ".other", ""},
		{strings.Replace(release, "node-v22", "node-v21", 1), ""},
		{"prefix" + release + "\x00" + release, "22.2.1"},
	} {
		var h interpreterHints
		h.observe([]byte("node_module_register\x00" + tc.value + "\x00"))
		require.Equal(t, tc.want, h.node, tc.value)
	}
}

func TestMergedUsrOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		merged       bool
	}{
		{"relative", "usr/bin", true},
		{"absolute", "/usr/bin", true},
		{"split", "", false},
		{"different target", "opt/bin", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name string, data []byte) {
				file := filepath.Join(root, name)
				require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
				require.NoError(t, os.WriteFile(file, data, 0o600))
			}
			if tc.target != "" {
				require.NoError(t, os.Symlink(tc.target, filepath.Join(root, "bin")))
			} else {
				require.NoError(t, os.Mkdir(filepath.Join(root, "bin"), 0o755))
			}
			write(dpkgStatus, []byte("Package: nodejs\nStatus: install ok installed\nVersion: 18.20.4-1\n\nPackage: tools\nStatus: install ok installed\nVersion: 1.0\n"))
			write(dpkgInfo+"nodejs.list", []byte("/bin/node\n"))
			write(dpkgInfo+"tools.list", []byte("/bin/helper\n/bin/unknown\n"))
			write("/usr/bin/node", metadataELF("\x00_ZN4node5StartEiPPc\x00libnode.so.108\x00"))
			write("/usr/bin/helper", metadataELF("Py_Main\x00libpython3.11.so\x00"))
			write("/usr/bin/unknown", metadataELF("unclassified"))
			inv, err := ScanRoot(t.Context(), root)
			require.NoError(t, err)
			require.Equal(t, inv, ScanGateway(t.Context(), directoryReference{root: root, t: t}))
			require.Len(t, inv.Components, 4)
			for _, c := range inv.Components {
				if c.Type != lifecycle.Runtime {
					continue
				}
				switch c.Name {
				case pythonRuntime:
					require.Equal(t, tc.merged, c.Owner == lifecycle.DistributionOwner)
					require.Equal(t, []string{"/usr/bin/helper"}, c.Paths)
				case nodeRuntime:
					require.Equal(t, tc.merged, slices.Contains(c.Paths, "/usr/bin/node"))
				}
			}
			if tc.merged {
				require.Empty(t, inv.Gaps)
			} else {
				require.Len(t, inv.Gaps, 2)
				require.Contains(t, inv.Gaps, "/usr/bin/unknown: unidentified executable")
			}
		})
	}
}

func TestPythonVersionMustNotComeFromProse(t *testing.T) {
	const text = "Py_Main\x00this is deprecated and slated for removal in Python 3.13\x00see /usr/local/lib/python2.5/site-packages\x00"
	var m metadata
	inspectMetadata(t, &m, "/usr/bin/python3.11", metadataELF(text))
	inspectMetadata(t, &m, "/renamed", metadataELF(text+"libpython3.10.so.1.0\x00"))
	inspectMetadata(t, &m, "/no-version", metadataELF(text))
	// The second window starts exactly at the misleading literal.
	prefix := "Py_Main\x00" + strings.Repeat("x", (1<<20)-256-64-len("Py_Main\x00"))
	inspectMetadata(t, &m, "/boundary", metadataELF(prefix+"Python 3.13.1\x00libpython3.11.so\x00"))
	inv := m.result()
	require.Len(t, inv.Components, 3)
	require.Equal(t, "3.11", inv.Components[0].Version)
	require.Equal(t, "3.10", inv.Components[1].Version)
	require.Equal(t, "3.11", inv.Components[2].Version)
	require.Equal(t, []string{"/no-version: missing Python interpreter version"}, inv.Gaps)
}

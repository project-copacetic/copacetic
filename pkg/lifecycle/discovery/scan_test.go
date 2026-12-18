package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
		stats = append(stats, &fstypes.Stat{Path: entry.Name(), Size: info.Size(), Mode: uint32(info.Mode())})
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

type countingDetector struct{ calls int }

func (d *countingDetector) Detect(context.Context, io.ReaderAt, int64) ([]Component, error) {
	d.calls++
	return []Component{{Name: "go", Type: lifecycle.Runtime, Version: "go1.24.3"}}, nil
}

func TestLifecycleVerifiedDigestBeforeBinaryReuse(t *testing.T) {
	d := new(countingDetector)
	var s metadata
	s.detectors = []BinaryDetector{d}
	for _, item := range []struct{ path, suffix string }{{"/a", "a"}, {"/data/.x/duplicate", "a"}, {"/b", "b"}} {
		data := []byte("\x7fELF" + item.suffix)
		inspectMetadata(t, &s, item.path, data)
	}
	inv := s.result()
	require.Equal(t, 2, d.calls)
	require.Len(t, inv.Components, 3)
	require.Equal(t, []string{"/data/.x/duplicate"}, inv.Components[1].Paths)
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
	s.detectors = []BinaryDetector{new(countingDetector)}
	s.retained = maxRetainedBytes - 100
	data := []byte("\x7fELF data")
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

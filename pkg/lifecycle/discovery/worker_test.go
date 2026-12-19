package discovery

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/moby/buildkit/client/llb"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"
)

type inventoryClient struct {
	gw.Client
	ref      gw.Reference
	request  gw.SolveRequest
	builders []gw.WorkerInfo
}

func (c *inventoryClient) BuildOpts() gw.BuildOpts { return gw.BuildOpts{Workers: c.builders} }

//nolint:gocritic // The gateway Client interface requires SolveRequest by value.
func (c *inventoryClient) Solve(_ context.Context, req gw.SolveRequest) (*gw.Result, error) {
	c.request = req
	return &gw.Result{Ref: c.ref}, nil
}

func (d directoryReference) StatFile(_ context.Context, req gw.StatRequest) (*fstypes.Stat, error) {
	info, err := os.Stat(filepath.Join(d.root, req.Path))
	if err != nil {
		return nil, err
	}
	return &fstypes.Stat{Size: info.Size()}, nil
}

func TestScanWorkerIsolatedAndFallback(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	target := llb.OCILayout("input@sha256:"+strings.Repeat("a", 64), llb.OCIStore("", "input")).AddEnv("TARGET_ONLY", "ignored")
	c := &inventoryClient{ref: directoryReference{root: out, t: t}, builders: []gw.WorkerInfo{{Platforms: []specs.Platform{{OS: "linux", Architecture: "amd64"}}}}}
	workers := Workers{map[string]workerFS{"amd64": {mount: "test-amd64"}, "arm64": {mount: "test-arm64"}}}
	prepared := directoryReference{root: root, t: t}
	result := filepath.Join(out, workerResult)
	// More than one RPC. The reference rejects unbounded reads.
	require.NoError(t, os.WriteFile(result, []byte(`{"gaps":["partial"]}`+strings.Repeat(" ", 1<<20)), 0o600))
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	inv, err := Scan(ctx, c, &target, &specs.Platform{OS: "linux", Architecture: "arm64"}, workers, prepared)
	require.NoError(t, err)
	require.Equal(t, []string{"partial"}, inv.Gaps)
	require.True(t, c.request.Evaluate)
	var execs []*pb.ExecOp
	for _, data := range c.request.Definition.Def {
		var op pb.Op
		require.NoError(t, op.Unmarshal(data))
		if source := op.GetSource(); source != nil && strings.HasPrefix(source.Identifier, "local://") {
			require.Equal(t, "local://test-amd64", source.Identifier)
		}
		if exec := op.GetExec(); exec != nil {
			require.Equal(t, "linux", op.Platform.OS)
			require.Equal(t, "amd64", op.Platform.Architecture)
			execs = append(execs, exec)
		}
	}
	require.Len(t, execs, 1)
	exec := execs[0]
	require.Equal(t, []string{"/copa", WorkerArg}, exec.Meta.Args)
	require.Equal(t, pb.NetMode_NONE, exec.Network)
	require.NotContains(t, exec.Meta.Env, "TARGET_ONLY=ignored")
	require.Contains(t, strings.Join(exec.Meta.Env, "\n"), workerDeadlineEnv+"=")
	mounts := map[string]bool{}
	for _, mount := range exec.Mounts {
		mounts[mount.Dest] = mount.Readonly
	}
	require.Equal(t, map[string]bool{"/": true, "/target": true, "/tmp": false, "/out": false}, mounts)

	// Reject oversized worker output and walk the already-pinned reference.
	require.NoError(t, os.Truncate(result, 64<<20+1))
	require.NoError(t, os.WriteFile(filepath.Join(root, venvFile), []byte("version = 3.12.2"), 0o600))
	inv, err = Scan(ctx, c, &target, &specs.Platform{OS: "linux", Architecture: "arm64"}, workers, prepared)
	require.NoError(t, err)
	require.Len(t, inv.Components, 1)
	require.Equal(t, "3.12.2", inv.Components[0].Version)
}

type interruptedReference struct {
	directoryReference
	cancel context.CancelFunc
}

func (r interruptedReference) ReadFile(ctx context.Context, req gw.ReadRequest) ([]byte, error) {
	switch req.Filename {
	case "/short":
		return nil, nil
	case "/stop":
		r.cancel()
		return nil, ctx.Err()
	default:
		return r.directoryReference.ReadFile(ctx, req)
	}
}

func TestScanGatewayRetainsPartialResults(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{venvFile, "short", "stop"} {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte("version=3.11"), 0o600))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	inv := ScanGateway(ctx, interruptedReference{directoryReference{root: root, t: t}, cancel})
	require.Len(t, inv.Components, 1)
	require.Equal(t, "3.11", inv.Components[0].Version)
	require.Contains(t, inv.Gaps, "/short: "+io.ErrUnexpectedEOF.Error())
	require.Contains(t, inv.Gaps, "/: "+context.Canceled.Error())
}

func TestWorkerArchitecture(t *testing.T) {
	workers := Workers{map[string]workerFS{"amd64": {}, "arm64": {}}}
	for _, tc := range []struct {
		name      string
		platforms []specs.Platform
		want      string
	}{
		{"remote amd64", []specs.Platform{{OS: "linux", Architecture: "amd64"}}, "amd64"},
		{"prefer advertised arm64", []specs.Platform{{OS: "linux", Architecture: "arm64"}, {OS: "linux", Architecture: "amd64"}}, "arm64"},
		{"non-linux", []specs.Platform{{OS: "darwin", Architecture: "arm64"}}, ""},
		{"no compatible worker", []specs.Platform{{OS: "linux", Architecture: "s390x"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, workers.architecture([]gw.WorkerInfo{{Platforms: tc.platforms}}))
		})
	}
	require.Empty(t, Workers{}.architecture(nil))
}

func TestStaticWorkerMountUsesExecutableDigest(t *testing.T) {
	if runtime.GOOS != workerOS {
		t.Skip("only Linux uses /proc/self/exe")
	}
	w, ok := staticCLI().mounts[runtime.GOARCH]
	require.True(t, ok)
	r, err := w.Open("copa")
	require.NoError(t, err)
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, r)
	require.NoError(t, err)
	require.Equal(t, n, w.size)
	require.Equal(t, fmt.Sprintf("%s-%s-%x", workerMount, runtime.GOARCH, h.Sum(nil)), w.mount)
}

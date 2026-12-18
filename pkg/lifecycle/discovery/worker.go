package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"
	"github.com/tonistiigi/fsutil"
	fstypes "github.com/tonistiigi/fsutil/types"
)

const (
	WorkerArg         = "__copa-lifecycle-worker"
	workerMount       = "copa-lifecycle"
	workerResult      = "/inventory.json"
	workerDeadlineEnv = "COPA_LIFECYCLE_WORKER_DEADLINE"
)

// Worker runs only Copa, with the input mounted read-only at /target.
func Worker() error {
	return runWorker("/target", "/out"+workerResult)
}

func runWorker(root, result string) error {
	ctx := context.Background()
	if raw := os.Getenv(workerDeadlineEnv); raw != "" {
		deadline, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return err
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	inv, err := ScanRoot(ctx, root)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(result, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(inv), f.Close())
}

// workerFS exposes just the running executable, not its parent directory.
type workerFS struct{ info fs.FileInfo }

func (w workerFS) Walk(_ context.Context, _ string, fn fs.WalkDirFunc) error {
	return fn("copa", &fsutil.DirEntryInfo{Stat: &fstypes.Stat{Path: "copa", Mode: 0o555, Size: w.info.Size(), ModTime: w.info.ModTime().UnixNano()}}, nil)
}

func (workerFS) Open(name string) (io.ReadCloser, error) {
	if name != "copa" {
		return nil, fs.ErrNotExist
	}
	return os.Open("/proc/self/exe")
}

// The official Linux CLI is static. Other clients can still inspect the same
// input via the gateway, without fetching a public helper image.
func AttachWorker(opt *client.SolveOpt) bool {
	info, ok := debug.ReadBuildInfo()
	if !ok || runtime.GOOS != "linux" || info.Path != "github.com/project-copacetic/copacetic" {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "CGO_ENABLED" && setting.Value != "0" {
			return false
		}
	}
	stat, err := os.Stat("/proc/self/exe")
	if err != nil {
		return false
	}
	if opt.LocalMounts == nil {
		opt.LocalMounts = make(map[string]fsutil.FS)
	}
	opt.LocalMounts[workerMount] = workerFS{stat}
	return true
}

// Resolve materializes an immutable state without running anything in it.
func Resolve(ctx context.Context, c gw.Client, state *llb.State, platform *specs.Platform) (gw.Reference, error) {
	def, err := state.Marshal(ctx, llb.Platform(*platform))
	if err != nil {
		return nil, err
	}
	res, err := c.Solve(ctx, gw.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	if err != nil {
		return nil, err
	}
	return res.SingleRef()
}

func scanWorker(ctx context.Context, c gw.Client, target *llb.State, cutoff time.Time) (Inventory, error) {
	native := specs.Platform{OS: "linux", Architecture: runtime.GOARCH}
	tool := llb.Local(workerMount, llb.Platform(native)).Network(llb.NetModeNone)
	if !cutoff.IsZero() {
		tool = tool.AddEnv(workerDeadlineEnv, cutoff.UTC().Format(time.RFC3339Nano))
	}
	out := tool.Run(llb.Args([]string{"/copa", WorkerArg}), llb.ReadonlyRootFS(), llb.Platform(native),
		llb.AddMount("/target", *target, llb.Readonly), llb.AddMount("/tmp", llb.Scratch(), llb.Tmpfs()),
		llb.WithCustomName("[copa] Inventory input software")).AddMount("/out", llb.Scratch())
	ref, err := Resolve(ctx, c, &out, &native)
	if err != nil {
		return Inventory{}, err
	}
	st, err := ref.StatFile(ctx, gw.StatRequest{Path: workerResult})
	if err != nil {
		return Inventory{}, err
	}
	file := io.NewSectionReader(gatewayFile{ctx, ref, workerResult}, 0, st.Size)
	data, err := metadataBytes(ctx, file, 64<<20)
	if err != nil {
		return Inventory{}, err
	}
	var result Inventory
	err = json.Unmarshal(data, &result)
	return result, err
}

func Scan(ctx context.Context, c gw.Client, target *llb.State, platform *specs.Platform, worker bool, prepared gw.Reference) (Inventory, error) {
	// End either walk early enough to return and assess partial results.
	solveCtx := ctx
	cutoff, limited := ctx.Deadline()
	if limited {
		cutoff = cutoff.Add(-time.Until(cutoff) / 5)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, cutoff)
		defer cancel()
	}
	if worker {
		inv, err := scanWorker(solveCtx, c, target, cutoff)
		if err == nil {
			log.Debug("Read lifecycle inventory from BuildKit worker")
			return inv, nil
		}
		log.Debugf("Lifecycle worker unavailable, inspecting via gateway: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return Inventory{}, err
	}
	if prepared == nil {
		var err error
		prepared, err = Resolve(ctx, c, target, platform)
		if err != nil {
			return Inventory{}, err
		}
	}
	return ScanGateway(ctx, prepared), nil
}

package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/moby/buildkit/client/llb"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"
)

const (
	WorkerArg         = "__copa-lifecycle-worker"
	workerOS          = "linux"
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

func (w Workers) scanWorker(ctx context.Context, c gw.Client, target *llb.State, cutoff time.Time) (Inventory, error) {
	arch := w.architecture(c.BuildOpts().Workers)
	if arch == "" {
		return Inventory{}, errors.New("no compatible Linux lifecycle worker")
	}
	native := specs.Platform{OS: workerOS, Architecture: arch}
	tool := llb.Local(w.mounts[arch].mount, llb.Platform(native)).Network(llb.NetModeNone)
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

func Scan(ctx context.Context, c gw.Client, target *llb.State, platform *specs.Platform, workers Workers, prepared gw.Reference) (Inventory, error) {
	// End either walk early enough to return and assess partial results.
	solveCtx := ctx
	cutoff, limited := ctx.Deadline()
	if limited {
		cutoff = cutoff.Add(-time.Until(cutoff) / 5)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, cutoff)
		defer cancel()
	}
	if len(workers.mounts) > 0 {
		inv, err := workers.scanWorker(solveCtx, c, target, cutoff)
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

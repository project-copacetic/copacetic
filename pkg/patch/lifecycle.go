package patch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/lifecycle/discovery"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

type lifecycleTarget struct {
	platform     *types.PatchPlatform
	image        string
	updates      *unversioned.UpdateManifest
	result       *lifecycle.Result
	configDigest digest.Digest
	config       *buildkit.Config
	ref          gw.Reference
	nativeChisel bool
}

type lifecycleTargets []*lifecycleTarget

func (ts lifecycleTargets) each(fn func(*lifecycleTarget)) {
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Go(func() { fn(t) })
	}
	wg.Wait()
}

func (t *lifecycleTarget) needsInput() bool                { return !t.updates.Empty() }
func lifecycleTimeout(timeout time.Duration) time.Duration { return min(timeout/10, 30*time.Second) }

func (t *lifecycleTarget) hasReportOS() bool {
	return t.matchesReport() && t.updates.Metadata.OS.Type != "" && t.updates.Metadata.OS.Version != ""
}

func preflightPlatformLifecycle(ctx context.Context, opts *types.Options, platforms []types.PatchPlatform, inputs map[string]platformPatchInput) error {
	var targets lifecycleTargets
	for i := range platforms {
		p := &platforms[i]
		in := inputs[buildkit.PlatformKey(p.Platform)]
		if !p.ShouldPreserve {
			targets = append(targets, &lifecycleTarget{platform: p, image: in.image, updates: in.updates})
		}
	}
	if err := lifecyclePreflight(ctx, opts, nil, targets); err != nil {
		return err
	}
	// Targeted Chisel rejection belongs to its worker, not the image-wide gate.
	for _, t := range targets {
		if t.nativeChisel {
			key := buildkit.PlatformKey(t.platform.Platform)
			in := inputs[key]
			in.reportErr = errNativeChiselTargetedPatch
			inputs[key] = in
		}
	}
	return nil
}

// An empty-report-only run budgets even the builder connection. Otherwise
// required pulls use the patch deadline. All subsequent phases share one budget.
func lifecyclePreflight(parent context.Context, opts *types.Options, bk buildkitBuildClient, targets lifecycleTargets) error {
	run := opts.Lifecycle
	if run == nil || len(targets) == 0 {
		return nil
	}
	var eligible lifecycleTargets
	for _, t := range targets {
		t.result = lifecycle.NewResult(sourceDisplayName(opts), buildkit.FormatPlatform(t.platform.Platform))
		switch {
		case run.Disabled():
			t.result.Inspection = lifecycle.Disabled
		case !isSupportedPatchPlatform(&t.platform.Platform):
			t.result.Gap(fmt.Errorf("unsupported patch platform %s", t.result.Platform))
		default:
			eligible = append(eligible, t)
			continue
		}
		run.Record(t.result)
	}
	if len(eligible) == 0 {
		return nil
	}
	targets = eligible
	fallback, cancel := context.WithTimeout(parent, lifecycleTimeout(opts.Timeout))
	defer cancel()
	deadline, _ := fallback.Deadline()
	ctx := parent
	if !slices.ContainsFunc(targets, (*lifecycleTarget).needsInput) {
		ctx = fallback
	}
	if unavailable := targets.inspect(ctx, bk, opts, deadline); unavailable != nil {
		targets.each(func(t *lifecycleTarget) {
			if t.config == nil && len(t.result.Components) == 0 {
				t.result.Gap(unavailable)
				t.reportOnly(fallback, opts)
			}
		})
	}
	var policy error
	for _, t := range targets {
		r := t.result
		run.Record(r)
		if opts.ExitOnEOL && r.OSStatus() == lifecycle.EOL {
			os := r.Components[0]
			policy = errors.Join(policy, fmt.Errorf("%w: %s %s (%s)", types.ErrLifecyclePolicy, os.Name, os.Version, r.Platform))
		}
	}
	// A deadline on a sibling must not turn a confirmed rejection into
	// an ordinary timeout that bulk or chart mode can ignore.
	return errors.Join(policy, parent.Err())
}

func (ts lifecycleTargets) inspect(ctx context.Context, bk buildkitBuildClient, opts *types.Options, deadline time.Time) error {
	// A local layout can verify a report even if BuildKit never reaches the
	// gateway callback. Reserve time for that fallback, not a second budget.
	var startup *time.Timer
	if opts.ExitOnEOL && opts.OCISource != nil {
		for _, t := range ts {
			if t.updates != nil && t.updates.ImageID != "" {
				t.configDigest, _ = opts.OCISource.PlatformConfigDigest(ctx, &t.platform.Platform)
			}
		}
	}
	if opts.ExitOnEOL && slices.ContainsFunc(ts, (*lifecycleTarget).hasReportOS) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		startup = time.AfterFunc(time.Until(deadline)/2, cancel)
		defer startup.Stop()
	}
	if bk == nil {
		client, err := bkNewClient(ctx, buildkit.Opts{Addr: opts.BkAddr, CACertPath: opts.BkCACertPath, CertPath: opts.BkCertPath, KeyPath: opts.BkKeyPath})
		if err != nil {
			return err
		}
		defer client.Close()
		bk = client
	}
	var images []string
	for _, t := range ts {
		images = append(images, t.image)
	}
	solve, err := preflightSolve(ctx, opts, images)
	if err != nil {
		return err
	}
	workers := discovery.AttachWorkers(&solve)
	_, err = bk.Build(ctx, solve, copaProduct, func(ctx context.Context, c gw.Client) (*gw.Result, error) {
		if startup != nil && !startup.Stop() {
			return nil, context.DeadlineExceeded
		}
		ts.each(func(t *lifecycleTarget) {
			if t.needsInput() {
				t.resolve(ctx, c, opts)
			}
		})
		checks, cancel := context.WithTimeout(ctx, lifecycleTimeout(opts.Timeout))
		defer cancel()
		// Every OS gets a chance to answer before the first recursive walk.
		ts.each(func(t *lifecycleTarget) { t.resolveOS(checks, c, opts) })
		ts.each(func(t *lifecycleTarget) { t.scan(checks, c, opts.Lifecycle, workers) })
		return gw.NewResult(), nil
	}, nil)
	return err
}

func (t *lifecycleTarget) scan(ctx context.Context, c gw.Client, run *lifecycle.Run, workers discovery.Workers) {
	if t.config == nil || t.nativeChisel {
		return
	}
	inv, err := discovery.Scan(ctx, c, &t.config.ImageState, &t.platform.Platform, workers, t.ref)
	t.result.Gap(err)
	if err == nil {
		t.result.Inspection = lifecycle.Complete
	}
	t.result.Gaps = append(t.result.Gaps, inv.Gaps...)
	t.result.Assess(ctx, run, t.withReportInventory(inv.Components))
}

func suppliedConfig(ctx context.Context, c gw.Client, t *lifecycleTarget, opts *types.Options) (*buildkit.Config, error) {
	p := &t.platform.Platform
	source := opts.OCISource
	if source == nil {
		return buildkit.ReadSuppliedImage(ctx, c, t.image, p)
	}
	data, err := source.ResolveImageConfig(ctx, c, p)
	if err != nil {
		return nil, err
	}
	if desc, e := source.PlatformDescriptor(ctx, p); e == nil {
		t.result.Digest = desc.Digest.String()
	}
	state, err := source.State(ctx, p, data)
	return &buildkit.Config{Client: c, Platform: p, ConfigData: data, ImageState: state}, err
}

// Inspect the supplied child, never a prior patch's recorded base. The original
// config bytes (before adding labels) identify the optional scanner inventory.
func (t *lifecycleTarget) resolve(ctx context.Context, c gw.Client, opts *types.Options) {
	p := &t.platform.Platform
	cfg, err := suppliedConfig(ctx, c, t, opts)
	if err != nil {
		t.result.Gap(err)
		return
	}
	if opts.OCISource == nil {
		_, actual, _ := strings.Cut(cfg.SuppliedImage, "@")
		if _, selected, pinned := strings.Cut(t.image, "@"); pinned && selected != actual {
			t.result.Gap(errors.New("resolved image digest differs from selected input"))
			return
		}
		t.result.Digest = actual
	}
	t.config, t.configDigest = cfg, digest.FromBytes(cfg.ConfigData)
	if t.needsInput() {
		t.ref, _ = discovery.Resolve(ctx, c, &cfg.ImageState, p)
	}
}

func (t *lifecycleTarget) resolveOS(ctx context.Context, c gw.Client, opts *types.Options) {
	read := ctx
	// Layout identity is available locally. Registry identity must first be
	// resolved through the builder; a tag alone cannot verify the report.
	if !t.needsInput() && opts.OCISource == nil {
		t.resolve(ctx, c, opts)
	}
	if opts.ExitOnEOL && t.hasReportOS() {
		deadline, _ := ctx.Deadline()
		var cancel context.CancelFunc
		read, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	if !t.needsInput() && opts.OCISource != nil {
		t.resolve(read, c, opts)
	}
	if t.config == nil {
		t.reportOnly(ctx, opts)
		return
	}
	if !t.needsInput() {
		// Only positive evidence rejects a targeted patch. Do not retry an
		// inconclusive check outside the shared image budget.
		t.nativeChisel, _ = hasNativeChiselManifest(read, c, t.config, &t.platform.Platform)
	}
	// --chisel-release selects patch inputs, not the installed OS.
	data, exists, err := common.TryExtractOSReleaseFromState(read, c, &t.config.ImageState)
	var os *common.OSInfo
	if err == nil && exists {
		os, err = common.GetOSInfo(read, data)
	}
	t.result.Gap(err)
	t.assessOS(ctx, opts.Lifecycle, os, "/etc/os-release")
}

func (t *lifecycleTarget) assessOS(ctx context.Context, run *lifecycle.Run, os *common.OSInfo, evidence string) {
	if os == nil || os.Version == "" {
		if !t.matchesReport() {
			return
		}
		report := t.updates.Metadata.OS
		os = &common.OSInfo{Type: report.Type, Version: report.Version}
		evidence = "scan report OS metadata"
	}
	name := strings.ToLower(strings.TrimSpace(os.Type))
	if name != "rhel" {
		name = utils.CanonicalOSType(name)
	}
	if name == "" || os.Version == "" {
		return
	}
	component := lifecycle.Component{Type: lifecycle.OS, Name: name, Version: os.Version, Evidence: evidence}
	if evidence == "/etc/os-release" {
		component.Paths = []string{evidence}
	}
	t.result.Assess(ctx, run, []lifecycle.Component{component})
}

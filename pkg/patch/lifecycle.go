package patch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/distribution/reference"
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

const inspectionComplete = "complete"

type lifecycleTarget struct {
	platform      *types.PatchPlatform
	image         string
	updates       *unversioned.UpdateManifest
	result        *lifecycle.Result
	config        *buildkit.Config
	configDigest  digest.Digest
	ref           gw.Reference
	chiselChecked bool
	native        bool
}

func (t *lifecycleTarget) needsInput() bool {
	return t.updates == nil || len(t.updates.OSUpdates) > 0 || len(t.updates.LangUpdates) > 0
}

func lifecycleTimeout(timeout time.Duration) time.Duration {
	return min(timeout/10, 30*time.Second)
}

func preflightPlatformLifecycle(ctx context.Context, opts *types.Options, platforms []types.PatchPlatform, inputs map[string]platformPatchInput) error {
	if opts.Lifecycle == nil {
		return nil
	}
	var targets []*lifecycleTarget
	for i := range platforms {
		p := &platforms[i]
		if p.ShouldPreserve {
			continue
		}
		input := inputs[buildkit.PlatformKey(p.Platform)]
		targets = append(targets, &lifecycleTarget{platform: p, image: input.image, updates: input.updates})
	}
	if len(targets) == 0 {
		return nil
	}
	if err := lifecyclePreflight(ctx, opts, nil, targets, nil); err != nil {
		return err
	}
	// Native Chisel rejects a targeted report on that platform only. Feed
	// the result through the same worker error path as other report errors.
	for _, t := range targets {
		if t.native {
			key := buildkit.PlatformKey(t.platform.Platform)
			input := inputs[key]
			input.reportErr = errNativeChiselTargetedPatch
			inputs[key] = input
		}
	}
	return nil
}

// A single preflight, with no exporters, precedes every platform worker. The
// caller has already selected immutable children and validated patch origins.
// Empty reports can still provide OS metadata when the gateway is unavailable.
func lifecyclePreflight(parent context.Context, opts *types.Options, bk buildkitBuildClient, targets []*lifecycleTarget, unavailable error) error {
	run := opts.Lifecycle
	if run == nil {
		return nil
	}

	for _, t := range targets {
		t.result = lifecycle.NewResult(sourceDisplayName(opts), buildkit.FormatPlatform(t.platform.Platform))
		if run.Providers.Disabled() {
			t.result.Inspection = "disabled"
			run.Record(t.result)
		}
	}
	if run.Providers.Disabled() {
		return nil
	}
	// Preparing layers required by patching is not lifecycle work. Keep
	// empty-report-only jobs bounded even when the builder is unavailable.
	prepare := slices.ContainsFunc(targets, (*lifecycleTarget).needsInput)
	deadline := sync.OnceValue(func() time.Time { return time.Now().Add(lifecycleTimeout(opts.Timeout)) })
	ctx := parent
	if !prepare {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(parent, deadline())
		defer cancel()
	}
	if bk == nil && unavailable == nil {
		client, err := bkNewClient(ctx, buildkit.Opts{Addr: opts.BkAddr, CACertPath: opts.BkCACertPath, CertPath: opts.BkCertPath, KeyPath: opts.BkKeyPath})
		if err != nil {
			unavailable = err
		} else {
			defer client.Close()
			bk = client
		}
	}
	if unavailable == nil {
		unavailable = inspectLifecycle(ctx, bk, opts, targets, deadline)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline())
	defer cancel()
	var pending sync.WaitGroup
	for _, t := range targets {
		if t.config != nil || unavailable == nil || len(t.result.Components) > 0 {
			continue
		}
		t.result.Gaps = append(t.result.Gaps, fmt.Sprintf("BuildKit inspection unavailable: %v", unavailable))
		pending.Go(func() { t.checkReportOnly(ctx, opts) })
	}
	pending.Wait()
	var policyErr error
	for _, t := range targets {
		r := t.result
		if ctx.Err() != nil && r.Inspection != inspectionComplete {
			r.Gaps = append(r.Gaps, "Lifecycle inspection interrupted: "+ctx.Err().Error())
		}
		run.Record(r)
		if opts.ExitOnEOL && r.OSStatus() == lifecycle.EOL {
			os := r.Components[0]
			policyErr = errors.Join(policyErr, fmt.Errorf("%w: %s %s (%s)", types.ErrLifecyclePolicy, os.Name, os.Version, r.Platform))
		}
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	return policyErr
}

// A layout can independently verify a report even when BuildKit is unavailable.
func (t *lifecycleTarget) checkReportOnly(ctx context.Context, opts *types.Options) {
	if t.updates == nil {
		return
	}
	if opts.OCISource != nil {
		id, err := opts.OCISource.PlatformConfigDigest(ctx, &t.platform.Platform)
		if err == nil {
			t.configDigest = id
		}
	}
	t.assessOS(ctx, opts.Lifecycle, nil, "")
	t.result.Assess(ctx, opts.Lifecycle.Providers, t.withReportInventory(nil))
}

func inspectLifecycle(ctx context.Context, bk buildkitBuildClient, opts *types.Options, targets []*lifecycleTarget, deadline func() time.Time) error {
	solve := authenticatedSolveOpt()
	worker := discovery.AttachWorker(&solve)
	var err error
	solve.SourcePolicy, err = readSourcePolicy()
	if err != nil {
		return err
	}
	if err := validateSourcePolicy(solve.SourcePolicy); err != nil {
		return err
	}
	if opts.OCISource != nil {
		opts.OCISource.AddToSolveOpt(&solve)
	} else {
		images := make([]string, 0, len(targets))
		for _, t := range targets {
			images = append(images, t.image)
		}
		solve.SourcePolicy, err = authorizePinnedInput(ctx, solve.SourcePolicy, opts.Image, images...)
		if err != nil {
			return err
		}
	}
	_, err = bk.Build(ctx, solve, copaProduct, func(ctx context.Context, c gw.Client) (*gw.Result, error) {
		var wg sync.WaitGroup
		for _, t := range targets {
			if t.needsInput() {
				wg.Go(func() {
					t.resolveInput(ctx, c, opts)
					if t.config != nil {
						// Materialize the immutable input, without inspecting it or
						// starting package managers. Reuse it on the gateway path.
						ref, err := discovery.Resolve(ctx, c, currentSuppliedImageState(t.config), &t.platform.Platform)
						if err == nil {
							t.ref = ref
						}
					}
				})
			}
		}
		wg.Wait()
		checks, cancel := context.WithDeadline(ctx, deadline())
		defer cancel()
		// Check all operating systems before recursive walks or package lookups.
		for _, t := range targets {
			wg.Go(func() {
				if !t.needsInput() {
					t.resolveInput(checks, c, opts)
				}
				if t.config != nil {
					t.resolveOS(checks, c, opts)
				} else {
					t.checkReportOnly(checks, opts)
				}
			})
		}
		wg.Wait()
		for _, t := range targets {
			if t.config == nil || t.native {
				continue
			}
			wg.Go(func() {
				inv, err := discovery.Scan(checks, c, currentSuppliedImageState(t.config), &t.platform.Platform, worker, t.ref)
				if err != nil {
					t.result.Gaps = append(t.result.Gaps, "Filesystem inspection unavailable: "+err.Error())
				} else {
					t.result.Inspection = inspectionComplete
					t.result.Gaps = append(t.result.Gaps, inv.Gaps...)
				}
				components := t.withReportInventory(inv.Components)
				if t.result.Inspection == inspectionComplete && len(t.result.Gaps) > 0 {
					t.result.Inspection = "partial"
				}
				t.result.Assess(checks, opts.Lifecycle.Providers, components)
			})
		}
		wg.Wait()
		return gw.NewResult(), nil
	}, nil)
	return err
}

func (t *lifecycleTarget) resolveInput(ctx context.Context, c gw.Client, opts *types.Options) {
	p := &t.platform.Platform
	r := t.result
	var err error
	// Read the supplied state directly, not the recorded base of a re-patch.
	// Keep the raw config for comparison with the scanner's image ID.
	if source := opts.OCISource; source != nil {
		cfg := &buildkit.Config{Platform: p, Client: c}
		cfg.ConfigData, err = source.ResolveImageConfig(ctx, c, p)
		if err == nil {
			cfg.ImageState, err = source.State(ctx, p, cfg.ConfigData)
		}
		if err == nil {
			t.config = cfg
			if desc, e := source.PlatformDescriptor(ctx, p); e == nil {
				r.Digest = desc.Digest.String()
			}
		}
	} else {
		t.config, err = buildkit.ReadSuppliedImage(ctx, c, t.image, p)
		if err == nil {
			_, dgst, _ := strings.Cut(t.config.SuppliedImage, "@")
			if pinned, e := reference.ParseNormalizedNamed(t.image); e == nil {
				if selected, ok := pinned.(reference.Digested); ok && selected.Digest().String() != dgst {
					err = fmt.Errorf("resolved image digest differs from selected input")
					t.config = nil
				}
			}
			if err == nil {
				r.Digest = dgst
			}
		}
	}
	if err != nil {
		r.Gaps = append(r.Gaps, "Cannot resolve input filesystem: "+err.Error())
		return
	}
	t.configDigest = digest.FromBytes(t.config.ConfigData)
}

func (t *lifecycleTarget) resolveOS(ctx context.Context, c gw.Client, opts *types.Options) {
	readCtx := ctx
	if !t.needsInput() {
		// An empty report doesn't otherwise need the layers. On a cold
		// builder reserve time to check its verified OS if the reads stall.
		if deadline, ok := ctx.Deadline(); ok && opts.ExitOnEOL && t.matchesReport() && t.updates.Metadata.OS.Type != "" && t.updates.Metadata.OS.Version != "" {
			var cancel context.CancelFunc
			readCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
			defer cancel()
		}
		var err error
		t.native, err = hasNativeChiselManifest(readCtx, c, t.config, &t.platform.Platform)
		t.chiselChecked = err == nil
	}
	if t.updates == nil && opts.ChiselRelease != "" {
		name, version, explicit, err := explicitNativeChiselOS(ctx, c, t.config, opts.ChiselRelease)
		if err == nil && explicit && version != "" {
			t.assessOS(ctx, opts.Lifecycle, &common.OSInfo{Type: name, Version: version}, "Chisel release")
			return
		}
	}
	data, exists, err := common.TryExtractOSReleaseFromState(readCtx, c, currentSuppliedImageState(t.config))
	var os *common.OSInfo
	if err == nil && exists {
		os, err = common.GetOSInfo(readCtx, data)
	}
	if err != nil {
		t.result.Gaps = append(t.result.Gaps, "Cannot inspect OS metadata: "+err.Error())
	}
	t.assessOS(ctx, opts.Lifecycle, os, "/etc/os-release")
}

func (t *lifecycleTarget) assessOS(ctx context.Context, run *lifecycle.Run, os *common.OSInfo, evidence string) {
	if os == nil || os.Version == "" {
		if !t.matchesReport() {
			return
		}
		reportOS := t.updates.Metadata.OS
		os = &common.OSInfo{Type: reportOS.Type, Version: reportOS.Version}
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
	t.result.Assess(ctx, run.Providers, []lifecycle.Component{component})
}

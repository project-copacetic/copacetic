package patch

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	policytypes "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

type lifecycleTarget struct {
	platform         *types.PatchPlatform
	image            string
	localRoot, child digest.Digest
	registryChild    *ispec.Descriptor
	updates          *unversioned.UpdateManifest
	result           *lifecycle.Result
	unavailable      error
	policy           error
	checked          bool
	verifiedReport   bool
	config           *buildkit.Config
	nativeChisel     bool
}

type lifecycleTargets []*lifecycleTarget

func (ts lifecycleTargets) each(fn func(*lifecycleTarget)) {
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Go(func() { fn(t) })
	}
	wg.Wait()
}

func (t *lifecycleTarget) needsInput() bool { return !t.updates.Empty() }

func lifecycleEndpoint(opts *types.Options) string {
	return cmp.Or(opts.EOLAPIBaseURL, utils.GetEOLAPIBaseURL())
}

func lifecycleTimeout(timeout time.Duration) time.Duration { return min(timeout/10, 30*time.Second) }

const unknownPlatform = "unknown"

// Never assign a report's platform or inventory to an unresolved registry
// image. Only include a digest if the registry already identified the child.
func recordRegistryGap(run *lifecycle.Run, image string, child digest.Digest) {
	if run == nil {
		return
	}
	r := lifecycle.NewResult(image, unknownPlatform)
	r.Digest = child.String()
	r.Gaps = append(r.Gaps, "Registry discovery failed; the image platform and scanner inventory could not be verified.")
	run.Record(r)
}

// CheckReusedImageOS applies the OS gate to an existing bulk target. Never
// run a patch or reparse a report that could have changed since skip selection.
func CheckReusedImageOS(ctx context.Context, opts *types.Options, clean *unversioned.UpdateManifest) error {
	if !opts.ExitOnEOL && !opts.InventoryEnabled() {
		return nil
	}
	deadline := time.Now().Add(lifecycleTimeout(opts.Timeout))
	if !clean.Empty() {
		return errors.New("expected a clean report for image reuse")
	}
	if opts.Lifecycle == nil {
		if err := lifecycle.ValidateEndpoint(lifecycleEndpoint(opts)); err != nil {
			return err
		}
	}
	if err := report.ValidatePlatformOS(clean, LINUX); err != nil {
		return err
	}
	policy, err := readImagePolicy(llb.ResolveModeForcePull)
	if err != nil {
		return fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	image, err := policy.imageReference(ctx, opts.Image)
	if err != nil {
		return fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	// A reuse mapping still names the original tag. Never authorize that
	// mapping by inspecting a policy-selected replacement instead.
	if image != opts.Image {
		return types.ErrImageReuseConversion
	}
	requested := make(map[string]bool, len(opts.Platforms))
	for _, selector := range opts.Platforms {
		p, err := resolveSingleReportPlatformWithUpdates([]string{selector}, clean)
		if err != nil {
			return err
		}
		requested[platforms.Format(p.Platform)] = true
	}
	// The output tag names a registry object, not the client's local cache.
	// Capture it once, then give both BuildKit and the fallback immutable children.
	ref, err := name.ParseReference(image)
	if err != nil {
		return err
	}
	lookup, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
	defer cancel()
	manifests, err := registryOutputManifests(lookup, ref)
	if err != nil {
		log.Warnf("Could not verify OS support for registry output %s: %v", image, err)
		recordRegistryGap(opts.Lifecycle, image, "")
		return ctx.Err()
	}
	var targets lifecycleTargets
	for i := range manifests {
		desc := &manifests[i]
		if !v1types.MediaType(desc.MediaType).IsImage() || (desc.ArtifactType != "" && !v1types.MediaType(desc.ArtifactType).IsConfig()) {
			continue
		}
		if err := desc.Digest.Validate(); err != nil {
			return fmt.Errorf("invalid registry child digest: %w", err)
		}
		child := ref.Context().Digest(desc.Digest.String()).Name()
		if desc.Platform == nil {
			desc.Platform, err = registryChildPlatform(lookup, child, desc)
			if err != nil {
				log.Warnf("OS support unknown for %s: cannot identify registry platform: %v", child, err)
				recordRegistryGap(opts.Lifecycle, image, desc.Digest)
				continue
			}
		}
		// Don't let normalization fill an absent OS from the host. An explicit
		// unknown/unknown entry is a non-image placeholder, not a patch target.
		if !knownLifecyclePlatform(desc.Platform) {
			if desc.Platform.OS != unknownPlatform || desc.Platform.Architecture != unknownPlatform {
				recordRegistryGap(opts.Lifecycle, image, desc.Digest)
			}
			continue
		}
		p := platforms.Normalize(*desc.Platform)
		if !includeLifecyclePlatform(opts, &p, len(requested) == 0 || requested[platforms.Format(p)]) {
			continue
		}
		targets = append(targets, &lifecycleTarget{
			platform: &types.PatchPlatform{Platform: p}, image: child, registryChild: desc, updates: clean,
		})
	}
	if len(targets) == 0 {
		log.Warnf("No selected supported platforms in registry output %s; OS support is unknown", image)
	}
	return targets.preflight(ctx, opts, nil, deadline, policy)
}

func knownLifecyclePlatform(p *ispec.Platform) bool {
	return p.OS != "" && p.OS != unknownPlatform && p.Architecture != "" && p.Architecture != unknownPlatform
}

// Supported siblings outside the selection are out of scope. Keep known
// unsupported platforms only so preflight can record a gap without a solve.
func includeLifecyclePlatform(opts *types.Options, p *ispec.Platform, selected bool) bool {
	if isSupportedPatchPlatform(p) {
		return selected
	}
	return opts.InventoryEnabled() && knownLifecyclePlatform(p)
}

func preflightPlatformLifecycle(ctx context.Context, opts *types.Options, platforms []types.PatchPlatform, inputs map[string]platformPatchInput) error {
	if !opts.ExitOnEOL && opts.Lifecycle == nil {
		return nil
	}
	var targets lifecycleTargets
	for i := range platforms {
		p := &platforms[i]
		if includeLifecyclePlatform(opts, &p.Platform, !p.ShouldPreserve) {
			in := inputs[buildkit.PlatformKey(p.Platform)]
			targets = append(targets, &lifecycleTarget{platform: p, image: in.image, updates: in.updates, localRoot: in.localRoot, child: in.digest})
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
// required pulls use the patch deadline. Checks overlap; none may outlive the patch.
func lifecyclePreflight(parent context.Context, opts *types.Options, bk buildkitBuildClient, targets lifecycleTargets) error {
	if !opts.ExitOnEOL && opts.Lifecycle == nil {
		return nil
	}
	deadline := time.Now().Add(lifecycleTimeout(opts.Timeout))
	policy, err := readImagePolicy(llb.ResolveModePreferLocal)
	if err != nil {
		return err
	}
	return targets.preflight(parent, opts, bk, deadline, policy)
}

func (targets lifecycleTargets) preflight(parent context.Context, opts *types.Options, bk buildkitBuildClient, deadline time.Time, input imagePolicy) error {
	targets = slices.DeleteFunc(slices.Clone(targets), func(t *lifecycleTarget) bool {
		unsupported := !isSupportedPatchPlatform(&t.platform.Platform)
		if opts.Lifecycle != nil {
			t.result = lifecycle.NewResult(sourceDisplayName(opts), buildkit.FormatPlatform(t.platform.Platform))
			if opts.Lifecycle.Disabled() {
				t.result.Inspection = lifecycle.Disabled
				opts.Lifecycle.Record(t.result)
				return true
			}
			if t.registryChild != nil {
				t.result.Digest = t.registryChild.Digest.String()
			}
			if unsupported {
				t.result.Gap(fmt.Errorf("unsupported patch platform %s", t.result.Platform))
				opts.Lifecycle.Record(t.result)
			}
		}
		return unsupported
	})
	if len(targets) == 0 {
		return nil
	}
	ctx := parent
	if !slices.ContainsFunc(targets, (*lifecycleTarget).needsInput) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(parent, deadline)
		defer cancel()
	}
	// Authorize the exact inputs before connecting. A policy failure must
	// not be downgraded to an unavailable builder or a report-only check.
	images := make([]string, 0, len(targets))
	for _, t := range targets {
		images = append(images, t.image)
	}
	solve, err := input.preflightSolve(ctx, opts, images)
	if err != nil {
		return fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	for _, t := range targets {
		if solve.SourcePolicy == nil || opts.OCISource != nil {
			continue
		}
		if err := t.validateSource(ctx, solve.SourcePolicy, t.image); err != nil {
			return err
		}
	}
	if err := targets.inspect(ctx, bk, opts, &solve); err != nil {
		if errors.Is(err, errOriginIntegrity) {
			return err
		}
		log.Warnf("Could not inspect image OS: %v", err)
		fallback, cancel := context.WithTimeout(ctx, lifecycleTimeout(opts.Timeout))
		defer cancel()
		targets.each(func(t *lifecycleTarget) {
			if !t.checked {
				if t.result != nil {
					t.result.Gaps = append(t.result.Gaps, "BuildKit could not inspect the input image.")
				}
				t.reportOnly(fallback, opts, solve.SourcePolicy)
			}
		})
	}
	var policy error
	for _, t := range targets {
		if t.result != nil {
			if t.policy != nil && !errors.Is(t.policy, types.ErrLifecyclePolicy) {
				t.result.Gap(t.policy)
			}
			opts.Lifecycle.Record(t.result)
		}
		policy = errors.Join(policy, t.policy)
	}
	// A deadline on a sibling must not turn a confirmed rejection into
	// an ordinary timeout that bulk or chart mode can ignore.
	return errors.Join(policy, parent.Err())
}

func (ts lifecycleTargets) inspect(ctx context.Context, bk buildkitBuildClient, opts *types.Options, solve *client.SolveOpt) error {
	if len(ts) == 1 && ts[0].unavailable != nil {
		return ts[0].unavailable
	}
	// Empty reports share a short budget. If any child actually needs its
	// layers, allow cold startup until the patch deadline, reserving only
	// the last half-check for verified reports if BuildKit is unavailable.
	var startup *time.Timer
	if deadline, ok := ctx.Deadline(); ok && slices.ContainsFunc(ts, (*lifecycleTarget).canVerifyReport) {
		remaining := time.Until(deadline)
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		startup = time.AfterFunc(remaining-min(remaining, lifecycleTimeout(opts.Timeout))/2, cancel)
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
	// Only a standalone clean report can still name a tag. Its context
	// already bounds connection, tag resolution and inspection together.
	if len(ts) == 1 && !ts[0].needsInput() && opts.OCISource == nil && solve.SourcePolicy != nil {
		if err := ts[0].pinPolicyInput(ctx, bk, solve); err != nil {
			return err
		}
	}
	_, err := bk.Build(ctx, *solve, copaProduct, func(ctx context.Context, c gw.Client) (*gw.Result, error) {
		if startup != nil && !startup.Stop() {
			return nil, context.DeadlineExceeded
		}
		ts.each(func(t *lifecycleTarget) {
			if t.needsInput() {
				pull, release := t.reserveReportTime(ctx, opts)
				t.resolve(pull, c, opts, solve.SourcePolicy)
				release()
			}
			// Start as soon as this child is ready. A stalled sibling must
			// not consume the time reserved for a verified report.
			checks, cancel := context.WithTimeout(ctx, lifecycleTimeout(opts.Timeout))
			defer cancel()
			t.resolveOS(checks, c, opts, solve.SourcePolicy)
		})
		return gw.NewResult(), nil
	}, nil)
	return err
}

// A clean single-platform report skips patch source capture. Resolve its tag
// on the same builder before submitting the filesystem solve: the policy must
// authorize the digest-only reference that BuildKit will actually read.
func (t *lifecycleTarget) pinPolicyInput(ctx context.Context, bk buildkitBuildClient, solve *client.SolveOpt) error {
	ref, err := reference.ParseNormalizedNamed(t.image)
	if err != nil {
		return err
	}
	ref = reference.TagNameOnly(ref)
	if _, tagged := ref.(reference.Tagged); !tagged {
		return nil
	}
	var id digest.Digest
	if pinned, ok := ref.(reference.Digested); ok {
		id = pinned.Digest()
	} else {
		var resolved string
		var data []byte
		_, err := bk.Build(ctx, *solve, copaProduct, func(ctx context.Context, c gw.Client) (*gw.Result, error) {
			var err error
			resolved, id, data, err = sourceresolver.NewImageMetaResolver(c).ResolveImageConfig(ctx, ref.String(), sourceresolver.Opt{
				ImageOpt: &sourceresolver.ResolveImageOpt{Platform: &t.platform.Platform, ResolveMode: t.resolveMode().String()},
			})
			return gw.NewResult(), err
		}, nil)
		if err != nil {
			return err
		}
		if resolved != ref.String() {
			return fmt.Errorf("%w: expected %s, got %s", errOriginIntegrity, t.image, resolved)
		}
		if err := id.Validate(); err != nil {
			return err
		}
		t.verifiedReport = t.matchesReport(data)
	}
	solve.SourcePolicy, err = t.authorizeChild(ctx, solve.SourcePolicy, ref.Name()+"@"+id.String())
	return err
}

// Apply the same source policy whether BuildKit or the registry selected the child.
func (t *lifecycleTarget) authorizeChild(ctx context.Context, policy *policytypes.Policy, pinned string) (*policytypes.Policy, error) {
	policy, err := authorizePinnedInput(ctx, policy, t.image, pinned)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	t.image = pinned
	return policy, t.validateSource(ctx, policy, pinned)
}

func (t *lifecycleTarget) canVerifyReport() bool {
	if t.updates == nil || (len(t.updates.Packages) == 0 && (t.updates.Metadata.OS.Type == "" || t.updates.Metadata.OS.Version == "")) {
		return false
	}
	cfg := t.updates.Metadata.Config
	return digest.Digest(t.updates.ImageID).Validate() == nil &&
		t.matchesPlatform(&ispec.Platform{OS: strings.TrimSpace(cfg.OS), Architecture: strings.TrimSpace(cfg.Arch), Variant: strings.TrimSpace(cfg.Variant)})
}

// A required pull or connection can use the patch deadline, except for
// the final slice needed to verify report evidence if that operation stalls.
func (t *lifecycleTarget) reserveReportTime(ctx context.Context, opts *types.Options) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || !opts.ExitOnEOL || !t.canVerifyReport() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline.Add(-min(time.Until(deadline), lifecycleTimeout(opts.Timeout))/2))
}

func (t *lifecycleTarget) reportOnly(ctx context.Context, opts *types.Options, policy *policytypes.Policy) {
	if !t.verifiedReport && t.canVerifyReport() {
		switch {
		case opts.OCISource != nil:
			// Layout selection already verified the config against its platform.
			id, err := opts.OCISource.PlatformConfigDigest(ctx, &t.platform.Platform)
			t.verifiedReport = err == nil && id.String() == t.updates.ImageID
		case t.registryChild != nil:
			t.verifyRegistryChild(ctx, t.image, t.registryChild)
		case t.localRoot == "":
			t.verifyRegistryReport(ctx, opts.Image, policy)
			if t.policy != nil {
				t.checked = true
				return
			}
		}
	}
	t.assessOS(ctx, opts, common.OSRelease{})
}

// A builder outage need not hide an EOL decision for a registry
// report. Never substitute a remote image for a daemon-local input.
func (t *lifecycleTarget) verifyRegistryReport(ctx context.Context, image string, policy *policytypes.Policy) {
	var source *buildkit.ImageSource
	var err error
	if index, top, complete, found, inspectErr := localSourceIndex(ctx, image); found {
		// Only a confirmed classic store lacks an authoritative manifest.
		// An older API can omit descriptors even for a containerd store.
		if inspectErr != nil || index != nil || top != nil || !complete {
			return
		}
		if keeps, storeErr := localStoreKeepsManifests(ctx); storeErr != nil || keeps {
			return
		}
		ref, parseErr := name.ParseReference(t.image)
		if parseErr != nil {
			return
		}
		source, err = buildkit.ResolveRegistryImageSource(ctx, ref)
	} else {
		source, err = resolveImageSource(ctx, t.image)
	}
	if err != nil || !source.Registry {
		return
	}
	if _, pinned, ok := strings.Cut(t.image, "@"); ok && pinned != source.Descriptor.Digest.String() {
		return
	}
	child, err := platformSourceReference(source, &t.platform.Platform)
	if err != nil {
		return
	}
	desc, err := sourcePlatformDescriptor(source, &t.platform.Platform)
	if err != nil {
		return
	}
	if _, err := t.authorizeChild(ctx, policy, child); err != nil {
		t.policy = err
		return
	}
	t.verifyRegistryChild(ctx, child, desc)
}

func (t *lifecycleTarget) verifyRegistryChild(ctx context.Context, child string, desc *ispec.Descriptor) {
	manifest, fetched, err := readCapturedManifest(ctx, child, desc)
	if err != nil || manifest.Config.Digest.String() != t.updates.ImageID {
		return
	}
	data, err := registryImageConfig(fetched, &manifest.Config)
	t.verifiedReport = err == nil && t.matchesReport(data)
	if t.result != nil && t.verifiedReport {
		t.result.Digest = desc.Digest.String()
	}
}

func (t *lifecycleTarget) matchesPlatform(p *ispec.Platform) bool {
	// Normalize defaults an empty OS to the host's OS. Missing metadata
	// must never be treated as independent evidence for a report.
	if p.OS == "" || p.Architecture == "" {
		return false
	}
	got, want := platforms.Normalize(*p), platforms.Normalize(t.platform.Platform)
	return got.OS == want.OS && got.Architecture == want.Architecture && got.Variant == want.Variant
}

// The requested platform can come from the report itself. Require the
// original config bytes to independently corroborate both identity and platform.
func (t *lifecycleTarget) matchesReport(data []byte) bool {
	if !t.canVerifyReport() {
		return false
	}
	// canVerifyReport validated the digest and the availability of its algorithm.
	id := digest.Digest(t.updates.ImageID)
	var actual ispec.Platform
	return id.Algorithm().FromBytes(data) == id && json.Unmarshal(data, &actual) == nil && t.matchesPlatform(&actual)
}

func (t *lifecycleTarget) resolveMode() llb.ResolveMode {
	if t.registryChild != nil {
		return llb.ResolveModeForcePull
	}
	return llb.ResolveModePreferLocal
}

func (t *lifecycleTarget) identityError() error {
	if t.registryChild != nil {
		return types.ErrImageReuseConversion
	}
	return errOriginIntegrity
}

func suppliedConfig(ctx context.Context, c gw.Client, t *lifecycleTarget, opts *types.Options) (*buildkit.Config, error) {
	p := &t.platform.Platform
	source := opts.OCISource
	if source == nil {
		// Unnamed local children are not necessarily resolvable by digest
		// until this gateway has seen the original local name.
		if t.localRoot != "" {
			if err := primeLocalSourceWithClient(ctx, c, opts.Image, t.localRoot, t.child, p); err != nil {
				return nil, err
			}
		}
		return buildkit.ReadSuppliedImageWithMode(ctx, c, t.image, p, t.resolveMode())
	}
	data, err := source.ResolveImageConfig(ctx, c, p)
	if err != nil {
		return nil, err
	}
	state, err := source.State(ctx, p, data)
	return &buildkit.Config{Client: c, Platform: p, ConfigData: data, ImageState: state}, err
}

// Inspect the supplied child, never a prior patch's recorded base. The original
// config bytes (before adding labels) identify the supplied scanner report.
func (t *lifecycleTarget) resolve(ctx context.Context, c gw.Client, opts *types.Options, policy *policytypes.Policy) {
	p := &t.platform.Platform
	cfg, err := suppliedConfig(ctx, c, t, opts)
	if errors.Is(err, errOriginIntegrity) {
		// A moved local tag invalidates the selection, even for a clean report.
		t.policy = fmt.Errorf("%s: %w", buildkit.FormatPlatform(*p), err)
		t.checked = true
		return
	}
	if err != nil {
		log.Warnf("Could not read image OS for %s: %v", buildkit.FormatPlatform(*p), err)
		return
	}
	// A metadata mirror can preserve the digest but introduce a new
	// filesystem selector. Check that exact source before reading any layers.
	if opts.OCISource == nil && t.image != cfg.SuppliedImage {
		if err := t.validateSource(ctx, policy, cfg.SuppliedImage); err != nil {
			t.policy = err
			t.checked = true
			return
		}
	}
	if t.result != nil {
		_, t.result.Digest, _ = strings.Cut(cfg.SuppliedImage, "@")
		if opts.OCISource != nil {
			if desc, err := opts.OCISource.PlatformDescriptor(ctx, p); err == nil {
				t.result.Digest = desc.Digest.String()
			}
		}
	}
	t.config = cfg
	t.verifiedReport = t.matchesReport(cfg.ConfigData)
	if t.needsInput() {
		// This pull is necessary for the patch itself. Do not charge it to the OS check.
		if def, err := cfg.ImageState.Marshal(ctx, llb.Platform(*p)); err == nil {
			_, _ = c.Solve(ctx, gw.SolveRequest{Definition: def.ToPB(), Evaluate: true})
		}
	}
}

func (t *lifecycleTarget) resolveOS(ctx context.Context, c gw.Client, opts *types.Options, policy *policytypes.Policy) {
	read := ctx
	// Leave time to verify report evidence independent of the gateway.
	if deadline, ok := ctx.Deadline(); ok && t.canVerifyReport() {
		var cancel context.CancelFunc
		read, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	if !t.needsInput() {
		t.resolve(read, c, opts, policy)
	}
	if t.config == nil {
		if !t.checked {
			t.reportOnly(ctx, opts, policy)
		}
		return
	}
	if opts.ExitOnEOL && !t.needsInput() {
		// Only positive evidence rejects a targeted patch. Do not retry an
		// inconclusive check outside the shared image budget.
		t.nativeChisel, _ = hasNativeChiselManifest(read, c, t.config, &t.platform.Platform)
	}
	// --chisel-release selects patch inputs, not the installed OS.
	data, exists, err := common.TryExtractOSReleaseFromState(read, c, &t.config.ImageState)
	var release common.OSRelease
	if err == nil && exists {
		release, err = common.ReadOSRelease(read, data)
	}
	if err != nil {
		log.Debugf("Could not read os-release: %v", err)
	}
	t.assessOS(ctx, opts, release)
}

func (t *lifecycleTarget) assessOS(ctx context.Context, opts *types.Options, release common.OSRelease) {
	t.checked = true
	platform := buildkit.FormatPlatform(t.platform.Platform)
	if t.result != nil {
		defer t.assessInventory(ctx, opts.Lifecycle)
	}
	// An explicit ID takes precedence. Preserve the display name's mirror
	// route only when it identifies the same distribution.
	id := lifecycleOSID(release.ID)
	name := lifecycleOSType(release.Name)
	// CentOS Linux and Stream both set ID=centos. NAME distinguishes them.
	if id == utils.OSTypeCentOS && name == utils.OSTypeCentOSStream {
		id = name
	}
	if id != "" && !lifecycle.SameOSFamily(id, name) {
		name = id
	}
	version := strings.TrimSpace(release.VersionID)
	evidence := "/etc/os-release"
	if t.verifiedReport && t.updates.Metadata.OS.Type != "" {
		report := t.updates.Metadata.OS
		reported := lifecycleReportOS(report.Type)
		// A verified report may disambiguate a bare ID=centos, but cannot
		// override a named distribution or supply another family's version.
		stream := id == utils.OSTypeCentOS && reported == utils.OSTypeCentOSStream
		if strings.TrimSpace(release.Name) == "" && (id == "" || stream) {
			name = reported
			evidence = "scan report OS metadata"
		}
		if version == "" && name != "" {
			if !lifecycle.SameOSFamily(name, reported) {
				log.Warnf("OS EOL status unknown for %s: image and report distributions disagree", platform)
				return
			}
			version = strings.TrimSpace(report.Version)
			evidence = "scan report OS metadata"
		}
	}
	if name == "" || version == "" {
		log.Warnf("OS EOL status unknown for %s: no verified OS metadata", platform)
		return
	}
	var eol bool
	if t.result != nil {
		t.result.Assess(ctx, opts.Lifecycle, []lifecycle.Component{{Type: lifecycle.OS, Name: name, Version: version, Evidence: evidence}})
		eol = t.result.OSStatus() == lifecycle.EOL
	} else {
		var err error
		eol, err = lifecycle.CheckOS(ctx, lifecycleEndpoint(opts), name, version)
		if err != nil {
			log.Warnf("OS EOL status unknown for %s %s (%s): %v", name, version, platform, err)
		}
	}
	if opts.ExitOnEOL && eol {
		t.policy = fmt.Errorf("%w: %s %s (%s)", types.ErrLifecyclePolicy, name, version, platform)
	}
}

// IDs are machine-readable: do not use display-name substring matching on
// them. CheckOS only sends recognized products to the provider.
func lifecycleOSID(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	switch id {
	case "amzn":
		return utils.OSTypeAmazon
	case "ol":
		return utils.OSTypeOracle
	default:
		return id
	}
}

func lifecycleOSType(raw string) string {
	name := lifecycleOSID(raw)
	if name == "rhel" {
		return name
	}
	return utils.DistributionID(name)
}

var reportFamilyID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// A verified scanner family is an identifier, not a package-manager choice.
// Preserve custom IDs for plugins; only use display-name matching for legacy
// spellings. The built-in provider still has its own product allowlist.
func lifecycleReportOS(raw string) string {
	id := lifecycleOSID(raw)
	switch id {
	case "mariner", "opensuse.leap", "opensuse.tumbleweed",
		"alpine-linux", "amazon-linux", "amazonlinux", "oracle-linux", "oraclelinux", "rocky-linux", "rockylinux":
		return utils.CanonicalOSType(id)
	}
	if reportFamilyID.MatchString(id) {
		return id
	}
	if strings.Contains(id, " ") {
		return lifecycleOSType(id)
	}
	return ""
}

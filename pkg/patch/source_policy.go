package patch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/distribution/reference"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/solver/pb"
	"github.com/moby/buildkit/sourcepolicy"
	policytypes "github.com/moby/buildkit/sourcepolicy/pb"

	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// Keep the same policy snapshot and resolve mode from tag selection through
// child authorization. Registry outputs use pull, ordinary patch inputs local.
type imagePolicy struct {
	rules *policytypes.Policy
	mode  llb.ResolveMode
}

func readImagePolicy(mode llb.ResolveMode) (imagePolicy, error) {
	policy, err := readSourcePolicy()
	if err != nil {
		return imagePolicy{}, err
	}
	return imagePolicy{rules: policy, mode: mode}, validateSourcePolicy(policy)
}

// Resolve input conversions before discovery pins the image. Otherwise an exact
// tag selector would no longer match the immutable reference used by the build.
// The policy is still supplied to BuildKit for its other sources, including tooling.
func policyImageReference(ctx context.Context, image string) (string, error) {
	p, err := readImagePolicy(llb.ResolveModePreferLocal)
	if err != nil {
		return "", err
	}
	if p.rules == nil {
		return image, nil
	}
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", err
	}
	named = reference.TagNameOnly(named)
	op := p.sourceOp(imageSourceScheme + named.String())
	requested := maps.Clone(op.Attrs)
	if _, err := sourcepolicy.NewEngine([]*policytypes.Policy{p.rules}).Evaluate(ctx, op); err != nil {
		return "", fmt.Errorf("evaluate patch input source policy: %w", err)
	}
	// Copa captures and pins the input itself, so an attribute such as a
	// registry-only resolve mode would not reach the source BuildKit reads.
	// Fail rather than patch content the policy did not select.
	if changed := changedSourceAttrs(requested, op.Attrs); len(changed) > 0 {
		return "", fmt.Errorf("source policy sets attributes on patch input %s that Copa cannot apply: %s", named.String(), strings.Join(changed, ", "))
	}
	if op.Identifier == imageSourceScheme+named.String() {
		return image, nil // Keep the supplied locator when no conversion occurred.
	}
	converted, ok := strings.CutPrefix(op.Identifier, imageSourceScheme)
	if !ok {
		return "", fmt.Errorf("source policy converted patch input to an unsupported image source")
	}
	if _, err := reference.ParseNormalizedNamed(converted); err != nil {
		return "", fmt.Errorf("parse policy-selected image: %w", err)
	}
	return converted, nil
}

// changedSourceAttrs lists the attributes a policy added or changed, sorted.
func changedSourceAttrs(before, after map[string]string) []string {
	var changed []string
	for key, value := range after {
		if previous, ok := before[key]; !ok || previous != value {
			changed = append(changed, key+"="+value)
		}
	}
	slices.Sort(changed)
	return changed
}

// A policy changes input identity, not the requested output repository or tag.
// Preserve naming before replacing the source and leave caller options intact.
func policyPatchOptions(ctx context.Context, opts *types.Options) (*types.Options, error) {
	image, err := policyImageReference(ctx, opts.Image)
	if err != nil {
		return nil, err
	}
	if image == opts.Image {
		return opts, nil
	}
	original, err := reference.ParseNormalizedNamed(opts.Image)
	if err != nil {
		return nil, err
	}
	output, tag, err := common.ResolvePatchedImageName(reference.TagNameOnly(original), opts.PatchedTag, opts.Suffix)
	if err != nil {
		return nil, err
	}
	selected := *opts
	selected.Image = image
	selected.PatchedTag = output + ":" + tag
	return &selected, nil
}

func authorizePinnedInput(
	ctx context.Context, policy *policytypes.Policy, requested string, pinned ...string,
) (*policytypes.Policy, error) {
	return imagePolicy{policy, llb.ResolveModePreferLocal}.authorizePinnedInput(ctx, requested, pinned...)
}

// authorizePinnedInput carries a source policy's decision for the requested
// input to the digest-pinned references Copa reads instead. Without it, an
// exact-tag ALLOW after a wildcard DENY stops matching once the input is pinned.
// Each pinned reference gets an exact ALLOW rule only when the policy allows the
// requested input unchanged and denies the pinned reference only through rules
// that also cover the requested input. A rule that matches the pinned reference
// but not the requested input, such as a DENY for that digest, keeps its
// decision, and the input is rejected. Tooling, recovered originals and every
// other source keep the policy as written.
func (p imagePolicy) authorizePinnedInput(ctx context.Context, requested string, pinned ...string) (*policytypes.Policy, error) {
	policy := p.rules
	if policy == nil || len(pinned) == 0 {
		return policy, nil
	}
	requestedID, err := imageSourceIdentifier(requested)
	if err != nil {
		return nil, err
	}
	if allowed, err := p.allowsUnchanged(ctx, requestedID); err != nil || !allowed {
		// A denied or converted input keeps the policy's own decision.
		return policy, err
	}
	var extra []*policytypes.Rule
	seen := map[string]struct{}{}
	for _, ref := range pinned {
		named, err := reference.ParseNormalizedNamed(ref)
		if err != nil {
			return nil, err
		}
		if _, ok := named.(reference.Digested); !ok {
			continue // An unpinned reference is matched by the policy as written.
		}
		id := imageSourceScheme + named.String()
		if _, done := seen[id]; done {
			continue
		}
		seen[id] = struct{}{}
		needed, err := p.needsPinnedAllow(ctx, requestedID, id)
		if errors.Is(err, sourcepolicy.ErrSourceDenied) {
			return nil, fmt.Errorf("source policy denies pinned patch input %s: %w", named.String(), err)
		}
		if err != nil {
			return nil, fmt.Errorf("evaluate pinned patch input source policy: %w", err)
		}
		if !needed {
			continue
		}
		extra = append(extra, &policytypes.Rule{
			Action:   policytypes.PolicyAction_ALLOW,
			Selector: &policytypes.Selector{Identifier: id, MatchType: policytypes.MatchType_EXACT},
		})
	}
	if len(extra) == 0 {
		return policy, nil
	}
	// The last matching ALLOW or DENY wins, so these exact rules go last.
	return &policytypes.Policy{Version: policy.Version, Rules: append(slices.Clone(policy.Rules), extra...)}, nil
}

// Check the effective policy after authorizePinnedInput adds exact ALLOWs.
// BuildKit evaluates metadata without attributes and the filesystem with
// the resolution mode used by the image source.
func (t *lifecycleTarget) validateSource(ctx context.Context, policy *policytypes.Policy, source string) error {
	input := imagePolicy{rules: policy, mode: t.resolveMode()}
	return input.validateSelected(ctx, t.image, source)
}

func (p imagePolicy) validateSelected(ctx context.Context, selected, source string) error {
	reuse := p.mode == llb.ResolveModeForcePull
	mismatch := errOriginIntegrity
	if reuse {
		mismatch = types.ErrImageReuseConversion
	}
	_, expected, pinned := strings.Cut(selected, "@")
	if _, actual, _ := strings.Cut(source, "@"); pinned && actual != expected {
		return fmt.Errorf("%w: expected %s, got %s", mismatch, expected, actual)
	}
	if p.rules == nil {
		return nil
	}
	id, err := imageSourceIdentifier(source)
	if err != nil {
		return fmt.Errorf("%w: %w", errOriginIntegrity, err)
	}
	engine := sourcepolicy.NewEngine([]*policytypes.Policy{p.rules})
	for _, attrs := range []map[string]string{{pb.AttrImageResolveMode: p.mode.String()}, nil} {
		op := &pb.SourceOp{Identifier: id, Attrs: maps.Clone(attrs)}
		_, err := engine.Evaluate(ctx, op)
		// A layer limit can change the filesystem without changing the digest.
		if !maps.Equal(attrs, op.Attrs) {
			return fmt.Errorf("%w: source policy changes selected image attributes for %s", mismatch, source)
		}
		if op.Identifier != id {
			// An ordinary patch can read the same immutable content from a mirror.
			// Reuse, on the other hand, must check the exact published reference.
			converted, image := strings.CutPrefix(op.Identifier, imageSourceScheme)
			_, actual, _ := strings.Cut(converted, "@")
			if !pinned || reuse || !image || actual != expected {
				return fmt.Errorf("%w: source policy changes selected image %s", mismatch, source)
			}
		}
		if err != nil {
			return fmt.Errorf("%w: evaluate source policy for selected image %s: %w", errOriginIntegrity, source, err)
		}
	}
	return nil
}

// A digest needs an exact ALLOW if either the filesystem or metadata read
// loses the tag's allowance. Never override a denial specific to the digest.
func (p imagePolicy) needsPinnedAllow(ctx context.Context, requestedID, pinnedID string) (bool, error) {
	engine := sourcepolicy.NewEngine([]*policytypes.Policy{p.rules})
	needed := false
	for _, op := range []*pb.SourceOp{p.sourceOp(pinnedID), {Identifier: pinnedID}} {
		metadata := op.Attrs == nil
		mutated, err := engine.Evaluate(ctx, op)
		if err == nil {
			continue
		}
		if mutated || !errors.Is(err, sourcepolicy.ErrSourceDenied) {
			return false, err
		}
		// A filesystem allowance cannot authorize an attribute-free metadata
		// read. Check the tag even if the filesystem also needed a rule.
		if metadata {
			changed, err := engine.Evaluate(ctx, &pb.SourceOp{Identifier: requestedID})
			if changed || errors.Is(err, sourcepolicy.ErrSourceDenied) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
		}
		// Compare the tag and digest for the same operation. Replay only rules
		// that did not also match the tag, in the original policy order.
		requested := &pb.SourceOp{Identifier: requestedID, Attrs: op.Attrs}
		specific := &policytypes.Policy{Version: p.rules.Version}
		for _, rule := range p.rules.Rules {
			if rule.Action != policytypes.PolicyAction_ALLOW && rule.Action != policytypes.PolicyAction_DENY {
				continue
			}
			probe := &policytypes.Policy{Rules: []*policytypes.Rule{{Action: policytypes.PolicyAction_DENY, Selector: rule.Selector}}}
			_, err := sourcepolicy.NewEngine([]*policytypes.Policy{probe}).Evaluate(ctx, requested)
			if err == nil {
				specific.Rules = append(specific.Rules, rule)
			} else if !errors.Is(err, sourcepolicy.ErrSourceDenied) {
				return false, err
			}
		}
		if _, err := sourcepolicy.NewEngine([]*policytypes.Policy{specific}).Evaluate(ctx, op); err != nil {
			return false, err
		}
		needed = true
	}
	return needed, nil
}

const imageSourceScheme = "docker-image://"

func imageSourceIdentifier(image string) (string, error) {
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return "", err
	}
	return imageSourceScheme + reference.TagNameOnly(named).String(), nil
}

func (p imagePolicy) sourceOp(id string) *pb.SourceOp {
	return &pb.SourceOp{Identifier: id, Attrs: map[string]string{pb.AttrImageResolveMode: p.mode.String()}}
}

// allowsUnchanged reports whether the policy allows id without converting it.
func (p imagePolicy) allowsUnchanged(ctx context.Context, id string) (bool, error) {
	op := p.sourceOp(id)
	mutated, err := sourcepolicy.NewEngine([]*policytypes.Policy{p.rules}).Evaluate(ctx, op)
	if errors.Is(err, sourcepolicy.ErrSourceDenied) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("evaluate patch input source policy: %w", err)
	}
	return !mutated && op.Identifier == id, nil
}

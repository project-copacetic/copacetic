package patch

import (
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/solver/pb"
	"github.com/moby/buildkit/sourcepolicy"
	policytypes "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"
)

// An exact-tag ALLOW after a wildcard DENY authorizes the requested input. Copa
// reads that input by digest, so the pinned reference must stay allowed, while
// every other source keeps the policy's own decision.
func TestAuthorizePinnedInput(t *testing.T) {
	const repo = "example.com/team/app"
	child := repo + "@" + digest.FromString("captured child").String()
	other := repo + "@" + digest.FromString("unrelated digest").String()
	allowlist := func() *policytypes.Policy {
		return &policytypes.Policy{Rules: []*policytypes.Rule{
			{Action: policytypes.PolicyAction_DENY, Selector: &policytypes.Selector{Identifier: "docker-image://" + repo + "*", MatchType: policytypes.MatchType_WILDCARD}},
			{Action: policytypes.PolicyAction_ALLOW, Selector: &policytypes.Selector{Identifier: "docker-image://" + repo + ":approved"}},
		}}
	}
	allowed := func(t *testing.T, policy *policytypes.Policy, ref string) bool {
		t.Helper()
		id, err := imageSourceIdentifier(ref)
		require.NoError(t, err)
		ok, err := (imagePolicy{policy, llb.ResolveModePreferLocal}).allowsUnchanged(t.Context(), id)
		require.NoError(t, err)
		return ok
	}

	t.Run("allowed tag carries to its pinned child", func(t *testing.T) {
		policy := allowlist()
		require.False(t, allowed(t, policy, child), "control: the pinned child is denied as written")
		got, err := authorizePinnedInput(t.Context(), policy, repo+":approved", child, child)
		require.NoError(t, err)
		require.True(t, allowed(t, got, child))
		require.Len(t, got.Rules, len(policy.Rules)+1, "one exact rule per pinned reference")
		require.Equal(t, policytypes.MatchType_EXACT, got.Rules[len(got.Rules)-1].Selector.MatchType)
		require.False(t, allowed(t, got, other), "other digests in the repository stay denied")
		require.False(t, allowed(t, got, repo+":unapproved"), "other tags stay denied")
		require.True(t, allowed(t, got, "docker.io/library/busybox:latest"), "unrelated tooling keeps the policy's decision")
		require.Len(t, policy.Rules, 2, "the caller's policy is not modified")
	})

	t.Run("denied input is not authorized", func(t *testing.T) {
		policy := allowlist()
		got, err := authorizePinnedInput(t.Context(), policy, repo+":unapproved", child)
		require.NoError(t, err)
		require.Same(t, policy, got)
		require.False(t, allowed(t, got, child))
	})

	t.Run("converted input keeps the policy", func(t *testing.T) {
		policy := &policytypes.Policy{Rules: []*policytypes.Rule{{
			Action: policytypes.PolicyAction_CONVERT, Selector: &policytypes.Selector{Identifier: "docker-image://" + repo + ":approved"},
			Updates: &policytypes.Update{Identifier: "docker-image://" + other},
		}}}
		got, err := authorizePinnedInput(t.Context(), policy, repo+":approved", child)
		require.NoError(t, err)
		require.Same(t, policy, got)
	})

	t.Run("already allowed or no policy needs no rule", func(t *testing.T) {
		open := &policytypes.Policy{Rules: []*policytypes.Rule{
			{Action: policytypes.PolicyAction_DENY, Selector: &policytypes.Selector{Identifier: "docker-image://example.com/other*", MatchType: policytypes.MatchType_WILDCARD}},
		}}
		got, err := authorizePinnedInput(t.Context(), open, repo+":approved", child)
		require.NoError(t, err)
		require.Same(t, open, got)
		got, err = authorizePinnedInput(t.Context(), nil, repo+":approved", child)
		require.NoError(t, err)
		require.Nil(t, got)
	})

	t.Run("unpinned reference is left to the policy", func(t *testing.T) {
		policy := allowlist()
		got, err := authorizePinnedInput(t.Context(), policy, repo+":approved", repo+":approved")
		require.NoError(t, err)
		require.Same(t, policy, got)
	})

	// A rule that matches the pinned digest but not the requested tag decides
	// about that content itself, so the tag's ALLOW must not override it.
	exact := func(action policytypes.PolicyAction, ref string) *policytypes.Rule {
		return &policytypes.Rule{Action: action, Selector: &policytypes.Selector{Identifier: "docker-image://" + ref, MatchType: policytypes.MatchType_EXACT}}
	}
	t.Run("pull-only child allowance still needs metadata access", func(t *testing.T) {
		rule := exact(policytypes.PolicyAction_ALLOW, child)
		rule.Selector.Constraints = []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: pb.AttrImageResolveModeForcePull}}
		policy := allowlist()
		policy.Rules = append(policy.Rules, rule)
		input := imagePolicy{policy, llb.ResolveModeForcePull}
		got, err := input.authorizePinnedInput(t.Context(), repo+":approved", child)
		require.NoError(t, err)
		_, err = sourcepolicy.NewEngine([]*policytypes.Policy{got}).Evaluate(t.Context(), &pb.SourceOp{Identifier: imageSourceScheme + child})
		require.NoError(t, err)
	})
	t.Run("exact tag filesystem allowance does not grant child metadata", func(t *testing.T) {
		for _, mode := range []llb.ResolveMode{llb.ResolveModePreferLocal, llb.ResolveModeForcePull} {
			policy := allowlist()
			policy.Rules[1].Selector.Constraints = []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: mode.String()}}
			input := imagePolicy{policy, mode}
			got, err := input.authorizePinnedInput(t.Context(), repo+":approved", child)
			require.NoError(t, err)
			_, err = sourcepolicy.NewEngine([]*policytypes.Policy{got}).Evaluate(t.Context(), &pb.SourceOp{Identifier: imageSourceScheme + child})
			require.ErrorIs(t, err, sourcepolicy.ErrSourceDenied, mode.String())
		}
	})
	t.Run("filesystem-only allowance does not authorize metadata", func(t *testing.T) {
		for _, mode := range []llb.ResolveMode{llb.ResolveModePreferLocal, llb.ResolveModeForcePull} {
			policy := allowlist()
			policy.Rules[1].Selector = &policytypes.Selector{
				Identifier: imageSourceScheme + repo + "*", MatchType: policytypes.MatchType_WILDCARD,
				Constraints: []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: mode.String()}},
			}
			input := imagePolicy{policy, mode}
			got, err := input.authorizePinnedInput(t.Context(), repo+":approved", child)
			require.NoError(t, err)
			require.Same(t, policy, got)

			convert := exact(policytypes.PolicyAction_CONVERT, child)
			convert.Updates = &policytypes.Update{Attrs: map[string]string{"custom": "value"}}
			policy.Rules = append(policy.Rules, convert)
			_, err = input.authorizePinnedInput(t.Context(), repo+":approved", child)
			require.ErrorIs(t, err, sourcepolicy.ErrSourceDenied)
		}
	})
	t.Run("registry allowlist preserves child denials", func(t *testing.T) {
		for _, mode := range []string{pb.AttrImageResolveModeForcePull, ""} {
			rule := exact(policytypes.PolicyAction_DENY, child)
			rule.Selector.Constraints = []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: mode}}
			policy := allowlist()
			policy.Rules = append(policy.Rules, rule)
			input := imagePolicy{policy, llb.ResolveModeForcePull}
			_, err := input.authorizePinnedInput(t.Context(), repo+":approved", child)
			require.ErrorIs(t, err, sourcepolicy.ErrSourceDenied, "mode %q", mode)
		}
	})
	t.Run("separate wildcard rules for metadata and pull", func(t *testing.T) {
		policy := allowlist()
		policy.Rules[0].Selector.Constraints = []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: pb.AttrImageResolveModeForcePull}}
		policy.Rules = append(policy.Rules, &policytypes.Rule{Action: policytypes.PolicyAction_DENY, Selector: &policytypes.Selector{
			Identifier: imageSourceScheme + repo + "*", MatchType: policytypes.MatchType_WILDCARD,
			Constraints: []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Value: ""}},
		}})
		input := imagePolicy{policy, llb.ResolveModeForcePull}
		_, err := input.authorizePinnedInput(t.Context(), repo+":approved", child)
		require.NoError(t, err)
	})
	for _, tc := range []struct {
		name  string
		rules []*policytypes.Rule
	}{
		{name: "explicitly allowed tag resolving to a denied digest", rules: append(allowlist().Rules, exact(policytypes.PolicyAction_DENY, child))},
		{name: "digest denied before the allowlist", rules: append([]*policytypes.Rule{exact(policytypes.PolicyAction_DENY, child)}, allowlist().Rules...)},
		{name: "default-allowed tag resolving to a denied digest", rules: []*policytypes.Rule{exact(policytypes.PolicyAction_DENY, child)}},
		{
			name: "every digest of the repository denied",
			rules: append(allowlist().Rules, &policytypes.Rule{
				Action:   policytypes.PolicyAction_DENY,
				Selector: &policytypes.Selector{Identifier: "docker-image://" + repo + "@*", MatchType: policytypes.MatchType_WILDCARD},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &policytypes.Policy{Rules: tc.rules}
			require.True(t, allowed(t, policy, repo+":approved"), "control: the requested tag is allowed")
			require.False(t, allowed(t, policy, child), "control: the pinned digest is denied")
			got, err := authorizePinnedInput(t.Context(), policy, repo+":approved", child)
			require.ErrorIs(t, err, sourcepolicy.ErrSourceDenied)
			require.ErrorContains(t, err, "source policy denies pinned patch input "+child)
			require.Nil(t, got)
		})
	}

	t.Run("digest allowed before a broader denial carries the tag's decision", func(t *testing.T) {
		policy := &policytypes.Policy{Rules: append([]*policytypes.Rule{exact(policytypes.PolicyAction_ALLOW, child)}, allowlist().Rules...)}
		require.False(t, allowed(t, policy, child), "control: the repository-wide DENY still denies the digest")
		got, err := authorizePinnedInput(t.Context(), policy, repo+":approved", child)
		require.NoError(t, err)
		require.True(t, allowed(t, got, child))
		require.False(t, allowed(t, got, other))
	})

	t.Run("BuildKit engine denies the pinned child without the rule", func(t *testing.T) {
		_, err := sourcepolicy.NewEngine([]*policytypes.Policy{allowlist()}).Evaluate(t.Context(), imagePolicy{mode: llb.ResolveModePreferLocal}.sourceOp("docker-image://"+child))
		require.ErrorIs(t, err, sourcepolicy.ErrSourceDenied)
	})
}

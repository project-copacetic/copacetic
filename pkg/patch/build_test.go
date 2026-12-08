package patch

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/session/auth"
	sourcepolicy "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/project-copacetic/copacetic/pkg/gitauth"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateSourcePolicy tests the validateSourcePolicy function.
func TestValidateSourcePolicy(t *testing.T) {
	testCases := []struct {
		name        string
		policy      *sourcepolicy.Policy
		wantErr     bool
		errContains string
	}{
		{
			name:    "nil policy",
			policy:  nil,
			wantErr: false,
		},
		{
			name: "empty rules",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - ubuntu",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/ubuntu:20.04",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - alpine",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/alpine:3.14",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported identifier - centos",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/centos:7",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "unsupported identifier - redhat",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "registry.redhat.io/rhel8/rhel:latest",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RedHat is not supported via source policies",
		},
		{
			name: "unsupported identifier - rockylinux",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/rockylinux:8",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RockyLinux is not supported via source policies",
		},
		{
			name: "unsupported identifier - alma",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/library/almalinux:8",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "AlmaLinux is not supported via source policies",
		},
		{
			name: "case sensitive - REDHAT (should not match)",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "docker.io/REDHAT/rhel:8",
						},
					},
				},
			},
			wantErr: false, // strings.Contains is case-sensitive, so "REDHAT" != "redhat"
		},
		{
			name: "partial match - contains redhat in path",
			policy: &sourcepolicy.Policy{
				Rules: []*sourcepolicy.Rule{
					{
						Updates: &sourcepolicy.Update{
							Identifier: "quay.io/redhat/some-image:latest",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "RedHat is not supported via source policies",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSourcePolicy(tc.policy)

			if tc.wantErr {
				assert.Error(t, err)
				if tc.errContains != "" {
					assert.Contains(t, err.Error(), tc.errContains)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestRewriteVersionAnnotation pins down the version-rewrite contract used by
// both the single-platform exporter (createBuildConfig) and the multi-platform
// index assembly (createMultiPlatformManifest). The two paths must agree so
// that copa patch produces consistent metadata regardless of input topology.
func TestRewriteVersionAnnotation(t *testing.T) {
	tests := []struct {
		name            string
		originalVersion string
		patchedTag      string
		want            string
	}{
		{
			name:            "patched tag contains original version",
			originalVersion: "1.0.0",
			patchedTag:      "1.0.0-patched",
			want:            "1.0.0-patched",
		},
		{
			name:            "patched tag does not contain original version",
			originalVersion: "1.0.0",
			patchedTag:      "patched",
			want:            "1.0.0-patched",
		},
		{
			name:            "coincidental substring is not a version component",
			originalVersion: "1.0.0",
			patchedTag:      "11.0.0-patched",
			want:            "1.0.0-11.0.0-patched",
		},
		{
			name:            "version component may appear after a separator",
			originalVersion: "1.0.0",
			patchedTag:      "release-1.0.0-patched",
			want:            "release-1.0.0-patched",
		},
		{
			name:            "v-prefixed version is a complete component",
			originalVersion: "1.0.0",
			patchedTag:      "v1.0.0-patched",
			want:            "v1.0.0-patched",
		},
		{
			name:            "v-prefixed version after separator is a complete component",
			originalVersion: "1.0.0",
			patchedTag:      "release-v1.0.0-patched",
			want:            "release-v1.0.0-patched",
		},
		{
			name:       "empty original version remains empty",
			patchedTag: "patched",
			want:       "",
		},
		{
			name:            "patched tag identical to original version",
			originalVersion: "1.0.0",
			patchedTag:      "1.0.0",
			want:            "1.0.0",
		},
		{
			name:            "empty patched tag returns original",
			originalVersion: "1.0.0",
			patchedTag:      "",
			want:            "1.0.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := rewriteVersionAnnotation(tc.originalVersion, tc.patchedTag)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCreateBuildConfigLocalExportCompression(t *testing.T) {
	tests := []struct {
		name                 string
		compression          string
		forceCompression     bool
		wantCompression      string
		wantForceCompression bool
	}{
		{
			name:            "default compression without force compression",
			wantCompression: DefaultLocalExportCompression,
		},
		{
			name:                 "custom compression with force compression",
			compression:          "gzip",
			forceCompression:     true,
			wantCompression:      "gzip",
			wantForceCompression: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pipeR, pipeW := io.Pipe()
			defer pipeR.Close()
			defer pipeW.Close()

			buildConfig, err := createBuildConfig(
				"example.com/app:patched",
				false,
				false,
				pipeW,
				nil,
				"patched",
				tc.compression,
				tc.forceCompression,
			)
			require.NoError(t, err)
			require.Len(t, buildConfig.SolveOpt.Exports, 1)

			export := buildConfig.SolveOpt.Exports[0]
			assert.Equal(t, client.ExporterDocker, export.Type)
			assert.Equal(t, tc.wantCompression, export.Attrs["compression"])
			_, hasForceCompression := export.Attrs["force-compression"]
			assert.Equal(t, tc.wantForceCompression, hasForceCompression)
		})
	}
}

func TestCreateBuildConfigPushDoesNotSetLocalCompressionAttrs(t *testing.T) {
	pipeR, pipeW := io.Pipe()
	defer pipeR.Close()
	defer pipeW.Close()

	buildConfig, err := createBuildConfig(
		"example.com/app:patched",
		false,
		true,
		pipeW,
		nil,
		"patched",
		"gzip",
		true,
	)
	require.NoError(t, err)
	require.Len(t, buildConfig.SolveOpt.Exports, 1)

	export := buildConfig.SolveOpt.Exports[0]
	assert.Equal(t, client.ExporterImage, export.Type)
	assert.NotContains(t, export.Attrs, "oci-mediatypes", "Docker-format output must not be silently converted to carry annotations")
	assert.NotContains(t, export.Attrs, "compression")
	assert.NotContains(t, export.Attrs, "force-compression")
}

func TestCreateBuildConfigDoesNotCopyStaleSourceLineage(t *testing.T) {
	pipeR, pipeW := io.Pipe()
	defer pipeR.Close()
	defer pipeW.Close()

	buildConfig, err := createBuildConfig(
		"example.com/app:patched",
		true,
		true,
		pipeW,
		map[string]string{
			"org.opencontainers.image.source": "https://example.com/source",
			"sh.copa.patch.origin.name":       "example.com/stale:latest",
			"sh.copa.patch.origin.digest":     "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		"patched",
		"",
		false,
	)
	require.NoError(t, err)

	attrs := buildConfig.SolveOpt.Exports[0].Attrs
	assert.Equal(t, "https://example.com/source", attrs["annotation.org.opencontainers.image.source"])
	assert.NotContains(t, attrs, "annotation.sh.copa.patch.origin.name")
	assert.NotContains(t, attrs, "annotation.sh.copa.patch.origin.digest")
}

func TestAttachGitAuthSessionAndOCIExportOptions(t *testing.T) {
	t.Setenv("TEST_SESSION_GIT_TOK", "tok-123")
	store, err := gitauth.ParseSpecs([]string{"github.com/myorg/=token:env:TEST_SESSION_GIT_TOK"})
	require.NoError(t, err)

	solveOpt := authenticatedSolveOpt()
	require.Len(t, solveOpt.Session, 1)
	_, hasRegistryAuth := solveOpt.Session[0].(auth.AuthServer)
	assert.True(t, hasRegistryAuth)

	require.NoError(t, attachGitAuthSession(&solveOpt, store))
	require.Len(t, solveOpt.Session, 2)
	assert.NotNil(t, solveOpt.Session[1])

	// attachGitAuthSession must validate solveOpt.SourcePolicy before attaching.
	unsafeOpt := authenticatedSolveOpt()
	unsafeOpt.SourcePolicy = &sourcepolicy.Policy{
		Rules: []*sourcepolicy.Rule{{
			Action:   sourcepolicy.PolicyAction_CONVERT,
			Selector: &sourcepolicy.Selector{Identifier: ".*", MatchType: sourcepolicy.MatchType_REGEX},
		}},
	}
	require.Error(t, attachGitAuthSession(&unsafeOpt, store))
	assert.Len(t, unsafeOpt.Session, 1, "secret provider must not be attached when policy is rejected")

	exportOpts, err := ociExportOptions(t.Context(), &types.Options{
		GitAuth: store,
	}, "example.com/app:patched")
	require.NoError(t, err)
	require.Len(t, exportOpts.ExtraSessionAttachables, 1)
	assert.NotNil(t, exportOpts.ExtraSessionAttachables[0])

	// Netrc-only solves must also enforce the source-policy guard on both
	// patch solves and OCI export solves.
	netrcPath := filepath.Join(t.TempDir(), "netrc")
	require.NoError(t, os.WriteFile(netrcPath, []byte("machine proxy.corp.com login svc password tok\n"), 0o600))
	goModCfg, err := gitauth.NewGoModConfig("github.com/myorg/*", "", "", "", netrcPath)
	require.NoError(t, err)

	netrcUnsafeOpt := authenticatedSolveOpt()
	netrcUnsafeOpt.SourcePolicy = unsafeOpt.SourcePolicy
	require.Error(t, attachSecretSession(&netrcUnsafeOpt, nil, goModCfg))
	assert.Len(t, netrcUnsafeOpt.Session, 1, "netrc secret provider must not be attached when policy is rejected")

	policyPath := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policyPath, []byte(`{"rules":[{"action":"CONVERT","selector":{"identifier":"git://github.com/myorg/*"}}]}`), 0o600))
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", policyPath)
	_, exportErr := ociExportOptions(t.Context(), &types.Options{
		GoModConfig: goModCfg,
	}, "example.com/app:patched")
	require.Error(t, exportErr)
	assert.Contains(t, exportErr.Error(), "cannot be used with --git-auth")
}

func TestValidateSourcePolicyForGitAuth(t *testing.T) {
	// Image-only non-REGEX CONVERT rules are fine with --git-auth.
	require.NoError(t, validateSourcePolicyForGitAuth(&sourcepolicy.Policy{
		Rules: []*sourcepolicy.Rule{
			{
				Action:   sourcepolicy.PolicyAction_CONVERT,
				Selector: &sourcepolicy.Selector{Identifier: "docker-image://docker.io/library/*"},
				Updates:  &sourcepolicy.Update{Identifier: "docker-image://mirror.corp.com/library/*"},
			},
			{
				Action:   sourcepolicy.PolicyAction_DENY,
				Selector: &sourcepolicy.Selector{Identifier: "git://evil.example.com/*"},
			},
		},
	}))

	// Git, wildcard, REGEX, or non-image destination CONVERT rules must be rejected.
	badRules := []*sourcepolicy.Rule{
		{Action: sourcepolicy.PolicyAction_CONVERT, Selector: &sourcepolicy.Selector{Identifier: "git://github.com/org/*"}},
		{Action: sourcepolicy.PolicyAction_CONVERT, Selector: &sourcepolicy.Selector{Identifier: "https://github.com/org/*"}},
		{Action: sourcepolicy.PolicyAction_CONVERT, Selector: &sourcepolicy.Selector{Identifier: "*"}},
		{Action: sourcepolicy.PolicyAction_CONVERT, Selector: &sourcepolicy.Selector{Identifier: "^git://github\\.com/org/.*", MatchType: sourcepolicy.MatchType_REGEX}},
		{
			Action:   sourcepolicy.PolicyAction_CONVERT,
			Selector: &sourcepolicy.Selector{Identifier: "docker-image://example.com/app:1"},
			Updates:  &sourcepolicy.Update{Identifier: "git://mirror.example.com/repo"},
		},
	}
	for _, rule := range badRules {
		err := validateSourcePolicyForGitAuth(&sourcepolicy.Policy{Rules: []*sourcepolicy.Rule{rule}})
		require.Error(t, err, "expected CONVERT rule %+v to be rejected with --git-auth", rule)
		assert.Contains(t, err.Error(), "cannot be used with --git-auth")
	}
}

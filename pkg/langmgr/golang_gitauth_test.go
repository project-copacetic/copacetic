package langmgr

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/gitauth"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingRebuildGateway struct {
	fakeGatewayClient
	solveReqs      []gwclient.SolveRequest
	rejectAuthAttr string
}

//nolint:gocritic // implements BuildKit gwclient.Client interface which takes SolveRequest by value.
func (g *recordingRebuildGateway) Solve(ctx context.Context, req gwclient.SolveRequest) (*gwclient.Result, error) {
	g.solveReqs = append(g.solveReqs, req)
	// Return the detector output for the initial detection call (Evaluate == false).
	if !req.Evaluate {
		return g.fakeGatewayClient.Solve(ctx, req)
	}
	if req.Definition != nil && g.rejectAuthAttr != "" {
		for _, dt := range req.Definition.Def {
			var op pb.Op
			if err := op.UnmarshalVT(dt); err != nil {
				continue
			}
			if src := op.GetSource(); src != nil && src.Attrs[pb.AttrAuthTokenSecret] == g.rejectAuthAttr {
				return nil, fmt.Errorf("simulated git authentication failure for %s", g.rejectAuthAttr)
			}
		}
	}
	res := gwclient.NewResult()
	res.SetRef(g.ref)
	return res, nil
}

// TestAttemptBinaryRebuildMultiBinaryPartialFailureAndAuthIsolation verifies:
//  1. Two private repos on the same host receive distinct opaque BuildKit secret IDs.
//  2. Per-binary verification uses Evaluate: true so auth/build failures are caught per binary.
//  3. When one binary succeeds and another fails auth, failedPackages contains the affected
//     report package names (including stdlib) — never binary paths — so VEX does not falsely
//     report the failing binary's vulnerabilities as fixed.
func TestAttemptBinaryRebuildMultiBinaryPartialFailureAndAuthIsolation(t *testing.T) {
	t.Setenv("TEST_PARTIAL_TOK_A", "secret-org-a")
	t.Setenv("TEST_PARTIAL_TOK_B", "secret-org-b")

	store, err := gitauth.ParseSpecs([]string{
		"github.com/orgA/=token:env:TEST_PARTIAL_TOK_A",
		"github.com/orgB/=token:env:TEST_PARTIAL_TOK_B",
	})
	require.NoError(t, err)

	detectorOutput := strings.Join([]string{
		"=== BINARY: /usr/local/bin/app-a ===",
		"=== FILEMODE: 755 ===",
		"=== FILEOWNER: 0:0 ===",
		"/usr/local/bin/app-a: go1.22.0",
		"\tpath\tgithub.com/orgA/app-a",
		"\tmod\tgithub.com/orgA/app-a\t(devel)",
		"\tdep\tgolang.org/x/net\tv0.20.0",
		"\tbuild\tCGO_ENABLED=0",
		"\tbuild\tvcs=git",
		"\tbuild\tvcs.revision=1111111111111111111111111111111111111111",
		"",
		"=== BINARY: /usr/local/bin/app-b ===",
		"=== FILEMODE: 755 ===",
		"=== FILEOWNER: 0:0 ===",
		"/usr/local/bin/app-b: go1.22.0",
		"\tpath\tgithub.com/orgB/app-b",
		"\tmod\tgithub.com/orgB/app-b\t(devel)",
		"\tdep\tgolang.org/x/crypto\tv0.20.0",
		"\tbuild\tCGO_ENABLED=0",
		"\tbuild\tvcs=git",
		"\tbuild\tvcs.revision=2222222222222222222222222222222222222222",
		"",
	}, "\n")

	reads := 0
	gw := &recordingRebuildGateway{
		fakeGatewayClient: fakeGatewayClient{
			ref: &fakeGatewayReference{
				files: map[string][]byte{
					"/copa-detect/binaries.txt": []byte(detectorOutput),
				},
				reads: &reads,
			},
		},
		// Simulate denied credential for orgB while orgA succeeds.
		rejectAuthAttr: "copa-git-auth-1",
	}

	gm := &golangManager{
		config:              &buildkit.Config{Client: gw},
		gitAuth:             store,
		toolchainPatchLevel: "patch",
	}
	state := llb.Scratch()
	updates := unversioned.LangUpdatePackages{
		{Name: "golang.org/x/net", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
		{Name: "golang.org/x/crypto", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-b"},
	}

	_, failedPkgs, rebuildErr := gm.attemptBinaryRebuild(t.Context(), &state, updates, "v1.22.5")
	require.NoError(t, rebuildErr, "partial rebuild with 1/2 binaries succeeding should return partial state")

	// Failed packages must be the exact report package names belonging to app-b
	// (including stdlib), NOT app-a's patched golang.org/x/net and NOT binary paths.
	assert.Equal(t, []string{"golang.org/x/crypto", "stdlib"}, failedPkgs)
	assert.NotContains(t, failedPkgs, "golang.org/x/net")
	assert.NotContains(t, failedPkgs, "/usr/local/bin/app-b")

	// Verify both per-binary solves ran with Evaluate: true and used distinct opaque secret IDs
	// (the second solve builds on the first binary's state, so it carries both secret IDs).
	var evalCount int
	seenSecrets := map[string]struct{}{}
	for _, req := range gw.solveReqs {
		if !req.Evaluate {
			continue
		}
		evalCount++
		for _, dt := range req.Definition.Def {
			var op pb.Op
			require.NoError(t, op.UnmarshalVT(dt))
			if src := op.GetSource(); src != nil && strings.HasPrefix(src.Identifier, "git://") {
				seenSecrets[src.Attrs[pb.AttrAuthTokenSecret]] = struct{}{}
				assert.Equal(t, "true", src.Attrs[pb.AttrGitSkipSubmodules])
			}
			// Ensure no credential secret mount is ever attached to an ExecOp (llb.Run).
			if execOp := op.GetExec(); execOp != nil {
				assert.Empty(t, execOp.Secretenv)
				for _, m := range execOp.Mounts {
					assert.NotEqual(t, pb.MountType_SECRET, m.MountType)
				}
			}
		}
	}
	assert.Equal(t, 2, evalCount, "both binary verification solves must set Evaluate: true")
	assert.Contains(t, seenSecrets, "copa-git-auth-0")
	assert.Contains(t, seenSecrets, "copa-git-auth-1")
	assert.Len(t, seenSecrets, 2)
}

func TestBuildUpdateMapForBinaryPreservesPerBinaryVersions(t *testing.T) {
	updates := unversioned.LangUpdatePackages{
		{Name: "golang.org/x/net", FixedVersion: "v0.25.0", PkgPath: "/usr/local/bin/app-a"},
		{Name: "golang.org/x/net", FixedVersion: "v0.23.0", PkgPath: "/usr/local/bin/app-b"},
	}

	mapA := buildUpdateMapForBinary(updates, "/usr/local/bin/app-a", nil)
	mapB := buildUpdateMapForBinary(updates, "/usr/local/bin/app-b", nil)

	assert.Equal(t, map[string]string{"golang.org/x/net": "v0.25.0"}, mapA)
	assert.Equal(t, map[string]string{"golang.org/x/net": "v0.23.0"}, mapB)

	// When both an unscoped entry (higher version) and a binary-scoped entry
	// (lower version) match the same binary, the highest fixed version must win.
	mixed := unversioned.LangUpdatePackages{
		{Name: "golang.org/x/net", FixedVersion: "v0.30.0"},
		{Name: "golang.org/x/net", FixedVersion: "v0.25.0", PkgPath: "/usr/local/bin/app-a"},
	}
	mapMixed := buildUpdateMapForBinary(mixed, "/usr/local/bin/app-a", map[string]string{"golang.org/x/net": "v0.20.0"})
	assert.Equal(t, map[string]string{"golang.org/x/net": "v0.30.0"}, mapMixed)
}

func TestUpgradePackagesPropagatesPartialFailureWithGitAuth(t *testing.T) {
	t.Setenv("TEST_PARTIAL_PROP_A", "tok-a")
	t.Setenv("TEST_PARTIAL_PROP_B", "tok-b")

	store, err := gitauth.ParseSpecs([]string{
		"github.com/orgA/=token:env:TEST_PARTIAL_PROP_A",
		"github.com/orgB/=token:env:TEST_PARTIAL_PROP_B",
	})
	require.NoError(t, err)

	detectorOutput := strings.Join([]string{
		"=== BINARY: /usr/local/bin/app-a ===",
		"=== FILEMODE: 755 ===",
		"=== FILEOWNER: 0:0 ===",
		"/usr/local/bin/app-a: go1.22.0",
		"\tpath\tgithub.com/orgA/app-a",
		"\tmod\tgithub.com/orgA/app-a\t(devel)",
		"\tdep\tgolang.org/x/net\tv0.20.0",
		"\tbuild\tCGO_ENABLED=0",
		"\tbuild\tvcs=git",
		"\tbuild\tvcs.revision=1111111111111111111111111111111111111111",
		"",
		"=== BINARY: /usr/local/bin/app-b ===",
		"=== FILEMODE: 755 ===",
		"=== FILEOWNER: 0:0 ===",
		"/usr/local/bin/app-b: go1.22.0",
		"\tpath\tgithub.com/orgB/app-b",
		"\tmod\tgithub.com/orgB/app-b\t(devel)",
		"\tdep\tgolang.org/x/crypto\tv0.20.0",
		"\tbuild\tCGO_ENABLED=0",
		"\tbuild\tvcs=git",
		"\tbuild\tvcs.revision=2222222222222222222222222222222222222222",
		"",
	}, "\n")

	reads := 0
	gw := &recordingRebuildGateway{
		fakeGatewayClient: fakeGatewayClient{
			ref: &fakeGatewayReference{
				files: map[string][]byte{"/copa-detect/binaries.txt": []byte(detectorOutput)},
				reads: &reads,
			},
		},
		rejectAuthAttr: "copa-git-auth-1",
	}

	gm := &golangManager{
		config:  &buildkit.Config{Client: gw},
		gitAuth: store,
	}
	state := llb.Scratch()
	updates := unversioned.LangUpdatePackages{
		{Name: "golang.org/x/net", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
		{Name: "golang.org/x/crypto", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-b"},
	}

	// Without ignoreErrors, partial failure with --git-auth must return an error.
	_, failedPkgs, upgradeErr := gm.upgradePackages(t.Context(), &state, updates, false, "")
	require.Error(t, upgradeErr)
	assert.Contains(t, upgradeErr.Error(), "partial Go binary rebuild failed")
	assert.Equal(t, []string{"golang.org/x/crypto"}, failedPkgs)

	// With ignoreErrors, partial output is preserved and failedPkgs still excludes app-b's package.
	_, failedIgnored, ignoredErr := gm.upgradePackages(t.Context(), &state, updates, true, "")
	require.NoError(t, ignoredErr)
	assert.Equal(t, []string{"golang.org/x/crypto"}, failedIgnored)
}

func TestGoModFallbackPreservesNonStdlibGoBinaryFailures(t *testing.T) {
	appGoMod := []byte("module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/net v0.25.0\n")
	files := map[string][]byte{
		goCheckFile:     []byte("ok\n"),
		goModDetectFile: []byte("/app\n"),
		"/app/go.mod":   appGoMod,
	}
	reads := 0
	gw := &fakeGatewayClient{ref: &fakeGatewayReference{files: files, reads: &reads}}
	gm := &golangManager{config: &buildkit.Config{Client: gw}}
	state := llb.Scratch()
	manifest := &unversioned.UpdateManifest{
		LangUpdates: unversioned.LangUpdatePackages{
			{Name: "golang.org/x/net", InstalledVersion: "v0.20.0", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/app/server"},
			{Name: "golang.org/x/net", InstalledVersion: "v0.20.0", FixedVersion: "v0.25.0", Type: utils.GoModules, PkgPath: "/app/go.mod"},
		},
	}

	// Binary detection fails -> falls back to go.mod update which succeeds for go.mod,
	// but the unchanged gobinary package must still be reported as failed so VEX
	// does not mark the unpatched binary fixed.
	_, failedPkgs, err := gm.InstallUpdates(t.Context(), &state, manifest, false)
	require.NoError(t, err)
	assert.Contains(t, failedPkgs, "golang.org/x/net")
}

func TestAttemptBinaryRebuildReportsMissedDetectedBinariesAndStdlibOptOut(t *testing.T) {
	t.Run("missed reported binary is excluded from VEX", func(t *testing.T) {
		detectorOutput := strings.Join([]string{
			"=== BINARY: /usr/local/bin/app-a ===",
			"=== FILEMODE: 755 ===",
			"=== FILEOWNER: 0:0 ===",
			"/usr/local/bin/app-a: go1.22.0",
			"\tpath\tgithub.com/orgA/app-a",
			"\tmod\tgithub.com/orgA/app-a\t(devel)",
			"\tdep\tgolang.org/x/net\tv0.20.0",
			"\tbuild\tCGO_ENABLED=0",
			"\tbuild\tvcs=git",
			"\tbuild\tvcs.revision=1111111111111111111111111111111111111111",
			"",
		}, "\n")

		reads := 0
		gw := &recordingRebuildGateway{
			fakeGatewayClient: fakeGatewayClient{
				ref: &fakeGatewayReference{
					files: map[string][]byte{"/copa-detect/binaries.txt": []byte(detectorOutput)},
					reads: &reads,
				},
			},
		}
		gm := &golangManager{
			config:              &buildkit.Config{Client: gw},
			goBinaryPaths:       []string{"/usr/local/bin/app-a", "/custom/dir/missed-bin"},
			goStdlibBinaryPaths: []string{"/usr/local/bin/app-a"},
			toolchainPatchLevel: "patch",
		}
		state := llb.Scratch()
		updates := unversioned.LangUpdatePackages{
			{Name: "golang.org/x/net", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
			{Name: "golang.org/x/crypto", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/custom/dir/missed-bin"},
		}

		// app-a has the only stdlib finding and rebuilds; missed-bin only has x/crypto,
		// so stdlib must NOT be marked failed because of missed-bin.
		_, failedPkgs, err := gm.attemptBinaryRebuild(t.Context(), &state, updates, "v1.22.5")
		require.NoError(t, err)
		assert.Equal(t, []string{"golang.org/x/crypto"}, failedPkgs)
	})

	t.Run("stdlib without toolchain-patch-level is reported as unpatched on failure", func(t *testing.T) {
		t.Setenv("TEST_STDLIB_OPTOUT_TOK", "tok")
		store, err := gitauth.ParseSpecs([]string{"github.com/orgA/=token:env:TEST_STDLIB_OPTOUT_TOK"})
		require.NoError(t, err)

		reads := 0
		gw := &fakeGatewayClient{ref: &fakeGatewayReference{files: map[string][]byte{}, reads: &reads}}
		gm := &golangManager{
			config:  &buildkit.Config{Client: gw},
			gitAuth: store,
		}
		state := llb.Scratch()
		manifest := &unversioned.UpdateManifest{
			LangUpdates: unversioned.LangUpdatePackages{
				{Name: "stdlib", InstalledVersion: "v1.22.0", FixedVersion: "v1.22.5", Type: utils.GoBinary, PkgPath: "/app/bin"},
				{Name: "golang.org/x/net", InstalledVersion: "v0.20.0", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/app/bin"},
			},
		}

		_, failedPkgs, installErr := gm.InstallUpdates(t.Context(), &state, manifest, true)
		require.NoError(t, installErr)
		assert.Contains(t, failedPkgs, "stdlib")
		assert.Contains(t, failedPkgs, "golang.org/x/net")
	})

	t.Run("stdlib opt-out preserved when other updates have no eligible fixed version", func(t *testing.T) {
		gm := &golangManager{config: &buildkit.Config{}}
		state := llb.Scratch()
		manifest := &unversioned.UpdateManifest{
			LangUpdates: unversioned.LangUpdatePackages{
				{Name: "stdlib", InstalledVersion: "v1.22.0", FixedVersion: "v1.22.5", Type: utils.GoBinary, PkgPath: "/app/bin"},
				{Name: "golang.org/x/net", InstalledVersion: "v0.20.0", FixedVersion: "", Type: utils.GoBinary, PkgPath: "/app/bin"},
			},
		}

		_, failedPkgs, installErr := gm.InstallUpdates(t.Context(), &state, manifest, false)
		require.NoError(t, installErr)
		assert.Equal(t, []string{"stdlib"}, failedPkgs)
	})

	t.Run("uncovered gomod, k8s.io/kubernetes, and main-module entries excluded from VEX", func(t *testing.T) {
		detectorOutput := strings.Join([]string{
			"=== BINARY: /usr/local/bin/app-a ===",
			"=== FILEMODE: 755 ===",
			"=== FILEOWNER: 0:0 ===",
			"/usr/local/bin/app-a: go1.22.0",
			"\tpath\tgithub.com/orgA/app-a",
			"\tmod\tgithub.com/orgA/app-a\t(devel)",
			"\tdep\tgolang.org/x/net\tv0.20.0",
			"\tbuild\tCGO_ENABLED=0",
			"\tbuild\tvcs=git",
			"\tbuild\tvcs.revision=1111111111111111111111111111111111111111",
			"",
		}, "\n")

		reads := 0
		gw := &recordingRebuildGateway{
			fakeGatewayClient: fakeGatewayClient{
				ref: &fakeGatewayReference{
					files: map[string][]byte{"/copa-detect/binaries.txt": []byte(detectorOutput)},
					reads: &reads,
				},
			},
		}
		gm := &golangManager{config: &buildkit.Config{Client: gw}}
		state := llb.Scratch()
		updates := unversioned.LangUpdatePackages{
			{Name: "golang.org/x/net", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
			{Name: "github.com/orgA/app-a", FixedVersion: "v1.2.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
			{Name: "k8s.io/kubernetes", FixedVersion: "v1.30.0", Type: utils.GoBinary, PkgPath: "/usr/local/bin/app-a"},
			{Name: "golang.org/x/text", FixedVersion: "v0.16.0", Type: utils.GoModules, PkgPath: "/app/go.mod"},
		}

		_, failedPkgs, err := gm.attemptBinaryRebuild(t.Context(), &state, updates, "")
		require.NoError(t, err)
		assert.Equal(t, []string{"github.com/orgA/app-a", "golang.org/x/text", "k8s.io/kubernetes"}, failedPkgs)
	})

	t.Run("go.mod fallback preserves stdlib as failed under ignore-errors", func(t *testing.T) {
		reads := 0
		gw := &fakeGatewayClient{ref: &fakeGatewayReference{files: map[string][]byte{}, reads: &reads}}
		gm := &golangManager{
			config:              &buildkit.Config{Client: gw},
			toolchainPatchLevel: "patch",
		}
		state := llb.Scratch()
		manifest := &unversioned.UpdateManifest{
			LangUpdates: unversioned.LangUpdatePackages{
				{Name: "stdlib", InstalledVersion: "v1.22.0", FixedVersion: "v1.22.5", Type: utils.GoBinary, PkgPath: "/app/bin"},
				{Name: "golang.org/x/net", InstalledVersion: "v0.20.0", FixedVersion: "v0.25.0", Type: utils.GoBinary, PkgPath: "/app/bin"},
			},
		}

		_, failedPkgs, err := gm.InstallUpdates(t.Context(), &state, manifest, true)
		require.NoError(t, err)
		assert.Contains(t, failedPkgs, "stdlib")
		assert.Contains(t, failedPkgs, "golang.org/x/net")
	})

	t.Run("pathless gobinary entry remains unpatched when another binary skips it as main module", func(t *testing.T) {
		detectorOutput := strings.Join([]string{
			"=== BINARY: /usr/local/bin/app-a ===",
			"=== FILEMODE: 755 ===",
			"=== FILEOWNER: 0:0 ===",
			"/usr/local/bin/app-a: go1.22.0",
			"\tpath\tgithub.com/orgA/shared",
			"\tmod\tgithub.com/orgA/shared\t(devel)",
			"\tbuild\tCGO_ENABLED=0",
			"\tbuild\tvcs=git",
			"\tbuild\tvcs.revision=1111111111111111111111111111111111111111",
			"",
			"=== BINARY: /usr/local/bin/app-b ===",
			"=== FILEMODE: 755 ===",
			"=== FILEOWNER: 0:0 ===",
			"/usr/local/bin/app-b: go1.22.0",
			"\tpath\tgithub.com/orgB/consumer",
			"\tmod\tgithub.com/orgB/consumer\t(devel)",
			"\tdep\tgithub.com/orgA/shared\tv1.0.0",
			"\tbuild\tCGO_ENABLED=0",
			"\tbuild\tvcs=git",
			"\tbuild\tvcs.revision=2222222222222222222222222222222222222222",
			"",
		}, "\n")

		reads := 0
		gw := &recordingRebuildGateway{
			fakeGatewayClient: fakeGatewayClient{
				ref: &fakeGatewayReference{
					files: map[string][]byte{"/copa-detect/binaries.txt": []byte(detectorOutput)},
					reads: &reads,
				},
			},
		}
		gm := &golangManager{config: &buildkit.Config{Client: gw}}
		state := llb.Scratch()
		manifest := &unversioned.UpdateManifest{
			LangUpdates: unversioned.LangUpdatePackages{
				{Name: "github.com/orgA/shared", InstalledVersion: "v1.0.0", FixedVersion: "v1.1.0", Type: utils.GoBinary},
			},
		}

		_, failedPkgs, err := gm.InstallUpdates(t.Context(), &state, manifest, false)
		require.NoError(t, err)
		assert.Equal(t, []string{"github.com/orgA/shared"}, failedPkgs)
	})
}

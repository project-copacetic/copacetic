package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

func offlineLifecycleClient(t *testing.T) {
	t.Helper()
	old := bkNewClient
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) { return nil, errors.New("no BuildKit") }
	t.Cleanup(func() { bkNewClient = old })
}

func readLifecycleResults(t *testing.T, run *lifecycle.Run) []lifecycle.Result {
	t.Helper()
	name := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, run.Write(name))
	data, err := os.ReadFile(name)
	require.NoError(t, err)
	var report struct{ Results []lifecycle.Result }
	require.NoError(t, json.Unmarshal(data, &report))
	return report.Results
}

func TestLifecycleProviderConflictPrecedesAllPlatformWorkers(t *testing.T) {
	offlineLifecycleClient(t)
	root, _, _ := writeTwoPlatformLayout(t)
	source, err := ocilayout.Open(t.Context(), root, "", "")
	require.NoError(t, err)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprintf(w, `{"result":{"isEol":%t,"eolFrom":"null"}}`, r.URL.Path == "/ubuntu/releases/20.04")
	}))
	defer server.Close()
	// The custom source disagrees with the mirror. Neither it nor --ignore-errors
	// may overrule the confirmed EOL on the second, empty-report platform.
	dir := t.TempDir()
	plugin := filepath.Join(dir, "copa-lifecycle-vendor")
	require.NoError(t, os.WriteFile(plugin, []byte(`#!/bin/sh
cat >/dev/null
echo '{"apiVersion":"v1alpha1","findings":[{"id":"c1","status":"supported","scope":"vendor"}]}'
`), 0o600))
	require.NoError(t, os.Chmod(plugin, 0o700))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	providers, err := lifecycle.NewRun([]string{"endoflife,vendor"}, server.URL, true)
	require.NoError(t, err)
	opts := &types.Options{
		OCISource: source, OCIDir: filepath.Join(t.TempDir(), "out"), Report: t.TempDir(),
		Scanner: "trivy", PkgTypes: "os", Timeout: time.Minute, ExitOnEOL: true, IgnoreError: true, Lifecycle: providers,
	}
	var platforms []types.PatchPlatform
	for i, arch := range []string{"amd64", "arm64"} {
		file := filepath.Join(opts.Report, arch+".json")
		results := "[]"
		if i == 0 {
			results = `[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[{"PkgName":"libc6","InstalledVersion":"1","FixedVersion":"2","VulnerabilityID":"CVE-2099-1"}]}]`
		}
		id, err := source.PlatformConfigDigest(t.Context(), &ispec.Platform{OS: "linux", Architecture: arch})
		require.NoError(t, err)
		data := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":"%s","OS":{"Family":"ubuntu","Name":"%s"},"ImageConfig":{"architecture":"%s","os":"linux"}},"Results":%s}`,
			id, []string{"24.04", "20.04"}[i], arch, results)
		require.NoError(t, os.WriteFile(file, []byte(data), 0o600))
		platforms = append(platforms, types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: arch}, ReportFile: file})
	}
	old := patchPlatformImage
	t.Cleanup(func() { patchPlatformImage = old })
	var workers atomic.Int32
	patchPlatformImage = func(context.Context, *types.Options, types.PatchPlatform, bool, chan<- *client.SolveStatus,
		*unversioned.UpdateManifest, string, string, map[string]string, digest.Digest,
	) (*types.PatchResult, error) {
		workers.Add(1)
		return nil, errors.New("unexpected worker")
	}
	err = patchPreparedMultiPlatformImage(t.Context(), opts, platforms)
	require.ErrorContains(t, err, "EOL operating system: ubuntu 20.04 (linux/arm64)")
	require.Zero(t, workers.Load())
	require.EqualValues(t, 2, calls.Load())
	require.NoDirExists(t, opts.OCIDir)
	results := readLifecycleResults(t, opts.Lifecycle)
	require.Len(t, results, 2)
	require.Equal(t, lifecycle.Supported, results[0].OSStatus())
	require.Equal(t, lifecycle.EOL, results[1].OSStatus())
	require.Equal(t, lifecycle.NotInspected, results[1].Inspection)
	require.Len(t, results[1].Findings, 2)
}

func TestLifecycleEmptyReportWithoutBuildKit(t *testing.T) {
	offlineLifecycleClient(t)
	source := openSolveTestSource(t)
	for _, test := range []struct {
		name           string
		exit, disabled bool
	}{{"warn", false, false}, {"block", true, false}, {"disabled", false, true}} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
			defer server.Close()
			names := []string{"endoflife"}
			if test.disabled {
				names = []string{"none"}
			}
			providers, err := lifecycle.NewRun(names, server.URL, test.exit)
			require.NoError(t, err)
			opts := &types.Options{
				OCISource: source, PatchedTag: "example.org/a:b", PkgTypes: "os", Report: "already parsed",
				Timeout: time.Minute, Lifecycle: providers, ExitOnEOL: test.exit,
			}
			platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
			id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
			require.NoError(t, err)
			updates := &unversioned.UpdateManifest{ImageID: id.String(), Metadata: unversioned.Metadata{
				Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "rhel", Version: "7.1"},
			}}
			_, err = patchSingleArchImageWithUpdates(t.Context(), opts, platform, false, nil, updates)
			if test.exit {
				require.ErrorContains(t, err, "EOL operating system: rhel 7.1")
			} else {
				require.ErrorIs(t, err, types.ErrNoUpdatesFound)
			}
			results := readLifecycleResults(t, opts.Lifecycle)
			require.Len(t, results, 1)
			if test.disabled {
				require.Equal(t, lifecycle.Disabled, results[0].Inspection)
				require.Zero(t, calls.Load())
			} else {
				require.Equal(t, lifecycle.NotInspected, results[0].Inspection)
				require.EqualValues(t, 1, calls.Load())
			}
		})
	}
}

func TestLifecyclePluginChecksVerifiedReportFamily(t *testing.T) {
	offlineLifecycleClient(t)
	source := openSolveTestSource(t)
	platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
	require.NoError(t, err)
	var streamLookup atomic.Bool
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/centos-stream/releases/9" {
			streamLookup.Store(true)
			fmt.Fprint(w, `{"result":{"isEol":false}}`)
			return
		}
		t.Errorf("unexpected built-in lookup %s", r.URL.Path)
	}))
	defer mirror.Close()
	dir := t.TempDir()
	plugin := filepath.Join(dir, "copa-lifecycle-vendor")
	require.NoError(t, os.WriteFile(plugin, []byte(`#!/bin/sh
cat > "$PLUGIN_REQUEST"
echo '{"apiVersion":"v1alpha1","findings":[{"id":"c1","status":"eol","scope":"vendor"}]}'
`), 0o600))
	require.NoError(t, os.Chmod(plugin, 0o700))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct{ name, family, imageID, arch, want string }{
		{"CentOS Stream", "centos-stream", id.String(), "amd64", "centos-stream"},
		{"custom family", " Wolfi ", id.String(), "amd64", "wolfi"},
		{"not a display name", "notubuntu", id.String(), "amd64", "notubuntu"},
		{"stale report", "wolfi", digest.FromString("other").String(), "amd64", ""},
		{"wrong platform", "wolfi", id.String(), "arm64", ""},
		{"not an identifier", "../custom", id.String(), "amd64", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := filepath.Join(t.TempDir(), "request.json")
			t.Setenv("PLUGIN_REQUEST", request)
			run, err := lifecycle.NewRun([]string{"endoflife,vendor"}, mirror.URL, true)
			require.NoError(t, err)
			opts := &types.Options{OCISource: source, Lifecycle: run, ExitOnEOL: true, IgnoreError: true, Timeout: time.Minute}
			report := &unversioned.UpdateManifest{ImageID: tc.imageID, Metadata: unversioned.Metadata{
				Config: unversioned.Config{OS: "linux", Arch: tc.arch},
				OS:     unversioned.OS{Type: tc.family, Version: "9"},
			}}
			err = lifecyclePreflight(t.Context(), opts, nil, lifecycleTargets{{platform: &platform, updates: report}})
			require.Equal(t, tc.want == "centos-stream", streamLookup.Swap(false))
			if tc.want == "" {
				require.NoError(t, err)
				require.NoFileExists(t, request)
				return
			}
			require.ErrorIs(t, err, types.ErrLifecyclePolicy)
			data, err := os.ReadFile(request)
			require.NoError(t, err)
			var batch lifecycle.Batch
			require.NoError(t, json.Unmarshal(data, &batch))
			require.Equal(t, &lifecycle.Distribution{ID: tc.want, Version: "9"}, batch.Distribution)
			require.Len(t, batch.Components, 1)
			require.Equal(t, tc.want, batch.Components[0].Name)
		})
	}
}

func TestLifecycleBudgetAndPreservation(t *testing.T) {
	require.Equal(t, 30*time.Second, lifecycleTimeout(time.Hour))
	require.Equal(t, time.Second, lifecycleTimeout(10*time.Second))
	providers, err := lifecycle.NewRun([]string{"none"}, "", false)
	require.NoError(t, err)
	opts := &types.Options{Lifecycle: providers}
	platforms := []types.PatchPlatform{
		{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}, ShouldPreserve: true},
		{Platform: ispec.Platform{OS: "windows", Architecture: "amd64"}, ShouldPreserve: true},
		{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
	}
	require.NoError(t, preflightPlatformLifecycle(t.Context(), opts, platforms, nil))
	results := readLifecycleResults(t, opts.Lifecycle)
	require.Len(t, results, 1)
	require.Equal(t, "linux/amd64", results[0].Platform)
}

func TestLifecycleDeadlineRetainsCompletedOSCheck(t *testing.T) {
	offlineLifecycleClient(t)
	root, _, _ := writeTwoPlatformLayout(t)
	source, err := ocilayout.Open(t.Context(), root, "", "")
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/debian/releases/9" {
			fmt.Fprint(w, `{"result":{"isEol":true}}`)
			return
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	for _, parentDeadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("parentDeadline=%t", parentDeadline), func(t *testing.T) {
			opts := &types.Options{OCISource: source, Timeout: 3 * time.Second, ExitOnEOL: true, EOLAPIBaseURL: server.URL}
			var targets []*lifecycleTarget
			for _, v := range []struct{ arch, version string }{{"amd64", "12"}, {"arm64", "9"}} {
				platform := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: v.arch}}
				id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
				require.NoError(t, err)
				targets = append(targets, &lifecycleTarget{
					platform: platform,
					updates: &unversioned.UpdateManifest{ImageID: id.String(), Metadata: unversioned.Metadata{
						Config: unversioned.Config{OS: "linux", Arch: v.arch}, OS: unversioned.OS{Type: "debian", Version: v.version},
					}},
				})
			}
			ctx := t.Context()
			if parentDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			}
			err := lifecyclePreflight(ctx, opts, nil, targets)
			require.ErrorIs(t, err, types.ErrLifecyclePolicy)
			require.Equal(t, parentDeadline, errors.Is(err, context.DeadlineExceeded))
			require.ErrorContains(t, err, "EOL operating system: debian 9")
		})
	}
}

func TestLifecycleUnverifiedReportCannotBlockInput(t *testing.T) {
	offlineLifecycleClient(t)
	source := openSolveTestSource(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	for _, id := range []string{"", digest.FromString("stale").String()} {
		opts := &types.Options{Timeout: time.Minute, OCISource: source, ExitOnEOL: true, EOLAPIBaseURL: server.URL}
		target := &lifecycleTarget{
			platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
			updates:  &unversioned.UpdateManifest{ImageID: id, Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}}},
		}
		require.NoError(t, lifecyclePreflight(t.Context(), opts, nil, []*lifecycleTarget{target}))
	}
	require.Zero(t, calls.Load())
}

type lifecycleBuild struct{ client gw.Client }

//nolint:gocritic // The BuildKit interface passes SolveOpt by value.
func (b lifecycleBuild) Build(ctx context.Context, opts client.SolveOpt, _ string, fn gw.BuildFunc, _ chan *client.SolveStatus) (*client.SolveResponse, error) {
	if len(opts.Exports) > 0 {
		return nil, errors.New("preflight may not export")
	}
	_, err := fn(ctx, b.client)
	return nil, err
}

func TestLifecycleInputPreparedBeforeBudget(t *testing.T) {
	source := openSolveTestSource(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	previous := utils.GetEOLAPIBaseURL()
	utils.SetEOLAPIBaseURL(server.URL)
	t.Cleanup(func() { utils.SetEOLAPIBaseURL(previous) })
	opts := &types.Options{Timeout: time.Minute, OCISource: source, ExitOnEOL: true}
	platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	gateway := new(mocks.MockGWClient)
	ref := new(mocks.MockReference)
	res := gw.NewResult()
	res.SetRef(ref)
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return("", source.Descriptor.Digest, cfg, nil)
	// Even a cold solve uses the patch deadline. Only subsequent metadata reads
	// and lookups use the shorter lifecycle deadline.
	parent, cancel := context.WithTimeout(t.Context(), opts.Timeout)
	defer cancel()
	deadline, _ := parent.Deadline()
	patchBudget := mock.MatchedBy(func(ctx context.Context) bool { d, _ := ctx.Deadline(); return d.Equal(deadline) })
	checkBudget := mock.MatchedBy(func(ctx context.Context) bool {
		d, ok := ctx.Deadline()
		return ok && time.Until(d) <= lifecycleTimeout(opts.Timeout)
	})
	gateway.On("Solve", patchBudget, mock.Anything).Return(res, nil).Once()
	gateway.On("Solve", checkBudget, mock.Anything).Return(res, nil)
	data := []byte("ID=ubuntu\nVERSION_ID=20.04\n")
	ref.On("StatFile", checkBudget, gw.StatRequest{Path: "/etc/os-release"}).Return(&fstypes.Stat{Size: int64(len(data))}, nil)
	ref.On("ReadFile", checkBudget, mock.Anything).Return(data, nil)
	err := lifecyclePreflight(parent, opts, lifecycleBuild{gateway}, []*lifecycleTarget{{platform: &platform}})
	require.ErrorIs(t, err, types.ErrLifecyclePolicy)
	gateway.AssertExpectations(t)
	ref.AssertExpectations(t)
}

func TestLifecycleSlowEmptyReportStillChecksVerifiedOS(t *testing.T) {
	source := openSolveTestSource(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	opts := &types.Options{Timeout: 4 * time.Second, OCISource: source, ExitOnEOL: true, EOLAPIBaseURL: server.URL}
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	gateway := new(mocks.MockGWClient)
	gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return("", source.Descriptor.Digest, cfg, nil)
	gateway.On("Solve", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		ctx, ok := args.Get(0).(context.Context)
		if ok {
			<-ctx.Done()
		}
	}).Return((*gw.Result)(nil), context.DeadlineExceeded)
	target := &lifecycleTarget{
		platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		updates: &unversioned.UpdateManifest{
			ImageID:  digest.FromBytes(cfg).String(),
			Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}},
		},
	}
	parent, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// A required sibling consumes its full patch deadline. The empty
	// report must still be checked in time to retain the rejection.
	sibling := &lifecycleTarget{platform: target.platform}
	fixable := *target.updates
	fixable.OSUpdates = unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}}
	stalled := &lifecycleTarget{platform: target.platform, updates: &fixable}
	err := lifecyclePreflight(parent, opts, lifecycleBuild{gateway}, []*lifecycleTarget{target, sibling, stalled})
	require.ErrorIs(t, stalled.policy, types.ErrLifecyclePolicy)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, types.ErrLifecyclePolicy)
	require.ErrorIs(t, target.policy, types.ErrLifecyclePolicy)
	require.False(t, target.nativeChisel)
}

func TestLifecycleNativeChiselIsNotAnImageWidePolicy(t *testing.T) {
	source := openSolveTestSource(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()

	opts := &types.Options{Timeout: time.Minute, OCISource: source, IgnoreError: true, ExitOnEOL: true, EOLAPIBaseURL: server.URL}
	gateway, ref := nativeChiselOSReleaseClient(t, []byte("ID=ubuntu\nVERSION_ID=20.04\n"), nil)
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return("", source.Descriptor.Digest, cfg, nil)
	target := &lifecycleTarget{platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, updates: &unversioned.UpdateManifest{}}
	err := lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, []*lifecycleTarget{target})
	require.True(t, target.nativeChisel, "the worker must retain the targeted Chisel rejection")
	require.ErrorIs(t, err, types.ErrLifecyclePolicy)
	gateway.AssertExpectations(t)
	ref.AssertExpectations(t)
}

func TestLifecycleChiselOverrideDoesNotReplaceInputOS(t *testing.T) {
	for _, version := range []string{"20.04", ""} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"result":{"isEol":%t}}`, r.URL.Path == "/ubuntu/releases/20.04")
		}))
		t.Cleanup(server.Close)
		opts := &types.Options{ChiselRelease: "ubuntu-24.04", EOLAPIBaseURL: server.URL, ExitOnEOL: true}
		gateway := new(mocks.MockGWClient)
		ref := new(mocks.MockReference)
		gateway.On("Solve", mock.Anything, mock.Anything).Return(&gw.Result{Ref: ref}, nil)
		ref.On("StatFile", mock.Anything, mock.Anything).Return(&fstypes.Stat{Size: 32}, nil)
		ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte("ID=ubuntu\nVERSION_ID="+version+"\n"), nil)
		platform := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
		target := &lifecycleTarget{platform: platform, config: &buildkit.Config{Platform: &platform.Platform}}
		target.resolveOS(t.Context(), gateway, opts, nil)
		if version == "" {
			require.NoError(t, target.policy, "a patch override is not OS evidence")
		} else {
			require.ErrorIs(t, target.policy, types.ErrLifecyclePolicy)
		}
	}
}

func TestLifecycleEmptyReportUsesOneBoundedConnection(t *testing.T) {
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	calls := 0
	bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
		calls++
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.LessOrEqual(t, time.Until(deadline), time.Second)
		return nil, context.DeadlineExceeded
	}
	opts := &types.Options{OCISource: openSolveTestSource(t), PatchedTag: "example.org/a:b", Report: "parsed", PkgTypes: "os", ExitOnEOL: true, Timeout: 10 * time.Second}
	platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	for _, multi := range []bool{false, true} {
		_, err := patchSingleArchImageWithUpdates(t.Context(), opts, platform, multi, nil, &unversioned.UpdateManifest{})
		require.ErrorIs(t, err, types.ErrNoUpdatesFound)
		require.Equal(t, 1, calls, "a platform worker must not retry a completed preflight")
	}
}

func TestLifecycleAdvisoryPreservesChiselDeadline(t *testing.T) {
	run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
	require.NoError(t, err)
	opts := &types.Options{OCISource: openSolveTestSource(t), PatchedTag: "example.org/a:b", Report: "parsed", PkgTypes: "os", Lifecycle: run, Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), opts.Timeout)
	defer cancel()
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	var deadlines []time.Time
	bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
		d, _ := ctx.Deadline()
		deadlines = append(deadlines, d)
		return nil, context.DeadlineExceeded
	}
	platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	_, err = patchSingleArchImageWithUpdates(ctx, opts, platform, false, nil, &unversioned.UpdateManifest{})
	require.ErrorIs(t, err, types.ErrNoUpdatesFound)
	require.Len(t, deadlines, 2)
	patchDeadline, _ := ctx.Deadline()
	require.True(t, deadlines[0].Before(patchDeadline))
	require.Equal(t, patchDeadline, deadlines[1])
}

// Use an in-memory transport so the timeout checks can run entirely on
// the test clock, including the time reserved for the report fallback.
type lifecycleTestMirror struct{ atomic.Int32 }

func (m *lifecycleTestMirror) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if req.URL.String() != "https://mirror.invalid/products/ubuntu/releases/20.04" {
		return nil, errors.New("unexpected OS lookup")
	}
	m.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"result":{"isEol":true}}`))}, nil
}

func TestLifecycleSlowBuilderStillChecksVerifiedLayoutOS(t *testing.T) {
	for _, stage := range []string{"connection", "configuration", "unverified", "mixed"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source := openSolveTestSource(t)
				platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
				id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
				require.NoError(t, err)
				if stage == "unverified" {
					id = digest.FromString("different input")
				}
				var calls lifecycleTestMirror
				original := http.DefaultTransport
				http.DefaultTransport = &calls
				t.Cleanup(func() { http.DefaultTransport = original })
				opts := &types.Options{Timeout: 4 * time.Second, OCISource: source, ExitOnEOL: true, EOLAPIBaseURL: "https://mirror.invalid/products"}
				target := &lifecycleTarget{platform: &platform, updates: &unversioned.UpdateManifest{
					ImageID: id.String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}},
				}}
				var bk buildkitBuildClient
				if stage == "configuration" {
					gateway := new(mocks.MockGWClient)
					gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
						if ctx, ok := args.Get(0).(context.Context); ok {
							<-ctx.Done()
						}
					}).Return("", digest.Digest(""), []byte(nil), context.DeadlineExceeded).Once()
					bk = lifecycleBuild{gateway}
				} else {
					old := bkNewClient
					t.Cleanup(func() { bkNewClient = old })
					bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
						if stage == "mixed" {
							// A cold connection can outlast the entire optional check budget.
							select {
							case <-time.After(lifecycleTimeout(opts.Timeout) + 100*time.Millisecond):
								return nil, errors.New("builder unavailable")
							case <-ctx.Done():
								t.Fatal("required startup was cut short")
							}
						}
						<-ctx.Done()
						return nil, ctx.Err()
					}
				}
				targets := lifecycleTargets{target}
				if stage == "mixed" {
					targets = append(targets, &lifecycleTarget{
						platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}},
						updates:  &unversioned.UpdateManifest{OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}}},
					})
				}
				parent, cancel := context.WithTimeout(t.Context(), opts.Timeout)
				defer cancel()
				err = lifecyclePreflight(parent, opts, bk, targets)
				if stage == "unverified" {
					require.NoError(t, err)
					require.Zero(t, calls.Load())
					return
				}
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
				require.EqualValues(t, 1, calls.Load())
			})
		})
	}
}

func TestLifecycleSkipsUnsupportedTargetsBeforeBuildKit(t *testing.T) {
	opts := &types.Options{Image: "example.invalid/app:1", ExitOnEOL: true, Timeout: time.Minute}
	var targets lifecycleTargets
	for _, p := range []ispec.Platform{
		{OS: "freebsd", Architecture: "amd64"},
		{OS: "windows", Architecture: "amd64", OSVersion: "10.0.20348.6019"},
		{OS: "linux", Architecture: "loong64"},
	} {
		targets = append(targets, &lifecycleTarget{platform: &types.PatchPlatform{Platform: p}, image: opts.Image})
	}
	bk := new(recordingBuildClient)
	require.NoError(t, lifecyclePreflight(t.Context(), opts, bk, targets))
	require.Empty(t, bk.solveOpts, "unsupported inputs must not even start a BuildKit session")
}

func TestLifecyclePreservedUnsupportedPlatforms(t *testing.T) {
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		t.Fatal("preserved platforms must not connect to BuildKit")
		return nil, errors.New("unexpected client")
	}
	run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
	require.NoError(t, err)
	opts := &types.Options{Image: "example.invalid/app:1", Lifecycle: run, ExitOnEOL: true, Timeout: time.Minute}
	platforms := []types.PatchPlatform{
		{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}, ShouldPreserve: true},
		{Platform: ispec.Platform{OS: "unknown", Architecture: "unknown"}, ShouldPreserve: true},
		{Platform: ispec.Platform{OS: "linux", Architecture: "loong64"}, ShouldPreserve: true},
		{Platform: ispec.Platform{OS: "windows", Architecture: "amd64", OSVersion: "10.0.20348.6019"}, ShouldPreserve: true},
	}
	require.NoError(t, preflightPlatformLifecycle(t.Context(), opts, platforms, nil))
	results := readLifecycleResults(t, run)
	require.Len(t, results, 2, "omit unselected supported platforms and non-image entries")
	for i, want := range []string{"linux/loong64", "windows/amd64@10.0.20348.6019"} {
		r := results[i]
		require.Equal(t, want, r.Platform)
		require.Equal(t, lifecycle.NotInspected, r.Inspection)
		require.Equal(t, []string{"unsupported patch platform " + want}, r.Gaps)
		require.Empty(t, r.Components)
		require.Empty(t, r.Findings)
	}
}

func TestReportsDoNotEnablePreflight(t *testing.T) {
	bk := new(recordingBuildClient)
	for _, updates := range []*unversioned.UpdateManifest{nil, {}, {OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}}}} {
		target := &lifecycleTarget{platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, updates: updates}
		require.NoError(t, lifecyclePreflight(t.Context(), &types.Options{Timeout: time.Minute}, bk, lifecycleTargets{target}))
	}
	require.Empty(t, bk.solveOpts)
}

func TestLifecyclePrimesLocalChildBeforeOSRead(t *testing.T) {
	const image = "example.invalid/local:built"
	root, child := digest.FromString("local index"), digest.FromString("unnamed child")
	pinned := "example.invalid/local@" + child.String()
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	opts := &types.Options{Image: image, Timeout: time.Minute, ExitOnEOL: true, IgnoreError: true, EOLAPIBaseURL: "https://mirror.invalid/products"}
	var requests lifecycleTestMirror
	original := http.DefaultTransport
	http.DefaultTransport = &requests
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, tc := range []struct {
		name     string
		resolved digest.Digest
		readErr  error
		updates  *unversioned.UpdateManifest
		want     error
	}{
		{"index", root, nil, nil, types.ErrLifecyclePolicy},
		{"child", child, nil, nil, types.ErrLifecyclePolicy},
		{"moved tag", digest.FromString("moved"), nil, nil, errOriginIntegrity},
		{"moved tag with empty report", digest.FromString("moved"), nil, &unversioned.UpdateManifest{}, errOriginIntegrity},
		{"daemon unavailable", "", errors.New("daemon unavailable"), &unversioned.UpdateManifest{}, nil},
		{"digest unavailable", "", nil, &unversioned.UpdateManifest{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway := new(mocks.MockGWClient)
			prime := gateway.On("ResolveImageConfig", mock.Anything, image, mock.Anything).Return(image, tc.resolved, cfg, tc.readErr).Once()
			target := &lifecycleTarget{
				platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
				image:    pinned, localRoot: root, child: child, updates: tc.updates,
			}
			ref := new(mocks.MockReference)
			if tc.want == types.ErrLifecyclePolicy {
				gateway.On("ResolveImageConfig", mock.Anything, pinned, mock.Anything).Return(pinned, child, cfg, nil).NotBefore(prime)
				gateway.On("Solve", mock.Anything, mock.Anything).Return(&gw.Result{Ref: ref}, nil)
				data := []byte("ID=ubuntu\nVERSION_ID=20.04\n")
				ref.On("StatFile", mock.Anything, gw.StatRequest{Path: "/etc/os-release"}).Return(&fstypes.Stat{Size: int64(len(data))}, nil)
				ref.On("ReadFile", mock.Anything, mock.Anything).Return(data, nil)
			}
			err := lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
			require.ErrorIs(t, err, tc.want)
			if tc.want == errOriginIntegrity {
				require.ErrorContains(t, err, "local source changed after capture")
				require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
			}
			gateway.AssertExpectations(t)
			ref.AssertExpectations(t)
		})
	}
	require.EqualValues(t, 2, requests.Load())
}

func TestLifecycleWorkerValidationRetainsReportFallback(t *testing.T) {
	oldWorkers, oldClient, transport := listWorkers, bkNewClient, http.DefaultTransport
	t.Cleanup(func() { listWorkers, bkNewClient, http.DefaultTransport = oldWorkers, oldClient, transport })
	source := openSolveTestSource(t)
	platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
	require.NoError(t, err)
	var clientDeadline, workerDeadline time.Time
	bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
		clientDeadline, _ = ctx.Deadline()
		return client.New(ctx, "unix://"+t.TempDir()+"/offline.sock")
	}
	var requests lifecycleTestMirror
	http.DefaultTransport = &requests
	opts := &types.Options{
		OCISource: source, PatchedTag: "example.org/a:patched", Report: "parsed", PkgTypes: "os",
		Timeout: time.Minute, ExitOnEOL: true, EOLAPIBaseURL: "https://mirror.invalid/products",
	}
	updates := &unversioned.UpdateManifest{
		ImageID: id.String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}},
		OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}},
	}
	failure := errors.New("worker list unavailable")
	for _, stall := range []bool{false, true} {
		listWorkers = func(ctx context.Context, _ *client.Client) ([]*client.WorkerInfo, error) {
			if stall {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, failure
		}
		parent, cancel := context.WithTimeout(t.Context(), time.Second)
		result, err := patchSingleArchImageWithUpdates(parent, opts, platform, false, nil, updates)
		cancel()
		require.Nil(t, result)
		require.ErrorIs(t, err, types.ErrLifecyclePolicy)
		if stall {
			require.ErrorIs(t, err, context.DeadlineExceeded)
		} else {
			require.ErrorIs(t, err, failure)
		}
	}
	require.EqualValues(t, 2, requests.Load())

	// Multi-platform workers already passed the image-wide check. Neither
	// connection nor worker discovery needs a second fallback window.
	parent, cancel := context.WithTimeout(t.Context(), opts.Timeout)
	defer cancel()
	deadline, _ := parent.Deadline()
	listWorkers = func(ctx context.Context, _ *client.Client) ([]*client.WorkerInfo, error) {
		workerDeadline, _ = ctx.Deadline()
		return nil, failure
	}
	_, err = patchSingleArchImageWithUpdates(parent, opts, platform, true, nil, updates)
	require.ErrorIs(t, err, failure)
	require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
	require.Equal(t, deadline, clientDeadline)
	require.Equal(t, deadline, workerDeadline)
	require.EqualValues(t, 2, requests.Load(), "the platform worker must not repeat the OS lookup")

	// An advisory lookup must not borrow time from a required connection.
	opts.ExitOnEOL = false
	opts.Lifecycle, err = lifecycle.NewRun(nil, opts.EOLAPIBaseURL, false)
	require.NoError(t, err)
	_, err = patchSingleArchImageWithUpdates(parent, opts, platform, false, nil, updates)
	require.ErrorIs(t, err, failure)
	require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
	require.Equal(t, deadline, clientDeadline)
	require.Equal(t, deadline, workerDeadline)
	require.EqualValues(t, 3, requests.Load())
}

func TestLifecycleReportImageID(t *testing.T) {
	data := []byte(`{"os":"linux","architecture":"amd64"}`)
	target := &lifecycleTarget{
		platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		updates: &unversioned.UpdateManifest{Metadata: unversioned.Metadata{
			Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"},
		}},
	}
	for _, tc := range []struct {
		id    string
		match bool
	}{
		{digest.SHA256.FromBytes(data).String(), true},
		{digest.SHA512.FromBytes(data).String(), true},
		{digest.SHA512.FromString("stale").String(), false},
		{"not-a-digest", false},
		{"sha512:abcd", false},
		{"unknown:" + strings.Repeat("a", 64), false},
	} {
		target.updates.ImageID = tc.id
		require.Equal(t, tc.match, target.matchesReport(data), "ImageID %s", tc.id)
	}
}

// The report can supply both the requested platform and the correct image
// ID. Neither establishes what platform the image configuration declares.
func TestLifecycleGatewayReportPlatform(t *testing.T) {
	var calls lifecycleTestMirror
	previous := http.DefaultTransport
	http.DefaultTransport = &calls
	t.Cleanup(func() { http.DefaultTransport = previous })
	for _, tc := range []struct {
		name, os, arch, variant string
		reported                unversioned.Config
		block                   bool
	}{
		{"normalized", "linux", "arm64", "v8", unversioned.Config{OS: "  Linux ", Arch: " aarch64 ", Variant: " V8 "}, true},
		{"wrong architecture", "linux", "arm64", "", unversioned.Config{OS: "linux", Arch: "amd64"}, false},
		{"wrong OS", "windows", "amd64", "", unversioned.Config{OS: "linux", Arch: "amd64"}, false},
		{"wrong variant", "linux", "arm", "v6", unversioned.Config{OS: "linux", Arch: "arm", Variant: "v7"}, false},
		{"missing OS", "", "amd64", "", unversioned.Config{OS: "linux", Arch: "amd64"}, false},
		{"blank report OS", "linux", "amd64", "", unversioned.Config{OS: " ", Arch: "amd64"}, false},
		{"blank report architecture", "linux", "amd64", "", unversioned.Config{OS: "linux", Arch: " "}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			data := []byte(fmt.Sprintf(`{"os":%q,"architecture":%q,"variant":%q,"rootfs":{"type":"layers","diff_ids":[]}}`, tc.os, tc.arch, tc.variant))
			updates := &unversioned.UpdateManifest{ImageID: digest.FromBytes(data).String(), Metadata: unversioned.Metadata{Config: tc.reported, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}}}
			p, err := resolveSingleReportPlatformWithUpdates(nil, updates)
			require.NoError(t, err)
			opts := &types.Options{Image: "example.invalid/app:1", ExitOnEOL: true, Timeout: time.Minute, EOLAPIBaseURL: "https://mirror.invalid/products"}
			gateway := new(mocks.MockGWClient)
			gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return(opts.Image, digest.FromString("manifest"), data, nil)
			gateway.On("Solve", mock.Anything, mock.Anything).Return((*gw.Result)(nil), errors.New("no filesystem")).Maybe()
			target := &lifecycleTarget{platform: &p, image: opts.Image, updates: updates}
			err = lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
			if tc.block {
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
				require.EqualValues(t, 1, calls.Load())
			} else {
				require.NoError(t, err)
				require.Zero(t, calls.Load())
			}
		})
	}
}

// A slow registry must not give the builder a fresh budget after discovery.
type slowLifecycleRegistry struct{ delay time.Duration }

func (r slowLifecycleRegistry) RoundTrip(req *http.Request) (*http.Response, error) {
	response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
	if req.URL.Path == "/v2/" {
		return response, nil
	}
	select {
	case <-req.Context().Done():
		return nil, req.Context().Err()
	case <-time.After(r.delay):
	}
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"digest":%q,"size":100,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		ispec.MediaTypeImageIndex, ispec.MediaTypeImageManifest, digest.FromString("manifest"))
	response.Header.Set("Content-Type", ispec.MediaTypeImageIndex)
	response.Body = io.NopCloser(strings.NewReader(body))
	return response, nil
}

func TestLifecycleReuseSharesDiscoveryDeadline(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	oldRegistry, oldBuilder := remote.DefaultTransport, bkNewClient
	t.Cleanup(func() { remote.DefaultTransport, bkNewClient = oldRegistry, oldBuilder })
	synctest.Test(t, func(t *testing.T) {
		opts := &types.Options{Image: "registry.invalid/app:patched", ExitOnEOL: true, Timeout: time.Minute}
		clean := &unversioned.UpdateManifest{Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}}}
		start := time.Now()
		remote.DefaultTransport = slowLifecycleRegistry{delay: time.Second}
		bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
			require.Equal(t, time.Second, time.Since(start))
			<-ctx.Done()
			return nil, ctx.Err()
		}
		require.NoError(t, CheckReusedImageOS(t.Context(), opts, clean))
		require.Equal(t, lifecycleTimeout(opts.Timeout), time.Since(start))
		// Without a registry snapshot, never send the mutable tag to a builder.
		remote.DefaultTransport = slowLifecycleRegistry{delay: time.Hour}
		bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
			t.Fatal("used an unverified output")
			return nil, nil
		}
		run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", true)
		require.NoError(t, err)
		opts.Lifecycle = run
		start = time.Now()
		require.NoError(t, CheckReusedImageOS(t.Context(), opts, clean))
		require.Equal(t, lifecycleTimeout(opts.Timeout)/2, time.Since(start))
		results := readLifecycleResults(t, run)
		require.Len(t, results, 1)
		require.Equal(t, opts.Image, results[0].Image)
		require.Equal(t, "unknown", results[0].Platform)
		require.Empty(t, results[0].Digest)
		require.Equal(t, lifecycle.NotInspected, results[0].Inspection)
		require.NotEmpty(t, results[0].Gaps)
		require.Empty(t, results[0].Components)
		require.Empty(t, results[0].Findings)
	})
}

func TestLifecycleOSReleaseEvidence(t *testing.T) {
	const image = "example.invalid/app:1"
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	for _, tc := range []struct {
		name, data, reported, version, route string
		block                                bool
	}{
		{"installed Stream", "ID=centos\nNAME=\"CentOS Stream\"\nVERSION_ID=9\n", "centos", "8", "/centos-stream/releases/9", false},
		{"Stream machine ID", "ID=centos-stream\nVERSION_ID=8\n", "", "", "/centos-stream/releases/8", true},
		{"verified Stream report", "", "centos-stream", "9", "/centos-stream/releases/9", true},
		{"Stream refines generic ID", "ID=centos\n", "centos-stream", "9", "/centos-stream/releases/9", true},
		{"Stream retains installed version", "ID=centos\nVERSION_ID=9\n", "centos-stream", "8", "/centos-stream/releases/9", false},
		{"CentOS Linux wins", "ID=centos\nNAME=\"CentOS Linux\"\nVERSION_ID=8\n", "centos-stream", "9", "/centos/releases/8", true},
		{"Stream cannot fill CentOS Linux version", "ID=centos\nNAME=\"CentOS Linux\"\n", "centos-stream", "9", "", false},
		{"CentOS Linux cannot fill Stream version", "ID=centos\nNAME=\"CentOS Stream\"\n", "centos", "8", "", false},
		{"unrelated ID wins over Stream name", "ID=debian\nNAME=\"CentOS Stream\"\nVERSION_ID=12\n", "centos-stream", "9", "/debian/releases/12", false},
		{"matching family", "ID=ubuntu\n", "ubuntu", "20.04", "/ubuntu/releases/20.04", true},
		{"custom report is not Ubuntu", "ID=ubuntu\n", "notubuntu", "20.04", "", false},
		{"no distribution fields", "PRETTY_NAME=Linux\n", "ubuntu", "20.04", "/ubuntu/releases/20.04", true},
		{"only image version", "VERSION_ID=20.04\n", "ubuntu", "24.04", "/ubuntu/releases/20.04", true},
		{"display name does not hide ID", "NAME=Custom\nID=ubuntu\nVERSION_ID=20.04\n", "ubuntu", "24.04", "/ubuntu/releases/20.04", true},
		{"RHEL ID only", "ID=rhel\nVERSION_ID=7.9\n", "redhat", "8.9", "/rhel/releases/7", true},
		{"Amazon ID only", "ID=amzn\n", "amazon", "2", "/amazon-linux/releases/2", true},
		{"Oracle ID only", "ID=ol\nVERSION_ID=7.9\n", "oracle", "8", "/oracle/releases/7.9", true},
		{"equivalent IDs use the installed family", "NAME=\"Red Hat Enterprise Linux\"\nID=rhel\n", "rhel", "7.1", "/redhat/releases/7.1", true},
		{"openSUSE dot alias", "ID=opensuse-leap\n", "opensuse.leap", "15.4", "/opensuse-leap/releases/15.4", true},
		{"openSUSE space alias", "ID=opensuse-leap\n", "openSUSE Leap", "15.4", "/opensuse-leap/releases/15.4", true},
		{"legacy SLES", "ID=sles\n", "SUSE Linux Enterprise Server", "15.4", "/sles/releases/15.4", true},
		{"SLES is not Leap", "ID=sles\n", "opensuse.leap", "15.4", "", false},
		{"different family", "ID=debian\n", "ubuntu", "20.04", "", false},
		{"unknown display name only", "NAME=Custom\n", "ubuntu", "20.04", "", false},
		{"recognized ID without report evidence", "NAME=Custom\nID=alpine\nVERSION_ID=3.18.4\n", "", "", "/alpine/releases/3.18", true},
		{"machine ID overrides conflicting name", "NAME=Debian\nID=ubuntu\nVERSION_ID=20.04\n", "debian", "9", "/ubuntu/releases/20.04", true},
		{"unknown distribution", "ID=wolfi\n", "ubuntu", "20.04", "", false},
		{"unsupported ID overrides display name", "ID=wolfi\nNAME=Ubuntu\n", "ubuntu", "20.04", "", false},
		{"do not match a substring of an ID", "ID=notubuntu\nVERSION_ID=20.04\n", "ubuntu", "20.04", "", false},
		{"complete image wins", "ID=ubuntu\nVERSION_ID=24.04\n", "debian", "9", "/ubuntu/releases/24.04", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var called atomic.Bool
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called.Store(true)
				if r.URL.Path != tc.route {
					t.Errorf("unexpected OS lookup: %s", r.URL.Path)
				}
				fmt.Fprintf(w, `{"result":{"isEol":%t}}`, tc.block)
			}))
			defer mirror.Close()
			gateway := new(mocks.MockGWClient)
			gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return(image, digest.FromString("manifest"), config, nil)
			ref := new(mocks.MockReference)
			gateway.On("Solve", mock.Anything, mock.Anything).Return(&gw.Result{Ref: ref}, nil)
			ref.On("StatFile", mock.Anything, mock.Anything).Return(&fstypes.Stat{Size: int64(len(tc.data))}, nil)
			ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(tc.data), nil)
			platform := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
			updates := &unversioned.UpdateManifest{
				ImageID:   digest.FromBytes(config).String(),
				Metadata:  unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: tc.reported, Version: tc.version}},
				OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}},
			}
			target := &lifecycleTarget{platform: platform, image: image, updates: updates}
			opts := &types.Options{Image: image, Timeout: time.Minute, ExitOnEOL: true, EOLAPIBaseURL: mirror.URL}
			err := lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
			require.Equal(t, tc.route != "", called.Load())
			if tc.block {
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestLifecycleReusedChildUsesRegistryForConfigAndLayers(t *testing.T) {
	child := digest.FromString("registry arm64 child")
	pinned := "example.invalid/app@" + child.String()
	platform := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}}
	target := &lifecycleTarget{platform: platform, image: pinned, registryChild: &ispec.Descriptor{Digest: child}}
	gateway := new(mocks.MockGWClient)
	mode := llb.ResolveModeForcePull.String()
	config := []byte(`{"os":"linux","architecture":"arm64","rootfs":{"type":"layers","diff_ids":[]}}`)
	gateway.On("ResolveImageConfig", mock.Anything, pinned, mock.MatchedBy(func(opt sourceresolver.Opt) bool {
		return opt.ImageOpt != nil && opt.ImageOpt.ResolveMode == mode
	})).Return(pinned, child, config, nil)
	cfg, err := suppliedConfig(t.Context(), gateway, target, &types.Options{Image: "example.invalid/app:patched"})
	require.NoError(t, err)
	def, err := cfg.ImageState.Marshal(t.Context(), llb.Platform(platform.Platform))
	require.NoError(t, err)
	var op pb.Op
	require.NoError(t, op.UnmarshalVT(def.Def[0]))
	src := op.GetSource()
	require.NotNil(t, src)
	require.Equal(t, "docker-image://"+pinned, src.Identifier)
	require.Equal(t, mode, src.Attrs[pb.AttrImageResolveMode])
	gateway.AssertExpectations(t)
}

func TestLifecycleRejectsChildDigestMismatch(t *testing.T) {
	child := digest.FromString("published child")
	pinned := "example.invalid/app@" + child.String()
	for _, tc := range []struct {
		name    string
		reuse   *ispec.Descriptor
		updates *unversioned.UpdateManifest
		want    error
	}{
		{"patch", nil, nil, errOriginIntegrity},
		{"clean report", nil, &unversioned.UpdateManifest{}, errOriginIntegrity},
		{"reuse", &ispec.Descriptor{Digest: child}, &unversioned.UpdateManifest{}, types.ErrImageReuseConversion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := &lifecycleTarget{platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, image: pinned, registryChild: tc.reuse, updates: tc.updates}
			gateway := new(mocks.MockGWClient)
			gateway.On("ResolveImageConfig", mock.Anything, pinned, mock.Anything).Return("example.invalid/app:other", digest.FromString("other"), []byte(`{"os":"linux","architecture":"amd64"}`), nil).Once()
			opts := &types.Options{Image: "example.invalid/app:patched", ExitOnEOL: true, IgnoreError: true, Timeout: time.Minute}
			err := lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
			gateway.AssertExpectations(t)
		})
	}
}

func TestLifecyclePinnedPatchConversion(t *testing.T) {
	child := digest.FromString("selected child")
	pinned := "example.invalid/app@" + child.String()
	opts := &types.Options{Image: "example.invalid/app:original", ExitOnEOL: true, IgnoreError: true, Timeout: time.Minute}
	policy := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", policy)
	mirror := "docker-image://mirror.invalid/app@" + child.String()
	const filesystem = `,"constraints":[{"key":"image.resolvemode","value":"local"}]`
	for _, tc := range []struct {
		name, constraint, updates string
		allow                     bool
	}{
		{"metadata", "", `{"identifier":"docker-image://example.invalid/app:replacement"}`, false},
		{"filesystem", filesystem, `{"identifier":"docker-image://example.invalid/app@` + digest.FromString("replacement").String() + `"}`, false},
		{"same content on mirror", "", `{"identifier":"` + mirror + `"}`, true},
		{"mirror with layer limit", "", `{"identifier":"` + mirror + `","attrs":{"image.layerlimit":"1"}}`, false},
		{"filesystem layer limit", filesystem, `{"attrs":{"image.layerlimit":"1"}}`, false},
		{"metadata layer limit", `,"constraints":[{"key":"image.resolvemode","value":""}]`, `{"attrs":{"image.layerlimit":"1"}}`, false},
		{"unchanged filesystem attributes", filesystem, `{"attrs":{"image.resolvemode":"local"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"rules":[{"action":"CONVERT","selector":{"identifier":"docker-image://%s"%s},"updates":%s}]}`, pinned, tc.constraint, tc.updates)
			require.NoError(t, os.WriteFile(policy, []byte(body), 0o600))
			bk := new(recordingBuildClient)
			target := &lifecycleTarget{platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, image: pinned}
			err := lifecyclePreflight(t.Context(), opts, bk, lifecycleTargets{target})
			if tc.allow {
				require.NoError(t, err)
				require.Len(t, bk.solveOpts, 1)
				return
			}
			require.ErrorIs(t, err, errOriginIntegrity)
			require.Empty(t, bk.solveOpts)
		})
	}
}

func TestLifecycleCleanReportSourcePolicy(t *testing.T) {
	const image = "example.invalid/app:old"
	const other = "example.invalid/app:supported"
	original := digest.FromString("original")
	pinned := "example.invalid/app@" + original.String()
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", policyPath)
	for _, tc := range []struct{ name, input, selector, constraints, resolved string }{
		{"metadata-only tag conversion", image, image, `,"constraints":[{"key":"image.resolvemode","condition":"NOTEQUAL","value":"local"}]`, ""},
		{"gateway changed tag", image, pinned, "", other},
		{"resolved digest conversion", image, pinned, "", image},
		{"filesystem-only digest conversion", image, pinned, `,"constraints":[{"key":"image.resolvemode","value":"local"}]`, image},
		{"tagged digest loses tag", image + "@" + original.String(), pinned, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := fmt.Sprintf(`{"rules":[{"action":"CONVERT","selector":{"identifier":"docker-image://%s"%s},"updates":{"identifier":"docker-image://%s"}}]}`, tc.selector, tc.constraints, other)
			require.NoError(t, os.WriteFile(policyPath, []byte(policy), 0o600))
			selected, err := policyImageReference(t.Context(), tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.input, selected, "the policy must leave initial selection unchanged")
			opts := &types.Options{Image: selected, ExitOnEOL: true, Timeout: time.Minute, IgnoreError: true}
			gateway := new(mocks.MockGWClient)
			if tc.resolved != "" {
				bounded := mock.MatchedBy(func(ctx context.Context) bool {
					deadline, ok := ctx.Deadline()
					return ok && time.Until(deadline) <= lifecycleTimeout(opts.Timeout)
				})
				gateway.On("ResolveImageConfig", bounded, image, mock.Anything).Return(tc.resolved, original, []byte(`{"os":"linux","architecture":"amd64"}`), nil).Once()
			}
			target := &lifecycleTarget{image: selected, platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, updates: &unversioned.UpdateManifest{}}
			err = lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
			require.ErrorIs(t, err, errOriginIntegrity)
			require.NotErrorIs(t, err, types.ErrLifecyclePolicy)
			gateway.AssertExpectations(t)
		})
	}
}

func TestLifecycleCleanReportAllowsSelectedTag(t *testing.T) {
	const image = "example.invalid/app:old"
	id := digest.FromString("original")
	pinned := "example.invalid/app@" + id.String()
	path := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", path)
	require.NoError(t, os.WriteFile(path, []byte(`{"rules":[
		{"action":"DENY","selector":{"identifier":"docker-image://example.invalid/app*","match_type":"WILDCARD"}},
		{"action":"ALLOW","selector":{"identifier":"docker-image://example.invalid/app:old"}}
	]}`), 0o600))
	policy, err := readImagePolicy(llb.ResolveModePreferLocal)
	require.NoError(t, err)
	solve, err := policy.preflightSolve(t.Context(), &types.Options{Image: image}, []string{image})
	require.NoError(t, err)
	gateway := new(mocks.MockGWClient)
	gateway.On("ResolveImageConfig", mock.Anything, image, mock.Anything).Return(image, id, []byte(`{"os":"linux","architecture":"amd64"}`), nil).Once()
	target := &lifecycleTarget{image: image, platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, updates: &unversioned.UpdateManifest{}}
	require.NoError(t, target.pinPolicyInput(t.Context(), lifecycleBuild{gateway}, &solve))
	require.Equal(t, pinned, target.image)
	allowed, err := (imagePolicy{solve.SourcePolicy, llb.ResolveModePreferLocal}).allowsUnchanged(t.Context(), imageSourceScheme+pinned)
	require.NoError(t, err)
	require.True(t, allowed)
	gateway.AssertExpectations(t)
}

func TestLifecycleChecksResolvedMirrorBeforeReadingLayers(t *testing.T) {
	id := digest.FromString("original")
	image := "example.invalid/app@" + id.String()
	mirror := "mirror.invalid/app@" + id.String()
	policy := fmt.Sprintf(`{"rules":[
		{"action":"CONVERT","selector":{"identifier":"docker-image://%s","constraints":[{"key":"image.resolvemode","condition":"NOTEQUAL","value":"local"}]},"updates":{"identifier":"docker-image://%s"}},
		{"action":"CONVERT","selector":{"identifier":"docker-image://%s","constraints":[{"key":"image.resolvemode","value":"local"}]},"updates":{"identifier":"docker-image://mirror.invalid/app:other"}}
	]}`, image, mirror, mirror)
	path := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", path)
	require.NoError(t, os.WriteFile(path, []byte(policy), 0o600))
	gateway := new(mocks.MockGWClient)
	gateway.On("ResolveImageConfig", mock.Anything, image, mock.Anything).Return(mirror, id, []byte(`{"os":"linux","architecture":"amd64"}`), nil).Once()
	target := &lifecycleTarget{image: image, platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}}
	opts := &types.Options{Image: image, ExitOnEOL: true, Timeout: time.Minute}
	err := lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, lifecycleTargets{target})
	require.ErrorIs(t, err, errOriginIntegrity)
	gateway.AssertExpectations(t)
}

func parsedPURL(t *testing.T, raw string) *packageurl.PackageURL {
	t.Helper()
	p, err := packageurl.FromString(raw)
	require.NoError(t, err)
	return &p
}

func TestLifecycleVerifiedTrivyInventory(t *testing.T) {
	cfg := []byte(`{"os":"linux","architecture":"amd64"}`)
	input := &lifecycleTarget{
		platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		result:   lifecycle.NewResult("sample", "linux/amd64"),
		updates: &unversioned.UpdateManifest{
			ImageID: digest.FromBytes(cfg).String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}},
			Packages: []unversioned.ReportPackage{
				{PURL: parsedPURL(t, "pkg:maven/org.demo/example@1.2"), Path: "lib/app.jar", Name: "org.demo:example", Version: "1.2"},
				{PURL: parsedPURL(t, "pkg:pypi/django@3.2"), Version: "2.3"},
			},
		},
	}
	input.verifiedReport = input.matchesReport(cfg)
	components := input.reportInventory(new(lifecycle.Run))
	require.Len(t, components, 1)
	require.Equal(t, "org.demo/example", components[0].Name)
	require.Equal(t, []string{"/lib/app.jar"}, components[0].Paths)
	require.Len(t, input.result.Gaps, 1)
	input.updates.Metadata.Config.Arch = "arm64"
	input.verifiedReport = input.matchesReport(cfg)
	require.Empty(t, input.reportInventory(new(lifecycle.Run)))
	input.updates.Metadata.Config.Arch = "amd64"
	input.updates.ImageID = digest.FromString("different").String()
	input.verifiedReport = input.matchesReport(cfg)
	require.Empty(t, input.reportInventory(new(lifecycle.Run)))
	input.updates.ImageID = ""
	input.verifiedReport = input.matchesReport(cfg)
	require.Empty(t, input.reportInventory(new(lifecycle.Run)))
}

func TestLifecycleOutputRespectsLayoutInput(t *testing.T) {
	source := openSolveTestSource(t)
	hardlink := filepath.Join(t.TempDir(), "inventory.json")
	require.NoError(t, os.Link(filepath.Join(source.Path, "index.json"), hardlink))
	for _, name := range []string{hardlink, filepath.Join(source.Path, "lifecycle.json")} {
		opts := &types.Options{InputOCILayout: source.Path, OCIDir: filepath.Join(t.TempDir(), "out"), LifecycleOutput: name}
		require.ErrorContains(t, patchWithContext(t.Context(), opts), "OCI layout input")
	}
}

func TestLifecycleReportCannotRepublishPrivateCoordinates(t *testing.T) {
	id := digest.FromString("selected input")
	target := &lifecycleTarget{
		result:         lifecycle.NewResult("sample", "linux/amd64"),
		verifiedReport: true, platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		updates: &unversioned.UpdateManifest{
			ImageID: id.String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}},
			Packages: []unversioned.ReportPackage{
				{PURL: parsedPURL(t, "pkg:gem/Demo@1.2.3"), Name: "Demo"},
				{PURL: parsedPURL(t, "pkg:gem/demo@1.2.3?repository_url=custom"), Name: "Demo"},
				{PURL: parsedPURL(t, "pkg:npm/demo@1.0.0")},
				{PURL: parsedPURL(t, "pkg:npm/demo@2.0.0?repository_url=custom")},
				{PURL: parsedPURL(t, "pkg:npm/conflict@1.0.0")},
				{PURL: parsedPURL(t, "pkg:npm/conflict@2.0.0?repository_url=mirror"), Version: "1.0.0"},
				{PURL: parsedPURL(t, "pkg:pypi/zope.interface?vcs_url=mirror")},
				{PURL: parsedPURL(t, "pkg:pypi/zope-interface@7.2")},
				{PURL: parsedPURL(t, "pkg:golang/example.org/team/lib@v1.0.0?download_url=mirror"), Name: "example.org/other/lib"},
				{PURL: parsedPURL(t, "pkg:golang/example.org/team/lib@v1.0.0"), Name: "example.org/Team/Lib"},
				{PURL: parsedPURL(t, "pkg:pypi/alpha@1.2?repository_url=https%3A%2F%2Fmirror.example"), Path: "env/alpha.dist-info/METADATA"},
				{PURL: parsedPURL(t, "pkg:pypi/my_demo@1.0.0?repository_url=custom"), Path: "app/lib"},
				{PURL: parsedPURL(t, "pkg:npm/widget@2.0.0?repository_url=https%3A%2F%2Fmirror.example"), Path: "app/node_modules/widget/package.json"},
			},
		},
	}
	found := target.reportInventory(new(lifecycle.Run))
	require.Len(t, found, 9)
	require.Len(t, target.result.Gaps, 1)
	require.Contains(t, target.result.Gaps[0], "Skipped 4")
	for _, c := range found {
		require.True(t, c.Private, c.Name)
	}
	// A malformed gem namespace cannot identify the flat gem with that basename.
	target.updates.Packages = []unversioned.ReportPackage{
		{PURL: parsedPURL(t, "pkg:gem/team/demo@1.2.3?repository_url=mirror")},
		{PURL: parsedPURL(t, "pkg:gem/demo@1.2.3")},
	}
	found = target.reportInventory(new(lifecycle.Run))
	require.Len(t, found, 1)
	require.False(t, found[0].Private)
}

type inventoryRequestCounter struct{ atomic.Int32 }

func (c *inventoryRequestCounter) RoundTrip(*http.Request) (*http.Response, error) {
	c.Add(1)
	return nil, errors.New("unexpected external lookup")
}

func TestLifecyclePrivateConflictsAcrossImages(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	requests := new(inventoryRequestCounter)
	http.DefaultTransport = requests
	run, err := lifecycle.NewRun([]string{"depsdev"}, "", false)
	require.NoError(t, err)
	assess := func(image string, packages ...unversioned.ReportPackage) *lifecycle.Result {
		target := &lifecycleTarget{
			verifiedReport: true,
			result:         lifecycle.NewResult(image, "linux/amd64"),
			updates:        &unversioned.UpdateManifest{Packages: packages},
		}
		target.assessInventory(t.Context(), run)
		return target.result
	}
	first := assess("first",
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:gem/demo@1.2.3?repository_url=custom"), Name: "Demo"},
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:npm/demo@2.0.0?repository_url=mirror"), Version: "1.0.0"},
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:pypi/zope.interface?vcs_url=mirror")},
	)
	require.Empty(t, first.Components)
	second := assess("second",
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:gem/Demo@2.0.0"), Name: "Demo"},
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:npm/demo@1.0.0")},
		unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:pypi/zope-interface@7.2")},
	)
	require.Len(t, second.Components, 3)
	require.Zero(t, requests.Load())
	assess("control", unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:npm/unrelated@1.0.0")})
	require.EqualValues(t, 1, requests.Load())
}

func TestLifecycleTrivyPackageNames(t *testing.T) {
	for _, tc := range []struct{ purl, name, want string }{
		{"pkg:gem/demo@1.2.3", "Demo", ""},
		{"pkg:gem/Demo@1.2.3", "demo", ""},
		{"pkg:gem/Demo@1.2.3", "Demo", "Demo"},
		{"pkg:gem/demo@1.2.3", "", "demo"},
		{"pkg:gem/other/demo@1.2.3", "demo", ""},
		{"pkg:gem/other%2Fdemo@1.2.3", "other/demo", ""},
		{"pkg:maven/org.demo/Lib@1.2", "org.demo:lib", ""},
		{"pkg:maven/org.demo/Lib@1.2", "Org.demo/Lib", ""},
		{"pkg:maven/org.demo/Lib@1.2", "lib", ""},
		{"pkg:maven/org.demo/Lib@1.2", "org.demo:Lib", "org.demo/Lib"},
		{"pkg:maven/org.demo/Lib@1.2", "org.demo/Lib", "org.demo/Lib"},
		{"pkg:rpm/fedora/Lib@1.2", "lib", ""},
		{"pkg:rpm/fedora/Lib@1.2", "Lib", "Lib"},
		{"pkg:nuget/Example.Lib@1.2", "example.lib", "Example.Lib"},
		{"pkg:pypi/zope.interface@5.0", "Zope-__Interface", "zope-interface"},
	} {
		t.Run(tc.purl+"/"+tc.name, func(t *testing.T) {
			target := &lifecycleTarget{
				verifiedReport: true,
				result:         lifecycle.NewResult("sample", "linux/amd64"),
				updates: &unversioned.UpdateManifest{Packages: []unversioned.ReportPackage{
					{PURL: parsedPURL(t, tc.purl), Name: tc.name},
				}},
			}
			got := target.reportInventory(new(lifecycle.Run))
			if tc.want == "" {
				require.Empty(t, got)
				require.Len(t, target.result.Gaps, 1)
				return
			}
			require.Empty(t, target.result.Gaps)
			require.Len(t, got, 1)
			require.Equal(t, tc.want, got[0].Name)
			if got[0].Ecosystem == packageurl.TypePyPi {
				require.Equal(t, "pkg:pypi/zope-interface@5.0", got[0].PURL)
			}
		})
	}
}

func TestLifecycleGoModuleCase(t *testing.T) {
	const (
		mixed = "example.org/Team/Lib"
		lower = "example.org/team/lib"
	)
	// Trivy lowercases the PURL, not the module path in the Name field.
	purl := parsedPURL(t, "pkg:golang/"+lower+"@v1.2.3")
	target := &lifecycleTarget{
		verifiedReport: true,
		result:         lifecycle.NewResult("sample", "linux/amd64"),
		updates: &unversioned.UpdateManifest{Packages: []unversioned.ReportPackage{
			{PURL: purl, Name: mixed},
			{PURL: purl, Name: lower},
			{PURL: purl, Name: "example.org/Other/Lib"},
			{PURL: purl, Name: "Lib"},
		}},
	}
	components := target.reportInventory(new(lifecycle.Run))
	require.Len(t, components, 2)
	require.Equal(t, mixed, components[0].Name)
	require.Equal(t, "pkg:golang/"+mixed+"@v1.2.3", components[0].PURL)
	require.Equal(t, lower, components[1].Name)
	require.Equal(t, "pkg:golang/"+lower+"@v1.2.3", purl.ToString())
	require.Len(t, target.result.Gaps, 1)
	require.Contains(t, target.result.Gaps[0], "Skipped 2")
}

func TestLifecycleTrivyDistributionEpoch(t *testing.T) {
	for _, tt := range []struct {
		purl, version string
		valid         bool
	}{
		{"pkg:deb/debian/passwd@4.13-1?arch=amd64&epoch=1", "1:4.13-1", true},
		{"pkg:rpm/redhat/openssl-libs@3.0.1-2.el9?epoch=2", "2:3.0.1-2.el9", true},
		{"pkg:rpm/redhat/openssl-libs@3.0.1-2.el9?epoch=2", "1:3.0.1-2.el9", false},
		{"pkg:deb/debian/passwd@4.13-1?epoch=bogus", "4.13-1", false},
		{"pkg:deb/debian/passwd@4.13-1?epoch=0", "4.13-1", true},
		{"pkg:deb/debian/passwd@4.13-1", "1:4.13-1", false},
	} {
		c, ok := reportComponent(unversioned.ReportPackage{PURL: parsedPURL(t, tt.purl), Version: tt.version})
		require.Equal(t, tt.valid, ok, tt.purl)
		if ok {
			require.Equal(t, tt.version, c.Version)
			require.Equal(t, lifecycle.OSPackage, c.Type)
			// Once normalized, a provider must see the same full version on both fields.
			again, valid := reportComponent(unversioned.ReportPackage{PURL: parsedPURL(t, c.PURL), Version: tt.version})
			require.True(t, valid)
			require.Equal(t, c, again)
		}
	}
}

func TestLifecycleTrivyIdentityQualifiers(t *testing.T) {
	p := parsedPURL(t, "pkg:rpm/fedora/tool@3.2?arch=x86_64&epoch=1&repository_url=mirror&tag_id=abc#bin")
	c, ok := reportComponent(unversioned.ReportPackage{PURL: p, Version: "1:3.2"})
	require.True(t, ok)
	require.True(t, c.Private)
	got := parsedPURL(t, c.PURL)
	require.Equal(t, "1:3.2", got.Version)
	require.Empty(t, got.Subpath)
	require.Empty(t, got.Qualifiers, "only local lookups receive repository and tag qualifiers")
	require.Len(t, p.Qualifiers, 4)
}

func TestLifecycleTrivyRepositoryPolicy(t *testing.T) {
	for _, repo := range []string{"file:///tmp/packages", "https://user@mirror.example", "https://mirror.example/?token=private", "https://mirror.example/private-token/npm/"} {
		p := packageurl.NewPackageURL("npm", "", "demo", "1.0.0", packageurl.Qualifiers{{Key: "repository_url", Value: repo}}, "")
		c, ok := reportComponent(unversioned.ReportPackage{PURL: p})
		require.True(t, ok)
		require.True(t, c.Private)
		require.Equal(t, "pkg:npm/demo@1.0.0", c.PURL)
		data, err := json.Marshal(c)
		require.NoError(t, err)
		require.NotContains(t, string(data), "repository_url")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/full" || r.URL.RawQuery != "" {
			t.Errorf("unexpected provider URL: %s", r.URL)
		}
		fmt.Fprint(w, `{"result":[
			{"name":"default","identifiers":[{"type":"purl","id":"pkg:npm/demo"}],"releases":[{"name":"1","isEol":true}]},
			{"name":"scoped","identifiers":[{"type":"purl","id":"pkg:npm/demo?repository_url=mirror&tag_id=abc"}],"releases":[{"name":"1","isEol":false}]}
		]}`)
	}))
	defer server.Close()
	run, err := lifecycle.NewRun(nil, server.URL, true)
	require.NoError(t, err)
	r := lifecycle.NewResult("sample", "linux/amd64")
	for _, tc := range []struct {
		qualifiers string
		want       lifecycle.Status
	}{
		{"", lifecycle.EOL},
		{"?repository_url=mirror&tag_id=abc", lifecycle.Supported},
		{"?repository_url=mirror&tag_id=other", lifecycle.Unknown},
		{"?vcs_url=private", lifecycle.Unknown},
		{"?download_url=private", lifecycle.Unknown},
	} {
		c, ok := reportComponent(unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:npm/demo@1.0.0"+tc.qualifiers)})
		require.True(t, ok)
		require.NotContains(t, c.PURL, "private")
		r.Assess(t.Context(), run, []lifecycle.Component{c})
		require.Equal(t, tc.want, r.Findings[len(r.Findings)-1].Status, tc.qualifiers)
	}
	require.Len(t, r.Findings, 5)
}

func TestLifecycleTrivyAPKPreservesPackageCase(t *testing.T) {
	entry := unversioned.ReportPackage{PURL: parsedPURL(t, "pkg:apk/wolfi/pqc-mldsa@1-r0?arch=x86_64"), Name: "PQC-MLDSA", Version: "1-r0"}
	c, ok := reportComponent(entry)
	require.True(t, ok)
	require.Equal(t, entry.Name, c.Name)
	entry.Name = "unrelated"
	_, ok = reportComponent(entry)
	require.False(t, ok)
}

func TestLifecycleBuilderFailureWithUnverifiedInventory(t *testing.T) {
	var attempts, requests atomic.Int32
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	unavailable := errors.New("unavailable builder")
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		attempts.Add(1)
		return nil, unavailable
	}
	mirror := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer mirror.Close()
	for _, id := range []string{"", "malformed"} {
		run, err := lifecycle.NewRun(nil, mirror.URL, false)
		require.NoError(t, err)
		opts := &types.Options{Image: "example.invalid/app:1", PatchedTag: "patched", Report: "parsed", PkgTypes: "os", Lifecycle: run, Timeout: time.Minute}
		platform := types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
		updates := &unversioned.UpdateManifest{
			ImageID: id, Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}},
			OSUpdates: unversioned.UpdatePackages{{Name: "libc6", FixedVersion: "2"}},
			Packages:  []unversioned.ReportPackage{{PURL: parsedPURL(t, "pkg:npm/demo@1.2.3")}},
		}
		_, err = patchSingleArchImageWithUpdates(t.Context(), opts, platform, false, nil, updates)
		require.ErrorIs(t, err, unavailable)
		require.EqualValues(t, 1, attempts.Swap(0))
		require.Zero(t, requests.Load())
		results := readLifecycleResults(t, run)
		require.Len(t, results, 1)
		require.Equal(t, lifecycle.NotInspected, results[0].Inspection)
		require.Contains(t, strings.Join(results[0].Gaps, " "), "BuildKit")
		require.Empty(t, results[0].Components)
		require.Empty(t, results[0].Findings)
	}
}

func TestInventoryOptInWithUnavailableBuilder(t *testing.T) {
	offlineLifecycleClient(t)
	source := openSolveTestSource(t)
	platform := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}
	id, err := source.PlatformConfigDigest(t.Context(), &platform.Platform)
	require.NoError(t, err)
	var catalog atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/full" {
			catalog.Add(1)
			fmt.Fprint(w, `{"result":[]}`)
			return
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer server.Close()
	for _, inventory := range []bool{false, true} {
		opts := &types.Options{OCISource: source, ExitOnEOL: true, EOLAPIBaseURL: server.URL, Timeout: time.Minute}
		if inventory {
			opts.Lifecycle, err = lifecycle.NewRun(nil, server.URL, true)
			require.NoError(t, err)
		}
		target := &lifecycleTarget{platform: platform, updates: &unversioned.UpdateManifest{ImageID: id.String(), Metadata: unversioned.Metadata{
			Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"},
		}, Packages: []unversioned.ReportPackage{{PURL: parsedPURL(t, "pkg:npm/demo@1.2.3")}}}}
		require.ErrorIs(t, lifecyclePreflight(t.Context(), opts, nil, lifecycleTargets{target}), types.ErrLifecyclePolicy)
		if inventory {
			require.EqualValues(t, 1, catalog.Load())
			r := readLifecycleResults(t, opts.Lifecycle)
			require.Len(t, r, 1)
			require.Len(t, r[0].Components, 2)
			require.NotEmpty(t, r[0].Gaps)
		} else {
			require.Zero(t, catalog.Load())
		}
	}
}

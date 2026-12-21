package patch

import (
	"context"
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
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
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

func TestLifecyclePolicyPrecedesAllPlatformWorkers(t *testing.T) {
	offlineLifecycleClient(t)
	root, _, _ := writeTwoPlatformLayout(t)
	source, err := ocilayout.Open(t.Context(), root, "", "")
	require.NoError(t, err)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprintf(w, `{"result":{"isEol":%t}}`, r.URL.Path == "/ubuntu/releases/20.04")
	}))
	defer server.Close()
	opts := &types.Options{
		OCISource: source, OCIDir: filepath.Join(t.TempDir(), "out"), Report: t.TempDir(),
		Scanner: "trivy", PkgTypes: "os", Timeout: time.Minute, ExitOnEOL: true, IgnoreError: true, EOLAPIBaseURL: server.URL,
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
}

func TestLifecycleBudget(t *testing.T) {
	require.Equal(t, 30*time.Second, lifecycleTimeout(time.Hour))
	require.Equal(t, time.Second, lifecycleTimeout(10*time.Second))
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
		require.NoError(t, CheckReusedImageOS(t.Context(), opts, clean))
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

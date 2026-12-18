package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/buildkit/client"
	gw "github.com/moby/buildkit/frontend/gateway/client"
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
				require.ErrorContains(t, err, "EOL operating system: redhat 7.1")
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

func parsedPURL(t *testing.T, raw string) *packageurl.PackageURL {
	t.Helper()
	p, err := packageurl.FromString(raw)
	require.NoError(t, err)
	return &p
}

func TestLifecycleVerifiedTrivyInventory(t *testing.T) {
	cfg := []byte(`{"os":"linux","architecture":"amd64"}`)
	input := &lifecycleTarget{
		platform:     &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		configDigest: digest.FromBytes(cfg), result: lifecycle.NewResult("sample", "linux/amd64"),
		updates: &unversioned.UpdateManifest{
			ImageID: digest.FromBytes(cfg).String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}},
			Packages: []unversioned.ReportPackage{
				{PURL: parsedPURL(t, "pkg:maven/org.demo/example@1.2"), Path: "lib/app.jar", Name: "org.demo:example", Version: "1.2"},
				{PURL: parsedPURL(t, "pkg:pypi/django@3.2"), Version: "2.3"},
			},
		},
	}
	components := input.withReportInventory(nil)
	require.Len(t, components, 1)
	require.Equal(t, "org.demo/example", components[0].Name)
	require.Equal(t, []string{"/lib/app.jar"}, components[0].Paths)
	require.Len(t, input.result.Gaps, 1)
	input.updates.Metadata.Config.Arch = "arm64"
	require.Empty(t, input.withReportInventory(nil))
	input.updates.Metadata.Config.Arch = "amd64"
	input.updates.ImageID = digest.FromString("different").String()
	require.Empty(t, input.withReportInventory(nil))
	input.updates.ImageID = ""
	require.Empty(t, input.withReportInventory(nil))
}

func TestLifecycleBudgetAndPreservation(t *testing.T) {
	require.Equal(t, 30*time.Second, lifecycleTimeout(time.Hour))
	require.Equal(t, time.Second, lifecycleTimeout(10*time.Second))
	providers, err := lifecycle.NewRun([]string{"none"}, "", false)
	require.NoError(t, err)
	opts := &types.Options{Lifecycle: providers}
	platforms := []types.PatchPlatform{{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}, ShouldPreserve: true}, {Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}}
	require.NoError(t, preflightPlatformLifecycle(t.Context(), opts, platforms, nil))
	results := readLifecycleResults(t, opts.Lifecycle)
	require.Len(t, results, 1)
	require.Equal(t, "linux/amd64", results[0].Platform)
}

func TestLifecycleDeadlineRetainsCompletedOSCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/debian/releases/9" {
			fmt.Fprint(w, `{"result":{"isEol":true}}`)
			return
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	providers, err := lifecycle.NewRun(nil, server.URL, true)
	require.NoError(t, err)
	opts := &types.Options{Timeout: 3 * time.Second, ExitOnEOL: true, Lifecycle: providers}
	var targets []*lifecycleTarget
	for _, v := range []struct{ arch, version string }{{"amd64", "12"}, {"arm64", "9"}} {
		targets = append(targets, &lifecycleTarget{
			platform:     &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: v.arch}},
			configDigest: digest.FromString(v.arch),
			updates: &unversioned.UpdateManifest{ImageID: digest.FromString(v.arch).String(), Metadata: unversioned.Metadata{
				Config: unversioned.Config{OS: "linux", Arch: v.arch}, OS: unversioned.OS{Type: "debian", Version: v.version},
			}},
		})
	}
	err = lifecyclePreflight(t.Context(), opts, nil, targets, errors.New("unavailable"))
	require.ErrorContains(t, err, "EOL operating system: debian 9")
	results := readLifecycleResults(t, opts.Lifecycle)
	require.Equal(t, lifecycle.Unknown, results[0].OSStatus())
	require.NotEmpty(t, results[0].Errors)
	require.Equal(t, lifecycle.EOL, results[1].OSStatus())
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

func TestLifecycleUnverifiedReportCannotBlockInput(t *testing.T) {
	source := openSolveTestSource(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	providers, err := lifecycle.NewRun(nil, server.URL, true)
	require.NoError(t, err)
	for _, id := range []string{"", digest.FromString("stale").String()} {
		opts := &types.Options{Timeout: time.Minute, OCISource: source, ExitOnEOL: true, Lifecycle: providers}
		target := &lifecycleTarget{
			platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
			updates:  &unversioned.UpdateManifest{ImageID: id, Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}}},
		}
		require.NoError(t, lifecyclePreflight(t.Context(), opts, nil, []*lifecycleTarget{target}, errors.New("unavailable")))
		require.Equal(t, lifecycle.Unknown, target.result.OSStatus())
	}
	require.Zero(t, calls.Load())
}

func TestLifecycleReportCannotRepublishPrivateCoordinates(t *testing.T) {
	id := digest.FromString("selected input")
	target := &lifecycleTarget{
		result:       lifecycle.NewResult("sample", "linux/amd64"),
		configDigest: id, platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		updates: &unversioned.UpdateManifest{
			ImageID: id.String(), Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}},
			Packages: []unversioned.ReportPackage{
				{PURL: parsedPURL(t, "pkg:npm/demo@1.0.0")},
				{PURL: parsedPURL(t, "pkg:pypi/alpha@1.2?repository_url=https%3A%2F%2Fmirror.example"), Path: "env/alpha.dist-info/METADATA"},
				{PURL: parsedPURL(t, "pkg:pypi/my_demo@1.0.0"), Path: "app/lib"},
				{PURL: parsedPURL(t, "pkg:npm/widget@2.0.0?repository_url=https%3A%2F%2Fmirror.example"), Path: "app/node_modules/widget/package.json"},
			},
		},
	}
	found := target.withReportInventory([]lifecycle.Component{
		{Name: "demo", Version: "1.0.0", Ecosystem: "npm", Private: true, Paths: []string{"/app/node_modules/demo/package.json"}},
		{Name: "my-demo", Version: "1.0.0", Ecosystem: "pypi", Private: true, Paths: []string{"/app/lib/my_demo.dist-info/METADATA"}},
		{Name: "widget", Version: "2.0.0", Ecosystem: "npm", Paths: []string{"/app/node_modules/widget/package.json"}},
		{Name: "alpha", Version: "1.2.0", Ecosystem: "pypi", Paths: []string{"/env/alpha.dist-info/METADATA"}},
	})
	require.Len(t, found, 5)
	for _, c := range found {
		require.True(t, c.Private, c.Name)
	}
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
	for _, exit := range []bool{false, true} {
		t.Run(fmt.Sprintf("exit=%t", exit), func(t *testing.T) {
			source := openSolveTestSource(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
			defer server.Close()
			providers, err := lifecycle.NewRun(nil, server.URL, exit)
			require.NoError(t, err)
			opts := &types.Options{Timeout: time.Minute, OCISource: source, ExitOnEOL: exit, Lifecycle: providers}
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
			ref.On("ReadDir", checkBudget, mock.Anything).Return([]*fstypes.Stat{}, nil)
			err = lifecyclePreflight(parent, opts, lifecycleBuild{gateway}, []*lifecycleTarget{{platform: &platform}}, nil)
			if exit {
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, lifecycle.EOL, readLifecycleResults(t, opts.Lifecycle)[0].OSStatus())
			gateway.AssertExpectations(t)
			ref.AssertExpectations(t)
		})
	}
}

func TestLifecycleSlowEmptyReportStillChecksVerifiedOS(t *testing.T) {
	source := openSolveTestSource(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	providers, err := lifecycle.NewRun(nil, server.URL, true)
	require.NoError(t, err)
	opts := &types.Options{Timeout: 4 * time.Second, OCISource: source, ExitOnEOL: true, Lifecycle: providers}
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
	parent, cancel := context.WithTimeout(t.Context(), opts.Timeout)
	defer cancel()
	err = lifecyclePreflight(parent, opts, lifecycleBuild{gateway}, []*lifecycleTarget{target}, nil)
	require.ErrorIs(t, err, types.ErrLifecyclePolicy)
	require.Equal(t, lifecycle.EOL, target.result.OSStatus())
	require.Equal(t, unchecked, target.chisel)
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

func TestLifecycleNativeChiselIsNotAnImageWidePolicy(t *testing.T) {
	source := openSolveTestSource(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer server.Close()
	for _, exit := range []bool{false, true} {
		providers, err := lifecycle.NewRun(nil, server.URL, exit)
		require.NoError(t, err)
		opts := &types.Options{Timeout: time.Minute, OCISource: source, IgnoreError: true, ExitOnEOL: exit, Lifecycle: providers}
		gateway, ref := nativeChiselOSReleaseClient(t, []byte("ID=ubuntu\nVERSION_ID=20.04\n"), nil)
		cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
		gateway.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return("", source.Descriptor.Digest, cfg, nil)
		target := &lifecycleTarget{platform: &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}, updates: &unversioned.UpdateManifest{}}
		err = lifecyclePreflight(t.Context(), opts, lifecycleBuild{gateway}, []*lifecycleTarget{target}, nil)
		require.Equal(t, nativeChisel, target.chisel, "the worker must retain the targeted Chisel rejection")
		if exit {
			require.ErrorIs(t, err, types.ErrLifecyclePolicy)
		} else {
			require.NoError(t, err)
		}
		gateway.AssertExpectations(t)
		ref.AssertExpectations(t)
	}
}

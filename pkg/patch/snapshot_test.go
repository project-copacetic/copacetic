package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/moby/buildkit/sourcepolicy"
	policytypes "github.com/moby/buildkit/sourcepolicy/pb"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/stretchr/testify/require"
)

const (
	originAMD64           = "amd64"
	originManifestSurface = "manifest"
	originConfigSurface   = "config"
)

func TestRecordedIndexInspectsExactChildren(t *testing.T) {
	reader := readIndexChildMetadata
	t.Cleanup(func() { readIndexChildMetadata = reader })
	platform := specs.Platform{OS: "linux", Architecture: originAMD64}
	child := digest.FromString("exact original child")
	parent := &types.SourceLineage{Kind: types.PatchOriginImage, Name: "example.com/app:original", Digest: digest.FromString("original index")}
	source := &multiPlatformSource{
		Current:      &buildkit.ImageSource{Name: "example.com/app:patched", Index: &specs.Index{Manifests: []specs.Descriptor{{Digest: child, Platform: &platform}}}},
		Base:         &buildkit.ImageSource{Index: &specs.Index{Manifests: []specs.Descriptor{{Digest: child, Platform: &platform}}}},
		IndexLineage: parent,
	}
	contradiction := (&types.SourceLineage{Kind: types.PatchOriginImage, Name: parent.Name, Digest: digest.FromString("another origin")}).Annotations()
	for _, surface := range []string{"claim-free", originManifestSurface, originConfigSurface} {
		t.Run(surface, func(t *testing.T) {
			reads := 0
			readIndexChildMetadata = func(_ context.Context, _ localSource, _ string, image string, _ *specs.Platform) (map[string]string, map[string]string, error) {
				reads++
				require.Equal(t, "example.com/app@"+child.String(), image)
				if surface == originManifestSurface {
					return contradiction, nil, nil
				}
				if surface == originConfigSurface {
					return nil, contradiction, nil
				}
				return nil, nil, nil
			}
			err := validateRecordedIndexChildren(t.Context(), source)
			if surface == "claim-free" {
				require.NoError(t, err, "an exact original needs no BaseImage label")
			} else {
				require.ErrorContains(t, err, "origin contradicts the recorded original index")
			}
			require.Equal(t, 1, reads, "byte equality does not establish consistent origin metadata")
		})
	}
}

func TestPatchMultiPlatformStopsWhenSnapshotUnavailable(t *testing.T) {
	resolver, builder := resolveImageSource, bkNewClient
	t.Cleanup(func() { resolveImageSource, bkNewClient = resolver, builder })
	failure := errors.New("source index metadata unavailable")
	resolveImageSource = func(context.Context, string) (*buildkit.ImageSource, error) { return nil, failure }
	builds := 0
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		builds++
		return nil, errors.New("platform work must not begin without the snapshot")
	}
	run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
	require.NoError(t, err)
	opts := &types.Options{Image: "example.com/app:source", PkgTypes: "os", IgnoreError: true, Progress: "quiet", Lifecycle: run}
	err = patchMultiPlatformImage(t.Context(), opts,
		[]types.PatchPlatform{{Platform: specs.Platform{OS: "linux", Architecture: originAMD64}}})
	require.ErrorIs(t, err, failure)
	require.Zero(t, builds)
	requireUnverifiedSourceGap(t, opts)
}

func TestNoUpdatesRetainsCapturedSource(t *testing.T) {
	builder, local := bkNewClient, localPlatformDescriptor
	t.Cleanup(func() { bkNewClient, localPlatformDescriptor = builder, local })
	platform := types.PatchPlatform{Platform: specs.Platform{OS: "linux", Architecture: originAMD64}}
	const input = "example.com/app:moved"
	captured := digest.FromString("captured child")
	source := "example.com/app@" + captured.String()
	for _, stage := range []string{"client construction", "empty report preflight"} {
		t.Run(stage, func(t *testing.T) {
			bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
				if stage == "client construction" {
					return nil, errors.New("BuildKit unavailable")
				}
				return client.New(ctx, "unix://"+t.TempDir()+"/unavailable.sock")
			}
			var lookup string
			localPlatformDescriptor = func(_ context.Context, ref string, p *specs.Platform) (*specs.Descriptor, bool, error) {
				lookup = ref
				d := captured
				if ref != source {
					d = digest.FromString("replacement child after tag move")
				}
				return &specs.Descriptor{Digest: d, Platform: p}, true, nil
			}
			result, err := patchSingleArchImageWithSourceAndUpdates(t.Context(), &types.Options{
				Image: input, Report: "already-parsed", PkgTypes: "os", Progress: "quiet",
			}, platform, true, nil, &unversioned.UpdateManifest{}, source, "", nil, digest.FromString("captured index"))
			require.ErrorIs(t, err, types.ErrNoUpdatesFound)
			require.NotNil(t, result)
			require.Equal(t, source, lookup)
			require.Equal(t, captured, result.PatchedDesc.Digest)
			require.Equal(t, input, result.OriginalRef.String(), "the original locator still controls output naming")
			require.Equal(t, result.OriginalRef, result.PatchedRef)
		})
	}
}

func TestCapturedSingleManifestDescriptor(t *testing.T) {
	defer stubLocalPlatformDescriptor(t, func(context.Context, string, *specs.Platform) (*specs.Descriptor, bool, error) {
		return nil, false, nil
	})()
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.ParseReference(strings.TrimPrefix(server.URL, "http://") + "/snapshot:source")
	require.NoError(t, err)
	img, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: "linux", Architecture: "arm64", Variant: "v8"})
	require.NoError(t, err)
	img = originAnnotatedImage(t, img, map[string]string{"com.example.source": "captured"})
	require.NoError(t, remote.Write(ref, img, remote.WithContext(t.Context())))
	hash, err := img.Digest()
	require.NoError(t, err)
	size, err := img.Size()
	require.NoError(t, err)
	source := ref.Context().Digest(hash.String()).Name()
	for _, arch := range []string{"arm64", originAMD64} {
		t.Run(arch, func(t *testing.T) {
			desc, err := getPlatformDescriptorFromManifest(t.Context(), source, &types.PatchPlatform{Platform: specs.Platform{OS: "linux", Architecture: arch}})
			if arch == originAMD64 {
				require.ErrorContains(t, err, "platform linux/amd64 not found")
				return
			}
			require.NoError(t, err)
			require.Equal(t, hash.String(), desc.Digest.String())
			require.Equal(t, size, desc.Size)
			require.Equal(t, "v8", desc.Platform.Variant)
			require.Equal(t, "captured", desc.Annotations["com.example.source"])
		})
	}
}

func TestPatchMultiPlatformPinsAllSelectionsBeforeWork(t *testing.T) {
	resolver, builder := resolveImageSource, bkNewClient
	t.Cleanup(func() { resolveImageSource, bkNewClient = resolver, builder })
	amd64 := specs.Platform{OS: "linux", Architecture: originAMD64}
	resolveImageSource = func(context.Context, string) (*buildkit.ImageSource, error) {
		return &buildkit.ImageSource{
			Name: "example.com/app:source", Descriptor: specs.Descriptor{Digest: digest.FromString("index")},
			Index: &specs.Index{Manifests: []specs.Descriptor{{Digest: digest.FromString("child"), Platform: &amd64}}},
		}, nil
	}
	builds := 0
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		builds++
		return nil, errors.New("work started before every selection was pinned")
	}
	run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
	require.NoError(t, err)
	opts := &types.Options{Image: "example.com/app:source", PkgTypes: "os", IgnoreError: true, Progress: "quiet", Lifecycle: run}
	err = patchMultiPlatformImage(t.Context(), opts,
		[]types.PatchPlatform{{Platform: amd64}, {Platform: specs.Platform{OS: "linux", Architecture: "arm64"}}})
	require.ErrorContains(t, err, "capture source platform linux/arm64")
	require.Zero(t, builds)
	requireUnverifiedSourceGap(t, opts)
}

func TestUnsupportedRegistryPlatformsStopBeforeBuildKit(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-platform-fixture-no-daemon.sock")
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.NewTag(server.Listener.Addr().String()+"/fixture/unsupported:test", name.Insecure)
	require.NoError(t, err)
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		t.Fatal("an unsupported image must not reach BuildKit")
		return nil, errors.New("unexpected connection")
	}
	opts := &types.Options{Image: ref.Name(), Scanner: "trivy", PkgTypes: "os"}
	var children []mutate.IndexAddendum
	for _, platform := range []v1.Platform{{OS: "linux", Architecture: "loong64"}, {OS: "freebsd", Architecture: "amd64"}} {
		image, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: platform.OS, Architecture: platform.Architecture})
		require.NoError(t, err)
		require.NoError(t, remote.Write(ref, image))
		require.ErrorContains(t, patchWithContext(t.Context(), opts), "unsupported patch platform")
		children = append(children, mutate.IndexAddendum{Add: image, Descriptor: v1.Descriptor{Platform: &platform}})
	}
	require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, children...)))
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "no supported patch platforms")
	t.Run("registry reuse reports unsupported images without inspecting them", func(t *testing.T) {
		run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
		require.NoError(t, err)
		reuse := &types.Options{Image: ref.Name(), Lifecycle: run, Timeout: time.Minute}
		require.NoError(t, CheckReusedImageOS(t.Context(), reuse, &unversioned.UpdateManifest{}))
		results := readLifecycleResults(t, run)
		require.Len(t, results, 2)
		require.Equal(t, "freebsd/amd64", results[0].Platform)
		require.Equal(t, "linux/loong64", results[1].Platform)
	})
	// A directory may contain reports for both supported and unsupported
	// children. Only the supported one should reach origin preflight.
	opts.Report = t.TempDir()
	for _, arch := range []string{"loong64", "amd64"} {
		data := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageConfig":{"os":"linux","architecture":%q}},"Results":[]}`, arch)
		require.NoError(t, os.WriteFile(filepath.Join(opts.Report, arch+".json"), []byte(data), 0o600))
	}
	linux := &v1.Platform{OS: "linux", Architecture: "amd64"}
	img, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: linux.OS, Architecture: linux.Architecture})
	require.NoError(t, err)
	children = append(children, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: linux}})
	require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, children...)))
	preflight := preflightPlatformOrigins
	t.Cleanup(func() { preflightPlatformOrigins = preflight })
	stop := errors.New("checked selection")
	preflightPlatformOrigins = func(_ context.Context, _ *types.Options, platforms []types.PatchPlatform, inputs map[string]platformPatchInput, _ digest.Digest) error {
		require.Len(t, inputs, 1)
		require.Contains(t, inputs, buildkit.PlatformKey(specs.Platform{OS: "linux", Architecture: "amd64"}))
		for _, p := range platforms {
			require.Equal(t, !isSupportedPatchPlatform(&p.Platform), p.ShouldPreserve, p.String())
		}
		return stop
	}
	require.ErrorIs(t, patchWithContext(t.Context(), opts), stop)
	opts.Report = ""
	require.ErrorIs(t, patchWithContext(t.Context(), opts), stop)
}

func TestLifecycleOfflineBuilderRegistryReport(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-platform-fixture-no-daemon.sock")
	offlineLifecycleClient(t)
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.NewTag(server.Listener.Addr().String()+"/fixture/report:test", name.Insecure)
	require.NoError(t, err)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"result":{"isEol":true}}`) }))
	defer mirror.Close()
	opts := &types.Options{Image: ref.Name(), Timeout: time.Minute, ExitOnEOL: true, EOLAPIBaseURL: mirror.URL, Report: filepath.Join(t.TempDir(), "report.json"), Scanner: "trivy", PkgTypes: "os"}
	var children []mutate.IndexAddendum
	for _, arch := range []string{"arm64", "amd64"} {
		platform := &v1.Platform{OS: "linux", Architecture: arch}
		img, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: platform.OS, Architecture: arch})
		require.NoError(t, err)
		children = append(children, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: platform}})
		if arch == "amd64" {
			require.NoError(t, remote.Write(ref, img))
			id, err := img.ConfigName()
			require.NoError(t, err)
			data := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":%q,"OS":{"Family":"debian","Name":"9"},"ImageConfig":{"os":"linux","architecture":"amd64"}},"Results":[]}`, id.String())
			require.NoError(t, os.WriteFile(opts.Report, []byte(data), 0o600))
			require.ErrorIs(t, patchWithContext(t.Context(), opts), types.ErrLifecyclePolicy)
		}
	}
	// A cached tag without per-platform descriptors can be a classic store
	// or an older API on a manifest-keeping store. Only the former uses the
	// registry identity. Neither should require exporting the daemon image.
	cached := fmt.Sprintf(`{"Id":%q,"Os":"linux","Architecture":"amd64"}`, digest.FromString("cached config"))
	local := fmt.Sprintf(`{"Descriptor":{"mediaType":%q,"digest":%q}}`, specs.MediaTypeImageManifest, digest.FromString("local manifest"))
	for _, tc := range []struct {
		name, inspect, info string
		want                error
	}{
		{"classic store", cached, `{"Driver":"overlay2"}`, types.ErrLifecyclePolicy},
		{"manifest-keeping store", cached, `{"DriverStatus":[["driver-type","io.containerd.snapshotter.v1"]]}`, types.ErrNoUpdatesFound},
		{"unknown store", cached, "", types.ErrNoUpdatesFound},
		{"local manifest", local, `{"Driver":"overlay2"}`, types.ErrNoUpdatesFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("API-Version", "1.52")
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(r.URL.Path, "/_ping"):
					fmt.Fprint(w, "OK")
				case strings.HasSuffix(r.URL.Path, "/info") && tc.info != "":
					fmt.Fprint(w, tc.info)
				case strings.HasSuffix(r.URL.Path, "/info"):
					w.WriteHeader(http.StatusForbidden)
				case strings.HasSuffix(r.URL.Path, "/json"):
					fmt.Fprint(w, tc.inspect)
				default:
					t.Errorf("unexpected daemon request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer daemon.Close()
			t.Setenv("DOCKER_HOST", "tcp://"+daemon.Listener.Addr().String())
			t.Setenv("DOCKER_TLS_VERIFY", "")
			t.Setenv("DOCKER_API_VERSION", "1.52")
			require.ErrorIs(t, patchWithContext(t.Context(), opts), tc.want)
		})
	}
	require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, children...)))
	require.ErrorIs(t, patchWithContext(t.Context(), opts), types.ErrLifecyclePolicy)
	t.Run("offline fallback checks the selected child policy", func(t *testing.T) {
		var calls atomic.Int32
		supported := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			fmt.Fprint(w, `{"result":{"isEol":false}}`)
		}))
		defer supported.Close()
		child, err := children[1].Add.Digest()
		require.NoError(t, err)
		id := imageSourceScheme + ref.Context().Digest(child.String()).Name()
		file := filepath.Join(t.TempDir(), "policy.json")
		t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", file)
		check := *opts
		check.EOLAPIBaseURL, check.IgnoreError = supported.URL, true
		for _, tc := range []struct {
			name, rules string
			want        error
		}{
			{"deny", fmt.Sprintf(`{"action":"DENY","selector":{"identifier":%q}}`, id), errOriginIntegrity},
			{"convert", fmt.Sprintf(`{"action":"CONVERT","selector":{"identifier":%q},"updates":{"identifier":"docker-image://other.invalid/app:latest"}}`, id), errOriginIntegrity},
			{"tag allowance", fmt.Sprintf(`{"action":"DENY","selector":{"identifier":"docker-image://*","match_type":"WILDCARD"}},
				{"action":"ALLOW","selector":{"identifier":%q,"match_type":"EXACT"}}`, imageSourceScheme+ref.Name()), types.ErrNoUpdatesFound},
		} {
			t.Run(tc.name, func(t *testing.T) {
				calls.Store(0)
				require.NoError(t, os.WriteFile(file, []byte(`{"rules":[`+tc.rules+`]}`), 0o600))
				require.ErrorIs(t, patchWithContext(t.Context(), &check), tc.want)
				if tc.want == types.ErrNoUpdatesFound {
					require.EqualValues(t, 1, calls.Load())
				} else {
					require.Zero(t, calls.Load())
				}
			})
		}
	})
	// A second child needs patches. The offline origin check cannot mask
	// the first child's policy error, even with --ignore-errors.
	mixed := *opts
	mixed.IgnoreError = true
	mixed.Report = filepath.Dir(opts.Report)
	fixes := `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageConfig":{"os":"linux","architecture":"arm64"}},
 "Results":[{"Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"PkgName":"libc6","InstalledVersion":"1","FixedVersion":"2","VulnerabilityID":"CVE-2099-1"}]}]}`
	require.NoError(t, os.WriteFile(filepath.Join(mixed.Report, "arm64.json"), []byte(fixes), 0o600))
	require.ErrorIs(t, patchWithContext(t.Context(), &mixed), types.ErrLifecyclePolicy)
	data, err := os.ReadFile(opts.Report)
	require.NoError(t, err)
	// The same policy applies if the only report has fixes and BuildKit
	// cannot even open a connection.
	_, updates, ok := strings.Cut(fixes, `"Results":`)
	require.True(t, ok)
	require.NoError(t, os.WriteFile(opts.Report, []byte(strings.Replace(string(data), `"Results":[]}`, `"Results":`+updates, 1)), 0o600))
	require.ErrorIs(t, patchWithContext(t.Context(), opts), types.ErrLifecyclePolicy)
	require.ErrorIs(t, patchWithContext(t.Context(), &mixed), types.ErrLifecyclePolicy)
	require.NoError(t, os.WriteFile(opts.Report, data, 0o600))
	other, ok := children[0].Add.(v1.Image)
	require.True(t, ok)
	require.NoError(t, remote.Write(ref, other))
	require.ErrorIs(t, patchWithContext(t.Context(), opts), types.ErrNoUpdatesFound)
}

func TestLifecycleOfflineBuilderUsesRegistryConfigPlatform(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-platform-fixture-no-daemon.sock")
	offlineLifecycleClient(t)
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	ref, err := name.NewTag(server.Listener.Addr().String()+"/fixture/identity:test", name.Insecure)
	require.NoError(t, err)
	var calls atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer mirror.Close()
	opts := &types.Options{Image: ref.Name(), Timeout: time.Minute, ExitOnEOL: true, EOLAPIBaseURL: mirror.URL, Report: filepath.Join(t.TempDir(), "report.json"), Scanner: "trivy", PkgTypes: "os"}
	for _, tc := range []struct {
		name   string
		config v1.ConfigFile
		report string
		block  bool
	}{
		{"trim and normalize", v1.ConfigFile{OS: "linux", Architecture: "arm64"}, `{"os":" Linux ","architecture":" aarch64 ","variant":" v8 "}`, true},
		{"wrong OS", v1.ConfigFile{OS: "windows", Architecture: "amd64"}, `{"os":"linux","architecture":"amd64"}`, false},
		{"wrong architecture", v1.ConfigFile{OS: "linux", Architecture: "arm64"}, `{"os":"linux","architecture":"amd64"}`, false},
		{"wrong variant", v1.ConfigFile{OS: "linux", Architecture: "arm", Variant: "v6"}, `{"os":"linux","architecture":"arm","variant":"v7"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls.Store(0)
			img, err := mutate.ConfigFile(empty.Image, &tc.config)
			require.NoError(t, err)
			require.NoError(t, remote.Write(ref, img, remote.WithContext(t.Context())))
			id, err := img.ConfigName()
			require.NoError(t, err)
			data := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":%q,"OS":{"Family":"ubuntu","Name":"20.04"},"ImageConfig":%s},"Results":[]}`, id.String(), tc.report)
			require.NoError(t, os.WriteFile(opts.Report, []byte(data), 0o600))
			err = patchWithContext(t.Context(), opts)
			if tc.block {
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
				require.EqualValues(t, 1, calls.Load())
			} else {
				require.ErrorIs(t, err, types.ErrNoUpdatesFound)
				require.Zero(t, calls.Load())
			}
		})
	}
}

func TestLifecycleReuseSHA512Config(t *testing.T) {
	offlineLifecycleClient(t)
	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer reg.Close()
	ref, err := name.NewTag(reg.Listener.Addr().String()+"/fixture/reuse:patched", name.Insecure)
	require.NoError(t, err)
	// Keep the manifest SHA-256, but identify its embedded config by SHA-512.
	data := []byte(`{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`)
	id := digest.SHA512.FromBytes(data)
	manifest := specs.Manifest{
		MediaType: specs.MediaTypeImageManifest,
		Config:    specs.Descriptor{MediaType: specs.MediaTypeImageConfig, Digest: id, Size: int64(len(data)), Data: data},
		Layers:    []specs.Descriptor{},
	}
	manifest.SchemaVersion = 2
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	desc := &remote.Descriptor{Descriptor: v1.Descriptor{MediaType: specs.MediaTypeImageManifest}, Manifest: raw}
	require.NoError(t, remote.Put(ref, desc, remote.WithContext(t.Context())))

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ubuntu/releases/20.04" {
			t.Errorf("unexpected release lookup %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer mirror.Close()
	report := &unversioned.UpdateManifest{ImageID: id.String(), Metadata: unversioned.Metadata{
		Config: unversioned.Config{OS: "linux", Arch: "amd64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"},
	}}
	opts := &types.Options{ExitOnEOL: true, IgnoreError: true, Image: ref.Name(), Timeout: time.Minute, EOLAPIBaseURL: mirror.URL}
	require.ErrorIs(t, CheckReusedImageOS(t.Context(), opts, report), types.ErrLifecyclePolicy)
}

func TestLifecycleReuseIncompletePlatformRecordsDigest(t *testing.T) {
	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer reg.Close()
	ref, err := name.NewTag(reg.Listener.Addr().String()+"/fixture/incomplete:patched", name.Insecure)
	require.NoError(t, err)
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
		t.Fatal("must not guess a platform from the report or host")
		return nil, errors.New("unexpected builder")
	}
	var children []mutate.IndexAddendum
	var digests []string
	for _, p := range []*v1.Platform{{OS: "linux"}, {Architecture: "amd64"}, nil, {OS: "unknown", Architecture: "unknown"}} {
		cfg := &v1.ConfigFile{}
		if p != nil {
			cfg.OS, cfg.Architecture = p.OS, p.Architecture
		}
		img, err := mutate.ConfigFile(empty.Image, cfg)
		require.NoError(t, err)
		children = append(children, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: p}})
		if cfg.OS != "unknown" {
			id, err := img.Digest()
			require.NoError(t, err)
			digests = append(digests, id.String())
		}
	}
	require.NoError(t, remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, children...)))
	run, err := lifecycle.NewRun(nil, "https://mirror.invalid/products", false)
	require.NoError(t, err)
	opts := &types.Options{Image: ref.Name(), Lifecycle: run, Timeout: time.Minute}
	clean := &unversioned.UpdateManifest{Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "amd64"}}}
	require.NoError(t, CheckReusedImageOS(t.Context(), opts, clean))
	var got []string
	for _, r := range readLifecycleResults(t, run) {
		got = append(got, r.Digest)
		require.Equal(t, "unknown", r.Platform)
		require.Equal(t, lifecycle.NotInspected, r.Inspection)
		require.NotEmpty(t, r.Gaps)
		require.Empty(t, r.Components)
		require.Empty(t, r.Findings)
	}
	require.ElementsMatch(t, digests, got)
}

func TestLifecycleReuseChecksTagPolicyBeforeRegistry(t *testing.T) {
	var reads atomic.Int32
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer reg.Close()
	image := reg.Listener.Addr().String() + "/fixture/app:patched"
	path := filepath.Join(t.TempDir(), "policy.json")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", path)
	const replacement = `{"identifier":"docker-image://replacement.invalid/app:other"}`
	for _, tc := range []struct {
		name, mode, action, updates string
		want                        error
	}{
		{"deny pull", "pull", "DENY", "null", sourcepolicy.ErrSourceDenied},
		{"convert pull", "pull", "CONVERT", replacement, types.ErrImageReuseConversion},
		{"deny metadata", "", "DENY", "null", sourcepolicy.ErrSourceDenied},
		{"convert metadata", "", "CONVERT", replacement, types.ErrImageReuseConversion},
		{"change metadata attributes", "", "CONVERT", `{"attrs":{"image.layerlimit":"1"}}`, types.ErrImageReuseConversion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads.Store(0)
			policy := fmt.Sprintf(`{"rules":[{"action":%q,"selector":{"identifier":"docker-image://%s","match_type":"EXACT",
				"constraints":[{"key":"image.resolvemode","value":%q}]},"updates":%s}]}`, tc.action, image, tc.mode, tc.updates)
			require.NoError(t, os.WriteFile(path, []byte(policy), 0o600))
			selected, err := policyImageReference(t.Context(), image)
			require.NoError(t, err)
			require.Equal(t, image, selected, "ordinary patch selection still prefers local images")
			opts := &types.Options{ExitOnEOL: true, Image: image, Timeout: time.Minute}
			require.ErrorIs(t, CheckReusedImageOS(t.Context(), opts, &unversioned.UpdateManifest{}), tc.want)
			require.Zero(t, reads.Load())
		})
	}
}

func TestLifecycleReuseChecksRegistryNotDaemon(t *testing.T) {
	// The output registry has a second platform that the daemon does not.
	var localReads atomic.Int32
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/images/") {
			localReads.Add(1)
		}
		w.Header().Set("API-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Os":"linux","Architecture":"amd64"}`)
	}))
	defer daemon.Close()
	t.Setenv("DOCKER_HOST", "tcp://"+daemon.Listener.Addr().String())
	t.Setenv("DOCKER_TLS_VERIFY", "")
	t.Setenv("DOCKER_API_VERSION", "1.52")
	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer reg.Close()
	ref, err := name.NewTag(reg.Listener.Addr().String()+"/fixture/reuse:patched", name.Insecure)
	require.NoError(t, err)
	var children []mutate.IndexAddendum
	var amd v1.Image
	report := &unversioned.UpdateManifest{Metadata: unversioned.Metadata{Config: unversioned.Config{OS: "linux", Arch: "arm64"}, OS: unversioned.OS{Type: "ubuntu", Version: "20.04"}}}
	for _, arch := range []string{"amd64", "arm64", "loong64"} {
		p := &v1.Platform{OS: "linux", Architecture: arch}
		img, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: p.OS, Architecture: arch})
		require.NoError(t, err)
		children = append(children, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: p}})
		if arch == "arm64" {
			id, err := img.ConfigName()
			require.NoError(t, err)
			report.ImageID = id.String()
		}
		if arch == "amd64" {
			amd = img
		}
	}
	index := mutate.AppendManifests(empty.Index, children...)
	unlabelled := children[1]
	unlabelled.Platform = nil
	missingPlatform := mutate.AppendManifests(empty.Index, children[0], unlabelled)
	m, err := missingPlatform.IndexManifest()
	require.NoError(t, err)
	require.Nil(t, m.Manifests[1].Platform)
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ubuntu/releases/20.04" {
			t.Errorf("unexpected release lookup %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer mirror.Close()
	old := bkNewClient
	t.Cleanup(func() { bkNewClient = old })
	bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
		// The tag moves between selection and the verified report fallback.
		require.NoError(t, remote.Write(ref, amd, remote.WithContext(ctx)))
		return nil, errors.New("unavailable builder")
	}
	for _, tc := range []struct {
		name      string
		index     v1.ImageIndex
		platforms []string
		block     bool
	}{
		{"all", index, nil, true},
		{"arm64", index, []string{"linux/arm64"}, true},
		{"amd64", index, []string{"linux/amd64"}, false},
		{"platform from pinned config", missingPlatform, []string{"linux/arm64"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, remote.WriteIndex(ref, tc.index, remote.WithContext(t.Context())))
			opts := &types.Options{ExitOnEOL: true, Image: ref.Name(), Platforms: tc.platforms, Timeout: time.Minute, EOLAPIBaseURL: mirror.URL}
			err := CheckReusedImageOS(t.Context(), opts, report)
			if tc.block {
				require.ErrorIs(t, err, types.ErrLifecyclePolicy)
				require.ErrorContains(t, err, "linux/arm64")
			} else {
				require.NoError(t, err)
			}
		})
	}
	t.Run("selected child conversion with tag allowlist", func(t *testing.T) {
		require.NoError(t, remote.WriteIndex(ref, index, remote.WithContext(t.Context())))
		child := ref.Context().Digest(m.Manifests[1].Digest.String()).Name()
		policy, err := json.Marshal(&policytypes.Policy{Rules: []*policytypes.Rule{
			{Action: policytypes.PolicyAction_DENY, Selector: &policytypes.Selector{Identifier: imageSourceScheme + ref.Context().Name() + "*", MatchType: policytypes.MatchType_WILDCARD}},
			{Action: policytypes.PolicyAction_ALLOW, Selector: &policytypes.Selector{
				Identifier:  imageSourceScheme + ref.Name(),
				Constraints: []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Condition: policytypes.AttrMatch_NOTEQUAL, Value: pb.AttrImageResolveModePreferLocal}},
			}},
			{
				Action: policytypes.PolicyAction_CONVERT,
				Selector: &policytypes.Selector{
					Identifier:  imageSourceScheme + child,
					Constraints: []*policytypes.AttrConstraint{{Key: pb.AttrImageResolveMode, Condition: policytypes.AttrMatch_EQUAL, Value: pb.AttrImageResolveModeForcePull}},
				},
				Updates: &policytypes.Update{Identifier: "docker-image://replacement.invalid/app:other"},
			},
		}})
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "policy.json")
		require.NoError(t, os.WriteFile(path, policy, 0o600))
		t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", path)
		attempts := 0
		bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) {
			attempts++
			return nil, errors.New("no builder")
		}
		opts := &types.Options{ExitOnEOL: true, Image: ref.Name(), Timeout: time.Minute}
		clean := &unversioned.UpdateManifest{}
		require.ErrorIs(t, CheckReusedImageOS(t.Context(), opts, clean), types.ErrImageReuseConversion)
		require.Zero(t, attempts, "reject a converted child before opening the builder")
		opts.Platforms = []string{"linux/amd64"}
		require.NoError(t, CheckReusedImageOS(t.Context(), opts, clean))
		require.Equal(t, 1, attempts, "the allowed tag still authorizes the selected unchanged digest")
	})
	require.Zero(t, localReads.Load(), "a registry output must never be selected from the local daemon")
}

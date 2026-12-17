package buildkit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// testRegistry is an in-memory registry that records the Authorization header
// of every request. A private one challenges requests without credentials.
type testRegistry struct {
	host string
	mu   sync.Mutex
	auth []string
}

// allowLoopbackRegistries lets anonymous lookups reach the in-memory test
// registries, which listen on the loopback interface.
func allowLoopbackRegistries(t *testing.T) {
	t.Helper()
	original := anonymousAddressAllowed
	anonymousAddressAllowed = func(addr netip.Addr) bool { return addr.Unmap().IsLoopback() || original(addr) }
	t.Cleanup(func() { anonymousAddressAllowed = original })
}

func newTestRegistry(t *testing.T, private bool) *testRegistry {
	t.Helper()
	allowLoopbackRegistries(t)
	r := &testRegistry{}
	handler := registry.New(registry.Logger(stdlog.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		authorization := req.Header.Get("Authorization")
		r.mu.Lock()
		r.auth = append(r.auth, authorization)
		r.mu.Unlock()
		if private && authorization == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	r.host = strings.TrimPrefix(server.URL, "http://")
	return r
}

func (r *testRegistry) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auth = nil
}

func (r *testRegistry) authorizations() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auth...)
}

// requireOnlyAnonymousRequests fails unless the registry was reached, and
// only by requests without credentials. It forgets those requests.
func (r *testRegistry) requireOnlyAnonymousRequests(t *testing.T) {
	t.Helper()
	headers := r.authorizations()
	require.NotEmpty(t, headers, "the repository is read from its registry")
	for _, header := range headers {
		require.Empty(t, header)
	}
	r.reset()
}

// repatchLabels are the labels of a Copa output built on baseImage, with the
// patch origin it records there when origin is set.
func repatchLabels(baseImage string, origin digest.Digest) map[string]string {
	labels := map[string]string{"BaseImage": baseImage}
	if origin != "" {
		maps.Copy(labels, (&types.SourceLineage{Kind: types.PatchOriginImage, Name: baseImage, Digest: origin}).Annotations())
	}
	return labels
}

func labeledConfig(t *testing.T, config []byte, labels map[string]string) []byte {
	t.Helper()
	updated, err := AddImageConfigLabels(config, labels)
	require.NoError(t, err)
	return updated
}

// stateSourceOp returns the one source operation state reads.
func stateSourceOp(t *testing.T, state *llb.State, platform *specs.Platform) *pb.SourceOp {
	t.Helper()
	definition, err := state.Marshal(t.Context(), llb.Platform(*platform))
	require.NoError(t, err)
	var sources []*pb.SourceOp
	for _, data := range definition.Def {
		var op pb.Op
		require.NoError(t, op.UnmarshalVT(data))
		if source := op.GetSource(); source != nil {
			sources = append(sources, source)
		}
	}
	require.Len(t, sources, 1)
	return sources[0]
}

// push stores an image with config and no layers at ref and returns its
// manifest digest and the config bytes the registry serves.
func (r *testRegistry) push(t *testing.T, ref string, config []byte) (digest.Digest, []byte) {
	t.Helper()
	var file v1.ConfigFile
	require.NoError(t, json.Unmarshal(config, &file))
	img, err := mutate.ConfigFile(empty.Image, &file)
	require.NoError(t, err)
	parsed, err := name.ParseReference(r.host + "/" + ref)
	require.NoError(t, err)
	require.NoError(t, remote.Write(parsed, img, remote.WithAuth(&authn.Basic{Username: "user", Password: "pass"})))
	manifestDigest, err := img.Digest()
	require.NoError(t, err)
	raw, err := img.RawConfigFile()
	require.NoError(t, err)
	r.reset()
	return digest.Digest(manifestDigest.String()), raw
}

// configureCredentials makes the default keychain hold credentials for hosts,
// so a lookup that consults it would send them.
func configureCredentials(t *testing.T, hosts ...string) {
	t.Helper()
	auths := map[string]map[string]string{}
	for _, host := range hosts {
		auths[host] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("user:pass"))}
	}
	data, err := json.Marshal(map[string]any{"auths": auths})
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600))
	t.Setenv("DOCKER_CONFIG", dir)
}

func TestSameRepository(t *testing.T) {
	for _, tc := range []struct {
		left, right string
		want        bool
	}{
		{"registry.example/app:1.0", "registry.example/app:1.0-patched", true},
		{"registry.example/app:1.0", "registry.example/app@" + digest.FromString("x").String(), true},
		{"nginx:1.25", "docker.io/library/nginx:latest", true},
		{"index.docker.io/library/nginx:1.25", "nginx", true},
		{"registry.example/app:1.0", "registry.example/secret:1.0", false},
		{"registry.example/team/app", "registry.example/team/app/sub", false},
		{"registry.example/app", "other.example/app", false},
		{"registry.example:443/app", "registry.example/app", false},
		{"Registry.example/app", "registry.example/app", false},
		{"not a reference", "registry.example/app", false},
		{"", "registry.example/app", false},
	} {
		assert.Equal(t, tc.want, SameRepository(tc.left, tc.right), "%s vs %s", tc.left, tc.right)
	}
}

// Anonymous lookups must never present credentials, even when the default
// keychain holds them for the registry and the registry asks for them.
func TestAnonymousLookupsSendNoCredentials(t *testing.T) {
	private, public := newTestRegistry(t, true), newTestRegistry(t, false)
	configureCredentials(t, private.host, public.host)
	config := originalTestConfig(t, []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{"com.example":"x"}}}`))
	privateDigest, _ := private.push(t, "secret/app:1.0", config)
	publicDigest, publicConfig := public.push(t, "os/base:1.0", config)
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}

	// The keychain path presents the configured credentials when challenged,
	// so the private registry would observe a leak.
	privateRef, err := name.ParseReference(private.host + "/secret/app:1.0")
	require.NoError(t, err)
	_, err = remote.Get(privateRef, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	require.NoError(t, err)
	require.Contains(t, private.authorizations(), "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pass")))
	private.reset()

	t.Run("private", func(t *testing.T) {
		_, _, err := resolveAnonymousImageConfig(t.Context(), private.host+"/secret/app:1.0", platform)
		require.ErrorIs(t, err, ErrAnonymousLookup)
		_, err = ResolveImageSourceAnonymously(t.Context(), private.host+"/secret/app:1.0")
		require.ErrorIs(t, err, ErrAnonymousLookup)
		_, _, err = ReadImageMetadataAnonymously(t.Context(), private.host+"/secret/app@"+privateDigest.String())
		require.ErrorIs(t, err, ErrAnonymousLookup)
		private.requireOnlyAnonymousRequests(t)
	})

	t.Run("public", func(t *testing.T) {
		root, got, err := resolveAnonymousImageConfig(t.Context(), public.host+"/os/base:1.0", platform)
		require.NoError(t, err)
		assert.Equal(t, publicDigest, root)
		assert.Equal(t, publicConfig, got)
		source, err := ResolveImageSourceAnonymously(t.Context(), public.host+"/os/base:1.0")
		require.NoError(t, err)
		assert.Equal(t, publicDigest, source.Descriptor.Digest)
		assert.True(t, source.Registry)
		_, labels, err := ReadImageMetadataAnonymously(t.Context(), public.host+"/os/base@"+publicDigest.String())
		require.NoError(t, err)
		assert.Equal(t, "x", labels["com.example"])
		public.requireOnlyAnonymousRequests(t)
	})
}

// BaseImage and origin labels are written by whoever pushed the image. They
// may only reach content with the caller's authority in the image's own
// repository; any other repository is read anonymously.
func TestUpdateImageConfigDataUsesCallerAuthorityOnlyForOwnRepository(t *testing.T) {
	const app = "registry.example/app:1.0-patched"
	appDigest := digest.FromString(app)
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{"com.example.app":"kept"}}}`)
	private, public := newTestRegistry(t, true), newTestRegistry(t, false)
	configureCredentials(t, private.host, public.host)
	privateDigest, _ := private.push(t, "secret/os:base", originalTestConfig(t, runtime))
	publicDigest, _ := public.push(t, "os/base:1.0", originalTestConfig(t, runtime))
	privateBase, publicBase := private.host+"/secret/os:base", public.host+"/os/base:1.0"

	input := func(t *testing.T, baseImage string, origin digest.Digest) []byte {
		t.Helper()
		return labeledConfig(t, copaOutputTestConfig(t, runtime), repatchLabels(baseImage, origin))
	}
	// The caller's resolver has no expectations: any call fails the test.
	resolve := func(t *testing.T, supplied []byte) ([]byte, []byte, string, *types.SourceLineage, bool, error) {
		t.Helper()
		return updateImageConfigData(t.Context(), &mocks.MockGWClient{}, supplied, app, app, appDigest, platform)
	}

	for name, tc := range map[string]struct {
		baseImage string
		origin    digest.Digest
		registry  *testRegistry
	}{
		"legacy BaseImage in a private repository": {privateBase, "", private},
		"origin in a private repository":           {privateBase, privateDigest, private},
		// Anonymous lookups do not tell a missing image from a private one, so
		// neither can serve as an existence oracle. Both keep the image's layers.
		"recorded origin missing from a public repository": {publicBase, digest.FromString("other"), public},
	} {
		t.Run(name, func(t *testing.T) {
			config, patched, image, lineage, validated, err := resolve(t, input(t, tc.baseImage, tc.origin))
			require.NoError(t, err)
			assert.Nil(t, patched)
			assert.Equal(t, app, image)
			assert.Nil(t, lineage)
			assert.False(t, validated)
			labels := configLabels(t, config)
			assert.Equal(t, app, labels["BaseImage"])
			for _, key := range []string{types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest} {
				assert.NotContains(t, labels, key)
			}
			tc.registry.requireOnlyAnonymousRequests(t)
		})
	}

	t.Run("legacy BaseImage in a public repository", func(t *testing.T) {
		supplied := input(t, publicBase, "")
		config, patched, image, lineage, validated, err := resolve(t, supplied)
		require.NoError(t, err)
		assert.Equal(t, supplied, patched, "the image is re-patched from its public base")
		assert.Equal(t, public.host+"/os/base@"+publicDigest.String(), image, "the base is read at the resolved digest")
		assert.Nil(t, lineage)
		assert.False(t, validated)
		assert.Equal(t, publicBase, configLabels(t, config)["BaseImage"])
		public.requireOnlyAnonymousRequests(t)
	})

	t.Run("origin in a public repository", func(t *testing.T) {
		supplied := input(t, publicBase, publicDigest)
		_, patched, image, lineage, validated, err := resolve(t, supplied)
		require.NoError(t, err)
		assert.Equal(t, supplied, patched)
		assert.Equal(t, publicBase, image)
		assert.Equal(t, &types.SourceLineage{Kind: types.PatchOriginImage, Name: publicBase, Digest: publicDigest}, lineage)
		assert.True(t, validated)
		public.requireOnlyAnonymousRequests(t)
	})

	t.Run("public origin the image is not built on", func(t *testing.T) {
		// Readable content that contradicts the image is still an integrity error.
		supplied := labeledConfig(t, withTestLayers(t, runtime, testLayer{digest.FromString("other OS layer"), ""}, testPatchLayer), repatchLabels(publicBase, publicDigest))
		_, _, _, _, _, err := resolve(t, supplied)
		require.ErrorIs(t, err, ErrOriginIntegrity)
		public.requireOnlyAnonymousRequests(t)
	})
}

// An image whose recorded origin could not be read is patched as supplied
// without republishing that origin.
func TestInitializeBuildkitConfigMarksDiscardedOrigin(t *testing.T) {
	const app = "example.com/app:1.0-patched"
	private := newTestRegistry(t, true)
	configureCredentials(t, private.host)
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{}}}`)
	baseImage := private.host + "/secret/os:base"
	originDigest, _ := private.push(t, "secret/os:base", originalTestConfig(t, runtime))
	appConfig := labeledConfig(t, copaOutputTestConfig(t, runtime), repatchLabels(baseImage, originDigest))
	appDigest := digest.FromString("app")
	appRef := fmt.Sprintf("example.com/app@%s", appDigest)
	gateway := &locatorGateway{t: t, images: map[string]locatorMetadata{
		app:    {appDigest, appConfig},
		appRef: {appDigest, appConfig},
	}}
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}

	cfg, err := InitializeBuildkitConfig(t.Context(), gateway, app, platform)
	require.NoError(t, err)
	assert.True(t, cfg.OriginDiscarded)
	assert.Nil(t, cfg.PatchedConfigData)
	assert.Nil(t, cfg.SourceLineage)
	assert.Equal(t, appRef, stateSource(t, &cfg.ImageState, platform))
	private.requireOnlyAnonymousRequests(t)
}

// Only an origin refused by an anonymous lookup is discarded. A derived image
// whose same-repository origin resolves is patched as supplied with its own
// lineage, which a gateway that reports no input digest leaves empty; its
// origin labels must still be validated.
func TestDiscardedOriginIsReportedOnlyForRefusedOrigins(t *testing.T) {
	const (
		app    = "registry.example/app:1.0-derived"
		origin = "registry.example/app:base"
	)
	originDigest := digest.FromString("origin")
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{}}}`)
	derived := labeledConfig(t, withTestLayers(t, runtime, testOriginalLayer, testPatchLayer, testDerivedLayer), repatchLabels(origin, originDigest))

	client := &mocks.MockGWClient{}
	client.On("ResolveImageConfig", mock.Anything, origin, mock.Anything).Return(origin, originDigest, originalTestConfig(t, runtime), nil).Once()
	var outcome imageConfigOutcome
	_, patched, _, lineage, _, err := resolveImageConfigData(t.Context(), client, derived, app, app, "", platform, nil, &outcome)
	require.NoError(t, err)
	assert.Nil(t, patched, "a derived image is patched as supplied")
	assert.Nil(t, lineage, "no input digest leaves its lineage empty")
	assert.False(t, outcome.originDiscarded)
	client.AssertExpectations(t)

	private := newTestRegistry(t, true)
	configureCredentials(t, private.host)
	copied := labeledConfig(t, copaOutputTestConfig(t, runtime), repatchLabels(private.host+"/secret/os:base", originDigest))
	_, _, _, _, _, err = resolveImageConfigData(t.Context(), &mocks.MockGWClient{}, copied, app, app, "", platform, nil, &outcome)
	require.NoError(t, err)
	assert.True(t, outcome.originDiscarded)
}

func TestPubliclyRoutable(t *testing.T) {
	for want, addrs := range map[bool][]string{
		true: {"8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1"},
		false: {
			"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "fe80::1", "fd00::1", "224.0.0.1",
			// Special-purpose ranges.
			"100.64.0.1", "0.0.0.0", "64:ff9b:1::1", "::a00:5", "2001::1", "2001:db8::1", "fec0::1", "240.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.0.8", "192.0.2.1", "203.0.113.1",
			// An embedded IPv4 address is judged itself.
			"::ffff:10.0.0.1", "64:ff9b::a00:5", "2002:a00:5::1",
			// A zoned address is refused whatever it is.
			"64:ff9b::a00:5%1", "2002:a00:5::1%eth0", "2001:4860:4860::8888%1", "::ffff:10.0.0.1%1",
		},
	} {
		for _, addr := range addrs {
			assert.Equal(t, want, publiclyRoutable(netip.MustParseAddr(addr)), addr)
		}
	}
}

// A registry on the patching host's own network may protect nothing, relying
// on that network instead. Anonymous lookups never connect to it.
func TestAnonymousLookupsReachOnlyPublicAddresses(t *testing.T) {
	internal := newTestRegistry(t, false)
	config := originalTestConfig(t, []byte(`{"os":"linux","architecture":"amd64","config":{}}`))
	internalDigest, _ := internal.push(t, "internal/os:base", config)
	original := anonymousAddressAllowed
	anonymousAddressAllowed = publiclyRoutable
	t.Cleanup(func() { anonymousAddressAllowed = original })

	_, _, err := resolveAnonymousImageConfig(t.Context(), internal.host+"/internal/os:base", nil)
	require.ErrorIs(t, err, ErrAnonymousLookup)
	_, err = ResolveImageSourceAnonymously(t.Context(), internal.host+"/internal/os:base")
	require.ErrorIs(t, err, ErrAnonymousLookup)
	_, _, err = ReadImageMetadataAnonymously(t.Context(), internal.host+"/internal/os@"+internalDigest.String())
	require.ErrorIs(t, err, ErrAnonymousLookup)
	assert.Empty(t, internal.authorizations(), "no request reaches the internal registry")

	// Through a proxy only the proxy is dialed, so the target is checked first.
	for _, host := range []string{"localhost", "127.1.2.3", "10.0.0.1", "::1"} {
		_, err := publicAddress(t.Context(), host)
		require.ErrorIs(t, err, errNonPublicAddress, host)
	}
}

// A proxy resolves a name again when it connects, so a proxied lookup asks
// the proxy to tunnel to the address that was checked rather than the name.
func TestProxiedAnonymousLookupsSendTheCheckedAddress(t *testing.T) {
	allowLoopbackRegistries(t)
	reg := httptest.NewTLSServer(registry.New(registry.Logger(stdlog.New(io.Discard, "", 0))))
	t.Cleanup(reg.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(reg.URL, "https://"))
	require.NoError(t, err)
	var file v1.ConfigFile
	require.NoError(t, json.Unmarshal(originalTestConfig(t, []byte(`{"os":"linux","architecture":"amd64","config":{}}`)), &file))
	img, err := mutate.ConfigFile(empty.Image, &file)
	require.NoError(t, err)
	pushRef, err := name.ParseReference("127.0.0.1:" + port + "/os/base:1.0")
	require.NoError(t, err)
	require.NoError(t, remote.Write(pushRef, img, remote.WithTransport(reg.Client().Transport)))
	imgDigest, err := img.Digest()
	require.NoError(t, err)

	// A CONNECT proxy that records the target it is asked to tunnel to.
	var mu sync.Mutex
	var tunnels []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		tunnels = append(tunnels, r.Host)
		mu.Unlock()
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		client, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(upstream, buffered); upstream.Close() }()
		go func() { _, _ = io.Copy(client, upstream); client.Close() }()
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)

	// The test certificate is valid for example.com, which the stub resolver
	// maps to the registry, as a public name would be.
	answers := map[string][]netip.Addr{
		"example.com": {netip.MustParseAddr("127.0.0.1")},
		"mixed.test":  {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.5")},
	}
	original := lookupNetIP
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) { return answers[host], nil }
	t.Cleanup(func() { lookupNetIP = original })
	pool := x509.NewCertPool()
	pool.AddCert(reg.Certificate())
	transport := newPublicOnlyTransport(
		func(*http.Request) (*url.URL, error) { return proxyURL, nil },
		&http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	)

	ref, err := name.ParseReference("example.com:" + port + "/os/base:1.0")
	require.NoError(t, err)
	descriptor, err := remote.Get(ref, remote.WithAuth(authn.Anonymous), remote.WithTransport(transport))
	require.NoError(t, err)
	assert.Equal(t, imgDigest, descriptor.Digest)
	mu.Lock()
	require.NotEmpty(t, tunnels)
	for _, target := range tunnels {
		assert.Equal(t, "127.0.0.1:"+port, target, "the proxy tunnels to the checked address")
	}
	tunnels = nil
	mu.Unlock()

	// A name with any internal address, and plain HTTP, are refused before the
	// proxy is used.
	ref, err = name.ParseReference("mixed.test:" + port + "/os/base:1.0")
	require.NoError(t, err)
	_, err = remote.Get(ref, remote.WithAuth(authn.Anonymous), remote.WithTransport(transport))
	require.Error(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com:"+port+"/v2/", http.NoBody)
	require.NoError(t, err)
	_, err = transport.RoundTrip(req)
	require.ErrorIs(t, err, errNonPublicAddress)
	mu.Lock()
	assert.Empty(t, tunnels)
	mu.Unlock()
}

// Redirects and token realms a registry names are dialed through the same
// checked transport, so neither reaches an address the lookup may not.
func TestAnonymousLookupsCheckRedirectsAndTokenRealms(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	var mu sync.Mutex
	var reached []string
	forbidden := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached = append(reached, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	forbidden.Listener = listener
	forbidden.Start()
	t.Cleanup(forbidden.Close)

	original := anonymousAddressAllowed
	allowed := netip.MustParseAddr("127.0.0.1")
	anonymousAddressAllowed = func(addr netip.Addr) bool { return addr.Unmap() == allowed }
	t.Cleanup(func() { anonymousAddressAllowed = original })

	for name, respond := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, forbidden.URL+"/v2/redirected", http.StatusTemporaryRedirect)
		},
		"token realm": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+forbidden.URL+`/token",service="registry"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				respond(w, r)
			}))
			t.Cleanup(public.Close)
			host := strings.TrimPrefix(public.URL, "http://")
			_, _, err := resolveAnonymousImageConfig(t.Context(), host+"/os/base:1.0", nil)
			require.ErrorIs(t, err, ErrAnonymousLookup)
			mu.Lock()
			defer mu.Unlock()
			assert.Positive(t, hits.Load(), "the allowed registry is reached")
			assert.Empty(t, reached, "nothing reaches the address the registry names")
		})
	}
}

// Copa reads an original in another repository anonymously, which the
// builder may not be able to do. Its layers start the image's own, so the
// builder reads them from the image instead of from that repository. A
// builder without layer-limit support reads the original by the digest Copa
// resolved, so it must be able to reach the original's registry.
func TestCrossRepositoryOriginsAreReadFromTheImage(t *testing.T) {
	public := newTestRegistry(t, false)
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{}}}`)
	original := public.host + "/os/base:1.0"
	originalDigest, originalConfig := public.push(t, "os/base:1.0", originalTestConfig(t, runtime))
	pinnedOriginal := public.host + "/os/base@" + originalDigest.String()
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}

	for name, labels := range map[string]map[string]string{
		"legacy BaseImage": repatchLabels(original, ""),
		"recorded origin":  repatchLabels(original, originalDigest),
	} {
		for _, layerLimit := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/layer limit %t", name, layerLimit), func(t *testing.T) {
				const app = "registry.example/app:1.0-patched"
				appConfig := labeledConfig(t, copaOutputTestConfig(t, runtime), labels)
				appDigest := digest.FromString(name)
				appRef := "registry.example/app@" + appDigest.String()
				// With layer-limit support, the builder sees only the image being
				// patched.
				images := map[string]locatorMetadata{
					app:    {appDigest, appConfig},
					appRef: {appDigest, appConfig},
				}
				var gateway gwclient.Client = &layerLimitGateway{locatorGateway{t: t, images: images}}
				if !layerLimit {
					images[pinnedOriginal] = locatorMetadata{originalDigest, originalConfig}
					gateway = &locatorGateway{t: t, images: images}
				}

				cfg, err := InitializeBuildkitConfig(t.Context(), gateway, app, platform)
				require.NoError(t, err)
				require.NotNil(t, cfg.PatchedConfigData, "re-patched from the original")
				if _, recorded := labels[types.AnnotationPatchOriginDigest]; recorded {
					require.True(t, cfg.SourceLineage.Valid(), "the verified origin is still recorded")
					assert.Equal(t, originalDigest, cfg.SourceLineage.Digest)
				}
				source := stateSourceOp(t, &cfg.ImageState, platform)
				if layerLimit {
					assert.Equal(t, "docker-image://"+appRef, source.Identifier)
					assert.Equal(t, "1", source.Attrs[pb.AttrImageLayerLimit])
				} else {
					assert.Equal(t, "docker-image://"+pinnedOriginal, source.Identifier)
					assert.NotContains(t, source.Attrs, pb.AttrImageLayerLimit)
				}
				public.requireOnlyAnonymousRequests(t)
			})
		}
	}
}

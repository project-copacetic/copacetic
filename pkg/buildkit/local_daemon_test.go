package buildkit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeImageDaemon serves one image. With keepsManifests it reports the image's
// descriptor, as a containerd image store does.
func fakeImageDaemon(t *testing.T, image v1.Image, tag string, keepsManifests bool) http.Handler {
	t.Helper()
	config, err := image.ConfigFile()
	require.NoError(t, err)
	rawConfig, err := image.RawConfigFile()
	require.NoError(t, err)
	inspect := map[string]any{
		"Id": fmt.Sprintf("sha256:%x", sha256.Sum256(rawConfig)), "Os": config.OS, "Architecture": config.Architecture,
		"RootFS": map[string]any{"Type": "layers"}, "Config": map[string]any{},
	}
	if keepsManifests {
		dgst, err := image.Digest()
		require.NoError(t, err)
		mediaType, err := image.MediaType()
		require.NoError(t, err)
		inspect["Descriptor"] = map[string]any{"mediaType": mediaType, "digest": dgst.String(), "size": 100}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.44")
		w.Header().Set("Ostype", "linux")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			fmt.Fprint(w, "OK")
		case strings.HasSuffix(r.URL.Path, "/info"):
			fmt.Fprint(w, `{"DriverStatus":[["Backing Filesystem","extfs"]]}`)
		case strings.HasSuffix(r.URL.Path, "/history"):
			fmt.Fprint(w, `[]`)
		case strings.HasSuffix(r.URL.Path, "/images/get"):
			ref, err := name.NewTag(tag)
			if err == nil {
				_ = tarball.Write(ref, image, w)
			}
		case strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(inspect)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"not found"}`)
		}
	})
}

func imageForPlatform(t *testing.T, os, arch string) v1.Image {
	t.Helper()
	image, err := random.Image(64, 1)
	require.NoError(t, err)
	config, err := image.ConfigFile()
	require.NoError(t, err)
	config = config.DeepCopy()
	config.OS, config.Architecture = os, arch
	image, err = mutate.ConfigFile(image, config)
	require.NoError(t, err)
	return image
}

// A local image whose config names no architecture has no known platform.
func TestDiscoverPlatformsOfLocalImageWithoutArchitecture(t *testing.T) {
	const tag = "noarch:1"
	daemon := httptest.NewServer(fakeImageDaemon(t, imageForPlatform(t, "linux", ""), tag, false))
	defer daemon.Close()
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(daemon.URL, "http://"))
	platforms, err := DiscoverPlatformsFromReferenceWithContext(t.Context(), tag)
	require.NoError(t, err)
	assert.Empty(t, platforms)
}

// A daemon selected only by the docker context is the local image store, so a
// same-named registry image must not replace the local one.
func TestImageLookupsUseDockerContext(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI is not installed")
	}
	server := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer server.Close()
	tag := strings.TrimPrefix(server.URL, "http://") + "/app:1.0"
	ref, err := name.ParseReference(tag)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, imageForPlatform(t, "linux", "amd64")))
	local := imageForPlatform(t, "linux", "arm64")

	// A unix socket path must be short, so do not use t.TempDir.
	dir, err := os.MkdirTemp("", "copa-context-")
	require.NoError(t, err)
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "docker.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	require.NoError(t, err)
	daemon := &httptest.Server{Listener: listener, Config: &http.Server{Handler: fakeImageDaemon(t, local, tag, true)}} //nolint:gosec // test server
	daemon.Start()
	defer daemon.Close()

	meta := filepath.Join(dir, "contexts", "meta", fmt.Sprintf("%x", sha256.Sum256([]byte("local"))))
	require.NoError(t, os.MkdirAll(meta, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(meta, "meta.json"),
		fmt.Appendf(nil, `{"Name":"local","Metadata":{},"Endpoints":{"docker":{"Host":"unix://%s"}}}`, socket), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"currentContext":"local"}`), 0o600))
	t.Setenv("DOCKER_CONFIG", dir)
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONTEXT", "")

	platforms, err := DiscoverPlatformsFromReferenceWithContext(t.Context(), tag)
	require.NoError(t, err)
	require.Len(t, platforms, 1)
	assert.Equal(t, "arm64", platforms[0].Architecture)

	source, err := ResolveImageSource(t.Context(), tag)
	require.NoError(t, err)
	want, err := local.Digest()
	require.NoError(t, err)
	assert.False(t, source.Registry)
	assert.Equal(t, want.String(), source.Descriptor.Digest.String())

	archive, err := openLocalImageArchive(t.Context(), tag)
	require.NoError(t, err)
	require.NoError(t, archive.Close())
}

package buildkit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	remotev1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	remoteTypes "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/client/llb/sourceresolver"
	exptypes "github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/auth/authprovider"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/utils"

	"github.com/stretchr/testify/mock"

	controlapi "github.com/moby/buildkit/api/services/control"
	bk_types "github.com/moby/buildkit/api/types"
	gateway "github.com/moby/buildkit/frontend/gateway/pb"
	"github.com/moby/buildkit/util/apicaps"
	caps "github.com/moby/buildkit/util/apicaps/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func testRemoteIndexDescriptor(digestHex string) *remote.Descriptor {
	raw := []byte(`{
		"schemaVersion":2,
		"mediaType":"application/vnd.oci.image.index.v1+json",
		"manifests":[
			{
				"mediaType":"application/vnd.oci.image.manifest.v1+json",
				"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"size":1,
				"platform":{"os":"linux","architecture":"amd64"}
			},
			{
				"mediaType":"application/vnd.oci.image.manifest.v1+json",
				"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"size":1,
				"platform":{"os":"linux","architecture":"arm64"}
			}
		]
	}`)
	return &remote.Descriptor{
		Descriptor: remotev1.Descriptor{
			MediaType: remoteTypes.OCIImageIndex,
			Size:      int64(len(raw)),
			Digest:    remotev1.Hash{Algorithm: "sha256", Hex: digestHex},
		},
		Manifest: raw,
	}
}

func TestGetVerifiedRemoteIndex(t *testing.T) {
	const requestedDigest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	ref, err := name.NewDigest("example.com/test/image@sha256:" + requestedDigest)
	require.NoError(t, err)

	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() { getRemoteImageDescriptor = originalRemote })

	tests := []struct {
		name     string
		desc     *remote.Descriptor
		fetchErr error
		wantErr  string
	}{
		{
			name: "matching immutable index",
			desc: testRemoteIndexDescriptor(requestedDigest),
		},
		{
			name:    "mismatched index digest",
			desc:    testRemoteIndexDescriptor("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
			wantErr: "does not match immutable reference",
		},
		{
			name: "single image manifest",
			desc: &remote.Descriptor{Descriptor: remotev1.Descriptor{
				MediaType: remoteTypes.OCIManifestSchema1,
				Digest:    remotev1.Hash{Algorithm: "sha256", Hex: requestedDigest},
			}},
			wantErr: "is not an image index",
		},
		{
			name:    "empty registry response",
			wantErr: "returned no descriptor",
		},
		{
			name:     "registry error",
			fetchErr: errors.New("registry unavailable"),
			wantErr:  "registry unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getRemoteImageDescriptor = func(gotRef name.Reference, _ ...remote.Option) (*remote.Descriptor, error) {
				assert.Equal(t, ref.String(), gotRef.String())
				return tt.desc, tt.fetchErr
			}

			got, err := GetVerifiedRemoteIndex(ref)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Same(t, tt.desc, got)
		})
	}
}

func TestResolveImageSourceUsesAuthoritativeLocalDigest(t *testing.T) {
	const topHex = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	raw := []byte(`{
		"schemaVersion":2,
		"mediaType":"application/vnd.oci.image.index.v1+json",
		"annotations":{"com.example":"preserved"},
		"manifests":[{
			"mediaType":"application/vnd.oci.image.manifest.v1+json",
			"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"size":1,
			"platform":{"os":"linux","architecture":"amd64"}
		}]
	}`)

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})
	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return &remote.Descriptor{
			Descriptor: remotev1.Descriptor{
				MediaType: remoteTypes.OCIImageIndex,
				Digest:    remotev1.Hash{Algorithm: "sha256", Hex: strings.Repeat("d", 64)},
				Size:      int64(len(raw)),
			},
			Manifest: raw,
		}, remotev1.Hash{Algorithm: "sha256", Hex: topHex}, true, nil
	}
	remoteCalled := false
	getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
		remoteCalled = true
		return nil, errors.New("remote lookup must not occur")
	}

	source, err := ResolveImageSource(t.Context(), "registry.example.com/team/app:latest")
	require.NoError(t, err)
	assert.False(t, remoteCalled)
	assert.Equal(t, "registry.example.com/team/app:latest", source.Name)
	assert.Equal(t, "sha256:"+topHex, source.Descriptor.Digest.String())
	require.NotNil(t, source.Index)
	assert.Equal(t, "preserved", source.Index.Annotations["com.example"])
	child, err := source.PlatformDescriptor(&ispec.Platform{OS: "linux", Architecture: "amd64"})
	require.NoError(t, err)
	assert.Equal(t, "sha256:"+strings.Repeat("a", 64), child.Digest.String())
}

func TestResolveImageSourceReconcilesIncompleteLocalIndexByDigest(t *testing.T) {
	const sourceHex = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	sourceDigest := remotev1.Hash{Algorithm: "sha256", Hex: sourceHex}
	localIndex := testRemoteIndexDescriptor(sourceHex)
	remoteIndex := testRemoteIndexDescriptor(sourceHex)

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})
	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return localIndex, sourceDigest, false, nil
	}
	getRemoteImageDescriptor = func(gotRef name.Reference, _ ...remote.Option) (*remote.Descriptor, error) {
		assert.Equal(t, "registry.example.com/team/app@"+sourceDigest.String(), gotRef.String())
		return remoteIndex, nil
	}

	source, err := ResolveImageSource(t.Context(), "registry.example.com/team/app:latest")
	require.NoError(t, err)
	assert.Equal(t, sourceDigest.String(), source.Descriptor.Digest.String())
	require.NotNil(t, source.Index)
}

func TestResolveImageSourceCancellation(t *testing.T) {
	for _, stage := range []string{"daemon inspect", "daemon image", "incomplete index", "cached index", "remote image"} {
		t.Run(stage, func(t *testing.T) {
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_ping" {
					w.Header().Set("API-Version", "1.52")
					w.WriteHeader(http.StatusOK)
					return
				}
				if r.URL.Path == "/v2/" {
					w.WriteHeader(http.StatusOK)
					return
				}
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			oldIndex, oldLocal, oldRemote := localImageIndex, tryGetManifestFromLocal, getRemoteImageDescriptor
			t.Cleanup(func() {
				localImageIndex, tryGetManifestFromLocal, getRemoteImageDescriptor = oldIndex, oldLocal, oldRemote
			})
			input := "example.invalid/app:latest"
			if stage == "daemon inspect" || stage == "daemon image" {
				t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(server.URL, "http://"))
				t.Setenv("DOCKER_API_VERSION", "1.52")
				t.Setenv("DOCKER_TLS_VERIFY", "")
				getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
					return nil, errors.New("must not fall back to registry after cancellation")
				}
				if stage == "daemon image" {
					localImageIndex = func(context.Context, string) (*ispec.Index, *ispec.Descriptor, bool, bool, error) {
						return nil, nil, true, true, nil
					}
				}
			} else {
				top := remotev1.Hash{Algorithm: "sha256", Hex: strings.Repeat("c", 64)}
				input = strings.TrimPrefix(server.URL, "http://") + "/app@" + top.String()
				tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
					if stage == "remote image" {
						return nil, remotev1.Hash{}, false, errors.New("no local source")
					}
					local := testRemoteIndexDescriptor(top.Hex)
					if stage == "cached index" {
						local.MediaType = remoteTypes.OCIManifestSchema1
						local.Digest.Hex = strings.Repeat("a", 64)
					}
					return local, top, stage == "cached index", nil
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				defer close(done)
				_, err := ResolveImageSource(ctx, input)
				result <- err
			}()
			defer func() {
				cancel()
				close(release)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("source resolution did not exit after releasing fixture")
				}
				server.Close()
			}()
			select {
			case <-started:
			case err := <-result:
				t.Fatalf("source returned before request started: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("source request did not start")
			}
			cancel()
			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				t.Fatal("source request ignored cancellation")
			}
		})
	}
}

func TestResolveImageSourceExpiredContext(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			want := context.Canceled
			if expired {
				cancel()
				ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				want = context.DeadlineExceeded
			} else {
				cancel()
			}
			defer cancel()
			oldLocal, oldRemote := tryGetManifestFromLocal, getRemoteImageDescriptor
			t.Cleanup(func() { tryGetManifestFromLocal, getRemoteImageDescriptor = oldLocal, oldRemote })
			tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
				t.Error("canceled source must not probe the daemon")
				return nil, remotev1.Hash{}, false, errors.New("no local source")
			}
			getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
				t.Error("canceled source must not probe the registry")
				return nil, errors.New("no remote source")
			}
			_, err := ResolveImageSource(ctx, "example.invalid/app:latest")
			require.ErrorIs(t, err, want)
		})
	}
}

func TestUpdateImageConfigDataCapturesSelectedBaseLineage(t *testing.T) {
	ctx := t.Context()
	t.Run("first patch", func(t *testing.T) {
		imageDigest := digest.FromString("first-source")
		configData := []byte(`{"config":{"labels":{}}}`)

		_, patched, baseImage, lineage, validated, err := updateImageConfigData(
			ctx,
			&mocks.MockGWClient{},
			configData,
			"alpine:3.20",
			"alpine:3.20",
			imageDigest,
			nil,
		)
		require.NoError(t, err)
		assert.Nil(t, patched)
		assert.Equal(t, "alpine:3.20", baseImage)
		assert.Equal(t, &types.SourceLineage{Kind: types.PatchOriginImage, Name: "docker.io/library/alpine:3.20", Digest: imageDigest}, lineage)
		assert.False(t, validated)
	})

	t.Run("re-patch validates recorded base on requested non-default platform", func(t *testing.T) {
		baseDigest := digest.FromString("original-base")
		platform := &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
		client := &mocks.MockGWClient{}
		client.On("ResolveImageConfig", mock.Anything, "docker.io/library/alpine@"+baseDigest.String(), mock.Anything).
			Run(func(args mock.Arguments) {
				resolveOpt, ok := args.Get(2).(sourceresolver.Opt)
				require.True(t, ok)
				require.NotNil(t, resolveOpt.ImageOpt)
				assert.Equal(t, platform, resolveOpt.ImageOpt.Platform)
			}).
			Return("docker.io/library/alpine@"+baseDigest.String(), baseDigest, originalTestConfig(t, []byte(`{"architecture":"arm64","variant":"v8","os":"linux","config":{"labels":{}}}`)), nil).
			Once()
		configData := []byte(fmt.Sprintf(`{"config":{"labels":{"sh.copa.patch.origin.kind":"image-ref","BaseImage":"docker.io/library/alpine@%s","%s":"docker.io/library/alpine:3.20","%s":"%s"}}}`,
			baseDigest,
			types.AnnotationPatchOriginName,
			types.AnnotationPatchOriginDigest,
			baseDigest,
		))
		configData = copaOutputTestConfig(t, configData)

		const patchedImage = "docker.io/library/alpine:patched"
		_, patched, _, lineage, validated, err := updateImageConfigData(ctx, client, configData, patchedImage, patchedImage, digest.FromString("patched"), platform)
		require.NoError(t, err)
		require.NotNil(t, patched)
		assert.Equal(t, &types.SourceLineage{Kind: types.PatchOriginImage, Name: "docker.io/library/alpine:3.20", Digest: baseDigest}, lineage)
		assert.True(t, validated)
		client.AssertExpectations(t)
	})
}

func TestCreateFinalOCILayoutIncludesIndexAnnotations(t *testing.T) {
	outputDir := t.TempDir()
	annotations := map[string]string{
		types.AnnotationPatchOriginKind:   types.PatchOriginImage,
		types.AnnotationPatchOriginName:   "registry.example.com/team/app:1.0",
		types.AnnotationPatchOriginDigest: digest.FromString("source-index").String(),
	}

	require.NoError(t, createFinalOCILayout(outputDir, nil, annotations))
	data, err := os.ReadFile(filepath.Join(outputDir, "index.json"))
	require.NoError(t, err)
	var index ispec.Index
	require.NoError(t, json.Unmarshal(data, &index))
	assert.Equal(t, annotations, index.Annotations)
}

func TestTryGetManifestFromLocalUsesDockerIndexMetadata(t *testing.T) {
	const imageRef = "registry.example.com/local:latest"
	indexDigest := digest.Digest("sha256:" + strings.Repeat("c", 64))
	originalLocalIndex := localImageIndex
	t.Cleanup(func() { localImageIndex = originalLocalIndex })

	localImageIndex = func(context.Context, string) (*ispec.Index, *ispec.Descriptor, bool, bool, error) {
		return &ispec.Index{
			MediaType: ispec.MediaTypeImageIndex,
			Manifests: []ispec.Descriptor{
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    digest.Digest("sha256:" + strings.Repeat("a", 64)),
					Platform:  &ispec.Platform{OS: "linux", Architecture: "amd64"},
				},
				{
					MediaType: ispec.MediaTypeImageManifest,
					Digest:    digest.Digest("sha256:" + strings.Repeat("b", 64)),
					Platform:  &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"},
				},
			},
		}, &ispec.Descriptor{MediaType: ispec.MediaTypeImageIndex, Digest: indexDigest}, true, true, nil
	}

	ref, err := name.ParseReference(imageRef)
	require.NoError(t, err)
	desc, sourceDigest, complete, err := getManifestFromLocal(t.Context(), ref)
	require.NoError(t, err)
	assert.True(t, complete)
	assert.True(t, desc.MediaType.IsIndex())
	manifestSum := sha256.Sum256(desc.Manifest)
	assert.Equal(t, fmt.Sprintf("sha256:%x", manifestSum), desc.Digest.String())
	assert.Equal(t, indexDigest.String(), sourceDigest.String())

	var index ispec.Index
	require.NoError(t, json.Unmarshal(desc.Manifest, &index))
	require.Len(t, index.Manifests, 2)
	assert.Equal(t, "amd64", index.Manifests[0].Platform.Architecture)
	assert.Equal(t, "arm64", index.Manifests[1].Platform.Architecture)
}

func TestResolvePreservedPlatformsDescriptorKeepsLocalIndexAuthoritative(t *testing.T) {
	const requestedDigest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	ref, err := name.NewDigest("example.com/test/image@sha256:" + requestedDigest)
	require.NoError(t, err)
	localIndex := testRemoteIndexDescriptor(requestedDigest)
	manifestSum := sha256.Sum256(localIndex.Manifest)
	localIndex.Digest = remotev1.Hash{Algorithm: "sha256", Hex: fmt.Sprintf("%x", manifestSum)}
	sourceDigest := remotev1.Hash{Algorithm: "sha256", Hex: requestedDigest}

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})
	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return localIndex, sourceDigest, true, nil
	}
	getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
		t.Fatal("remote registry must not be consulted for a locally inspected index")
		return nil, nil
	}

	got, isLocal, err := resolvePreservedPlatformsDescriptor(t.Context(), ref)
	require.NoError(t, err)
	assert.True(t, isLocal)
	assert.Same(t, localIndex, got)

	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return localIndex, remotev1.Hash{Algorithm: "sha256", Hex: strings.Repeat("d", 64)}, true, nil
	}
	_, _, err = resolvePreservedPlatformsDescriptor(t.Context(), ref)
	require.ErrorContains(t, err, "does not match immutable reference")
}

func TestResolvePreservedPlatformsDescriptorReconcilesIncompleteLocalIndex(t *testing.T) {
	const sourceHex = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	sourceDigest := remotev1.Hash{Algorithm: "sha256", Hex: sourceHex}
	localIndex := testRemoteIndexDescriptor(sourceHex)
	manifestSum := sha256.Sum256(localIndex.Manifest)
	localIndex.Digest = remotev1.Hash{Algorithm: "sha256", Hex: fmt.Sprintf("%x", manifestSum)}
	remoteIndex := testRemoteIndexDescriptor(sourceHex)

	immutableRef, err := name.NewDigest("example.com/test/image@" + sourceDigest.String())
	require.NoError(t, err)
	mutableRef, err := name.ParseReference("example.com/test/image:latest")
	require.NoError(t, err)

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})

	for _, ref := range []name.Reference{immutableRef, mutableRef} {
		t.Run(ref.Identifier(), func(t *testing.T) {
			tryGetManifestFromLocal = func(_ context.Context, gotRef name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
				assert.Equal(t, ref.String(), gotRef.String())
				return localIndex, sourceDigest, false, nil
			}
			getRemoteImageDescriptor = func(gotRef name.Reference, _ ...remote.Option) (*remote.Descriptor, error) {
				assert.Equal(t, ref.Context().Digest(sourceDigest.String()).String(), gotRef.String())
				return remoteIndex, nil
			}

			got, isLocal, err := resolvePreservedPlatformsDescriptor(t.Context(), ref)
			require.NoError(t, err)
			assert.False(t, isLocal)
			assert.Same(t, remoteIndex, got)
		})
	}
}

func TestResolvePreservedPlatformsDescriptorReconcilesImmutableIndex(t *testing.T) {
	const requestedDigest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	immutableRef, err := name.NewDigest("example.com/test/image@sha256:" + requestedDigest)
	require.NoError(t, err)
	mutableRef, err := name.ParseReference("example.com/test/image:latest")
	require.NoError(t, err)

	localChild := &remote.Descriptor{Descriptor: remotev1.Descriptor{
		MediaType: remoteTypes.OCIManifestSchema1,
		Digest:    remotev1.Hash{Algorithm: "sha256", Hex: requestedDigest},
	}}

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})

	remoteFailure := errors.New("registry unavailable")
	tests := []struct {
		name              string
		ref               name.Reference
		remoteDesc        *remote.Descriptor
		remoteErr         error
		wantRemoteCall    bool
		wantLocal         bool
		wantDescriptor    *remote.Descriptor
		wantManifestCount int
		wantErr           string
	}{
		{
			name:              "matching remote index replaces locally cached child",
			ref:               immutableRef,
			remoteDesc:        testRemoteIndexDescriptor(requestedDigest),
			wantRemoteCall:    true,
			wantLocal:         false,
			wantManifestCount: 2,
		},
		{
			name:           "matching remote single manifest keeps local child",
			ref:            immutableRef,
			remoteDesc:     localChild,
			wantRemoteCall: true,
			wantLocal:      true,
			wantDescriptor: localChild,
		},
		{
			name:           "mismatched remote digest fails closed",
			ref:            immutableRef,
			remoteDesc:     testRemoteIndexDescriptor("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
			wantRemoteCall: true,
			wantErr:        "does not match immutable reference",
		},
		{
			name:           "remote verification failure fails closed",
			ref:            immutableRef,
			remoteErr:      remoteFailure,
			wantRemoteCall: true,
			wantErr:        "verify immutable descriptor",
		},
		{
			name:           "mutable tag keeps locally cached child",
			ref:            mutableRef,
			wantLocal:      true,
			wantDescriptor: localChild,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remoteCalls := 0
			tryGetManifestFromLocal = func(_ context.Context, gotRef name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
				assert.Equal(t, tt.ref.String(), gotRef.String())
				return localChild, localChild.Digest, true, nil
			}
			getRemoteImageDescriptor = func(gotRef name.Reference, _ ...remote.Option) (*remote.Descriptor, error) {
				remoteCalls++
				assert.Equal(t, tt.ref.String(), gotRef.String())
				return tt.remoteDesc, tt.remoteErr
			}

			got, isLocal, err := resolvePreservedPlatformsDescriptor(t.Context(), tt.ref)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Nil(t, got)
				assert.False(t, isLocal)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantLocal, isLocal)
			}
			if tt.wantRemoteCall {
				assert.Equal(t, 1, remoteCalls)
			} else {
				assert.Zero(t, remoteCalls)
			}
			if tt.wantDescriptor != nil {
				assert.Same(t, tt.wantDescriptor, got)
			}
			if tt.wantManifestCount > 0 {
				index, err := got.ImageIndex()
				require.NoError(t, err)
				manifest, err := index.IndexManifest()
				require.NoError(t, err)
				assert.Len(t, manifest.Manifests, tt.wantManifestCount)
			}
		})
	}
}

func TestCreatePreservedOnlyOCILayoutMaterializesBlobs(t *testing.T) {
	registryServer := httptest.NewServer(registry.New())
	t.Cleanup(registryServer.Close)

	registryRef, err := name.NewTag(registryServer.Listener.Addr().String()+"/test/image:latest", name.Insecure)
	require.NoError(t, err)
	image, err := random.Image(1024, 1)
	require.NoError(t, err)
	index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add: image,
		Descriptor: remotev1.Descriptor{
			Platform: &remotev1.Platform{OS: "linux", Architecture: "amd64"},
		},
	})
	require.NoError(t, remote.WriteIndex(registryRef, index))

	originalLocal := tryGetManifestFromLocal
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		tryGetManifestFromLocal = originalLocal
		getRemoteImageDescriptor = originalRemote
	})
	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return nil, remotev1.Hash{}, false, errors.New("image is not available locally")
	}
	getRemoteImageDescriptor = remote.Get

	originalRef, err := reference.ParseNormalizedNamed(registryRef.String())
	require.NoError(t, err)
	outputDir := filepath.Join(t.TempDir(), "layout")
	err = createPreservedOnlyOCILayout(t.Context(),
		outputDir,
		[]types.PatchResult{{OriginalRef: originalRef}},
		[]types.PatchPlatform{{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}},
		OCILayoutExportOptions{},
	)
	require.NoError(t, err)

	layoutPath, err := layout.FromPath(outputDir)
	require.NoError(t, err)
	preservedIndex, err := layoutPath.ImageIndex()
	require.NoError(t, err)
	manifest, err := preservedIndex.IndexManifest()
	require.NoError(t, err)
	require.Len(t, manifest.Manifests, 1)
	preservedImage, err := preservedIndex.Image(manifest.Manifests[0].Digest)
	require.NoError(t, err)
	_, err = preservedImage.RawConfigFile()
	require.NoError(t, err)
	layers, err := preservedImage.Layers()
	require.NoError(t, err)
	require.Len(t, layers, 1)
	compressed, err := layers[0].Compressed()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, compressed.Close()) })
	_, err = io.Copy(io.Discard, compressed)
	require.NoError(t, err)
}

// Strict report discovery, used for OCI layout input, accepts every OS family
// a Copa package manager can patch, including Arch Linux, and rejects others.
func TestStrictReportDiscoveryOSFamilies(t *testing.T) {
	writeReport := func(t *testing.T, family string) string {
		t.Helper()
		dir := t.TempDir()
		report := fmt.Sprintf(`{
			"SchemaVersion":2,"ArtifactName":"example.com/test/image:latest","ArtifactType":"container_image",
			"Metadata":{"OS":{"Family":%q,"Name":"1"},"ImageConfig":{"architecture":"amd64"}},
			"Results":[]
		}`, family)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "amd64.json"), []byte(report), 0o600))
		return dir
	}

	found, err := DiscoverPlatformsFromReportStrict(writeReport(t, "archlinux"), "trivy")
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, "linux", found[0].OS)
	assert.Equal(t, "amd64", found[0].Architecture)

	_, err = DiscoverPlatformsFromReportStrict(writeReport(t, "windows"), "trivy")
	require.ErrorContains(t, err, `unsupported scan report OS "windows"`)
}

func TestDiscoverPlatformsReportMetadata(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-report-test-no-daemon.sock")
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	ref, err := name.NewTag(server.Listener.Addr().String()+"/test/report:latest", name.Insecure)
	require.NoError(t, err)
	reportDir := t.TempDir()
	reportFile := filepath.Join(reportDir, "amd64.json")
	require.NoError(t, os.WriteFile(reportFile, []byte(`{
		"SchemaVersion":2,"ArtifactName":"example.com/test/image:latest","ArtifactType":"container_image",
		"Metadata":{"OS":{"Family":"alpine","Name":"3.21.0"},"ImageConfig":{"architecture":"amd64"}},
		"Results":[{"Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{
			"VulnerabilityID":"CVE-2025-46394","PkgName":"busybox","InstalledVersion":"1.37.0-r8","FixedVersion":"1.37.0-r9"
		}]}]
	}`), 0o600))
	image, err := random.Image(128, 1)
	require.NoError(t, err)
	platform := &remotev1.Platform{OS: "linux", Architecture: "amd64", OSVersion: "fixture.1", OSFeatures: []string{"b", "a"}}
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: image, Descriptor: remotev1.Descriptor{Platform: platform}},
		mutate.IndexAddendum{Add: image, Descriptor: remotev1.Descriptor{Platform: &remotev1.Platform{OS: "linux", Architecture: "386"}}},
	)
	require.NoError(t, remote.WriteIndex(ref, index))
	found, err := DiscoverPlatforms(ref.String(), reportDir, "trivy")
	require.NoError(t, err)
	require.Len(t, found, 2)
	assert.False(t, found[0].ShouldPreserve)
	assert.Equal(t, reportFile, found[0].ReportFile)
	assert.Equal(t, platform.OSVersion, found[0].OSVersion)
	assert.Equal(t, platform.OSFeatures, found[0].OSFeatures)
	assert.True(t, found[1].ShouldPreserve)
	assert.Empty(t, found[1].ReportFile)

	// An underspecified report cannot select an arbitrary feature/version variant.
	other := *platform
	other.OSVersion = "fixture.2"
	index = mutate.AppendManifests(index, mutate.IndexAddendum{Add: image, Descriptor: remotev1.Descriptor{Platform: &other}})
	require.NoError(t, remote.WriteIndex(ref, index))
	_, err = DiscoverPlatforms(ref.String(), reportDir, "trivy")
	require.ErrorContains(t, err, "matches 2 image platforms")
}

// Two reports for one image platform must be rejected; otherwise the report
// read last would silently decide what is patched.
func TestDiscoverPlatformsRejectsMultipleReportsForOnePlatform(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///copa-report-test-no-daemon.sock")
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	ref, err := name.NewTag(server.Listener.Addr().String()+"/test/duplicate-reports:latest", name.Insecure)
	require.NoError(t, err)
	image, err := random.Image(128, 1)
	require.NoError(t, err)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: image, Descriptor: remotev1.Descriptor{Platform: &remotev1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: image, Descriptor: remotev1.Descriptor{Platform: &remotev1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	require.NoError(t, remote.WriteIndex(ref, index))

	reportDir := t.TempDir()
	for _, file := range []string{"amd64.json", "amd64-again.json"} {
		require.NoError(t, os.WriteFile(filepath.Join(reportDir, file), []byte(`{
			"SchemaVersion":2,"ArtifactName":"example.com/test/image:latest","ArtifactType":"container_image",
			"Metadata":{"OS":{"Family":"alpine","Name":"3.21.0"},"ImageConfig":{"architecture":"amd64"}},
			"Results":[]
		}`), 0o600))
	}
	_, err = DiscoverPlatforms(ref.String(), reportDir, "trivy")
	require.ErrorContains(t, err, "multiple reports target platform linux/amd64")
}

func TestPreservedPlatformsSourceRefKeepsCapturedDigestAfterTagMoves(t *testing.T) {
	mutableRef, err := reference.ParseNormalizedNamed("registry.example.com/team/app:latest")
	require.NoError(t, err)
	capturedDigest := digest.FromString("captured-current-index")
	capturedRef, err := reference.WithDigest(reference.TrimNamed(mutableRef), capturedDigest)
	require.NoError(t, err)
	movedRef, err := reference.WithDigest(reference.TrimNamed(mutableRef), digest.FromString("moved-current-index"))
	require.NoError(t, err)

	got := preservedPlatformsSourceRef(
		[]types.PatchResult{{OriginalRef: mutableRef}},
		OCILayoutExportOptions{PreservedSourceRef: capturedRef},
	)
	assert.Equal(t, capturedRef.String(), got.String())
	assert.NotEqual(t, movedRef.String(), got.String(), "a moved mutable tag must not change the preservation source")
}

func TestDiscoverPlatformsMutableTagKeepsLocalPlatform(t *testing.T) {
	originalLocal := localImagePlatforms
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		localImagePlatforms = originalLocal
		getRemoteImageDescriptor = originalRemote
	})

	localImagePlatforms = func(context.Context, string) ([]ispec.Platform, bool, error) {
		return []ispec.Platform{{OS: "linux", Architecture: "arm64"}}, true, nil
	}
	getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
		t.Fatal("mutable local image reference must not be reconciled with a remote image")
		return nil, nil
	}

	platforms, err := DiscoverPlatformsFromReference("example.com/test/image:latest")
	require.NoError(t, err)
	require.Len(t, platforms, 1)
	assert.Equal(t, "arm64", platforms[0].Architecture)
}

func TestDiscoverPlatformsDigestReconcilesMatchingRemoteIndex(t *testing.T) {
	originalLocal := localImagePlatforms
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		localImagePlatforms = originalLocal
		getRemoteImageDescriptor = originalRemote
	})

	localImagePlatforms = func(context.Context, string) ([]ispec.Platform, bool, error) {
		return []ispec.Platform{{OS: "linux", Architecture: "arm64"}}, true, nil
	}
	getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
		return testRemoteIndexDescriptor("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"), nil
	}

	platforms, err := DiscoverPlatformsFromReference("example.com/test/image@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
	require.NoError(t, err)
	require.Len(t, platforms, 2)
	assert.Equal(t, "amd64", platforms[0].Architecture)
	assert.Equal(t, "arm64", platforms[1].Architecture)
}

func TestDiscoverPlatformsDigestKeepsLocalPlatformWhenRemoteDigestDiffers(t *testing.T) {
	originalLocal := localImagePlatforms
	originalRemote := getRemoteImageDescriptor
	t.Cleanup(func() {
		localImagePlatforms = originalLocal
		getRemoteImageDescriptor = originalRemote
	})

	localImagePlatforms = func(context.Context, string) ([]ispec.Platform, bool, error) {
		return []ispec.Platform{{OS: "linux", Architecture: "arm64"}}, true, nil
	}
	getRemoteImageDescriptor = func(name.Reference, ...remote.Option) (*remote.Descriptor, error) {
		return testRemoteIndexDescriptor("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"), nil
	}

	platforms, err := DiscoverPlatformsFromReference("example.com/test/image@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
	require.NoError(t, err)
	require.Len(t, platforms, 1)
	assert.Equal(t, "arm64", platforms[0].Architecture)
}

func TestExtractFileFromStateWithLimit(t *testing.T) {
	const (
		path  = "/untrusted/file"
		limit = int64(4)
	)

	statFailure := errors.New("stat failed")
	readFailure := errors.New("read failed")
	tests := []struct {
		name          string
		stat          *fstypes.Stat
		statErr       error
		readData      []byte
		readErr       error
		want          []byte
		wantErr       error
		wantErrText   string
		wantRead      bool
		wantReadRange *gwclient.FileRange
	}{
		{
			name:          "exact boundary",
			stat:          &fstypes.Stat{Size: limit},
			readData:      []byte("data"),
			want:          []byte("data"),
			wantRead:      true,
			wantReadRange: &gwclient.FileRange{Offset: 0, Length: int(limit + 1)},
		},
		{
			name:        "oversized",
			stat:        &fstypes.Stat{Size: limit + 1},
			wantErrText: "exceeding the maximum allowed size of 4 bytes",
		},
		{
			name:        "missing",
			stat:        &fstypes.Stat{},
			statErr:     fs.ErrNotExist,
			wantErr:     fs.ErrNotExist,
			wantErrText: "unable to stat",
		},
		{
			name:        "stat failure",
			stat:        &fstypes.Stat{},
			statErr:     statFailure,
			wantErr:     statFailure,
			wantErrText: "unable to stat",
		},
		{
			name:          "read failure",
			stat:          &fstypes.Stat{Size: limit},
			readData:      []byte{},
			readErr:       readFailure,
			wantErr:       readFailure,
			wantErrText:   "unable to read",
			wantRead:      true,
			wantReadRange: &gwclient.FileRange{Offset: 0, Length: int(limit + 1)},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := &mocks.MockReference{}
			ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).
				Return(test.stat, test.statErr).
				Once()
			if test.wantRead {
				ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
					Filename: path,
					Range:    test.wantReadRange,
				}).Return(test.readData, test.readErr).Once()
			}

			result := gwclient.NewResult()
			result.SetRef(ref)
			client := &mocks.MockGWClient{}
			client.On("Solve", mock.Anything, mock.Anything).
				Return(result, nil).
				Once()
			state := llb.Scratch()

			got, err := ExtractFileFromStateWithLimit(t.Context(), client, &state, path, limit)
			if test.wantErr == nil && test.wantErrText == "" {
				require.NoError(t, err)
				assert.Equal(t, test.want, got)
			} else {
				require.Error(t, err)
				if test.wantErr != nil {
					require.ErrorIs(t, err, test.wantErr)
				}
				if test.wantErrText != "" {
					require.ErrorContains(t, err, test.wantErrText)
				}
			}

			client.AssertExpectations(t)
			ref.AssertExpectations(t)
			if !test.wantRead {
				ref.AssertNotCalled(t, "ReadFile", mock.Anything, mock.Anything)
			}
		})
	}
}

func TestReadFileWithLimitChunksGatewayResponses(t *testing.T) {
	const path = "/large/untrusted/file"

	firstChunk := make([]byte, int(maxGatewayReadFileChunkSize))
	for i := range firstChunk {
		firstChunk[i] = byte(i)
	}
	lastChunk := []byte("tail")
	fileSize := int64(len(firstChunk) + len(lastChunk))

	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).
		Return(&fstypes.Stat{Size: fileSize}, nil).
		Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: path,
		Range: &gwclient.FileRange{
			Offset: 0,
			Length: int(maxGatewayReadFileChunkSize),
		},
	}).Return(firstChunk, nil).Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: path,
		Range: &gwclient.FileRange{
			Offset: int(maxGatewayReadFileChunkSize),
			Length: len(lastChunk) + 1,
		},
	}).Return(lastChunk, nil).Once()

	got, err := ReadFileWithLimit(t.Context(), ref, path, fileSize)
	require.NoError(t, err)
	require.Len(t, got, int(fileSize))
	assert.Equal(t, firstChunk, got[:len(firstChunk)])
	assert.Equal(t, lastChunk, got[len(firstChunk):])
	ref.AssertExpectations(t)
}

func TestReadFileWithLimitUsesResolvedSymlinkSize(t *testing.T) {
	const (
		path  = "/etc/os-release"
		limit = int64(64)
	)
	contents := []byte("ID=ubuntu\nVERSION_ID=24.04\n")

	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).
		Return(&fstypes.Stat{Size: limit + 1, Mode: uint32(os.ModeSymlink)}, nil).
		Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: path,
		Range:    &gwclient.FileRange{Offset: 0, Length: int(limit + 1)},
	}).Return(contents, nil).Once()

	got, err := ReadFileWithLimit(t.Context(), ref, path, limit)
	require.NoError(t, err)
	assert.Equal(t, contents, got)
	ref.AssertExpectations(t)
}

func TestReadFileWithLimitRejectsOversizedResolvedSymlink(t *testing.T) {
	const (
		path  = "/etc/os-release"
		limit = int64(4)
	)

	ref := &mocks.MockReference{}
	ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: path}).
		Return(&fstypes.Stat{Size: 1, Mode: uint32(os.ModeSymlink)}, nil).
		Once()
	ref.On("ReadFile", mock.Anything, gwclient.ReadRequest{
		Filename: path,
		Range:    &gwclient.FileRange{Offset: 0, Length: int(limit + 1)},
	}).Return([]byte("12345"), nil).Once()

	_, err := ReadFileWithLimit(t.Context(), ref, path, limit)
	require.ErrorContains(t, err, "exceeds the maximum allowed size of 4 bytes")
	ref.AssertExpectations(t)
}

func TestMatchingPlatformDescriptorUsesCompleteNormalizedIdentity(t *testing.T) {
	descriptor := func(hex string, platform ispec.Platform) remotev1.Descriptor {
		imagePlatform := remotev1.Platform{
			OS:           platform.OS,
			Architecture: platform.Architecture,
			Variant:      platform.Variant,
			OSVersion:    platform.OSVersion,
			OSFeatures:   platform.OSFeatures,
		}
		return remotev1.Descriptor{
			Digest:   remotev1.Hash{Algorithm: "sha256", Hex: hex},
			Platform: &imagePlatform,
		}
	}

	t.Run("arm64 v8 is equivalent to omitted variant", func(t *testing.T) {
		manifest := &remotev1.IndexManifest{Manifests: []remotev1.Descriptor{
			descriptor(strings.Repeat("a", 64), ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}),
		}}
		target := ispec.Platform{OS: "linux", Architecture: "arm64"}
		got, err := matchingPlatformDescriptor(manifest, &target)
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("a", 64), got.Digest.Hex)
	})

	t.Run("os version and features must match", func(t *testing.T) {
		manifest := &remotev1.IndexManifest{Manifests: []remotev1.Descriptor{
			descriptor(strings.Repeat("a", 64), ispec.Platform{
				OS: "windows", Architecture: "amd64", OSVersion: "10.0.1", OSFeatures: []string{"win32k"},
			}),
			descriptor(strings.Repeat("b", 64), ispec.Platform{
				OS: "windows", Architecture: "amd64", OSVersion: "10.0.2", OSFeatures: []string{"gpu", "win32k"},
			}),
		}}
		target := ispec.Platform{
			OS: "windows", Architecture: "amd64", OSVersion: "10.0.2", OSFeatures: []string{"win32k", "gpu"},
		}
		got, err := matchingPlatformDescriptor(manifest, &target)
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("b", 64), got.Digest.Hex)
	})

	t.Run("empty variant is not a wildcard", func(t *testing.T) {
		manifest := &remotev1.IndexManifest{Manifests: []remotev1.Descriptor{
			descriptor(strings.Repeat("a", 64), ispec.Platform{OS: "linux", Architecture: "arm", Variant: "v6"}),
		}}
		target := ispec.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}
		_, err := matchingPlatformDescriptor(manifest, &target)
		require.ErrorContains(t, err, "contains no descriptor")
	})

	t.Run("ambiguous normalized matches fail", func(t *testing.T) {
		manifest := &remotev1.IndexManifest{Manifests: []remotev1.Descriptor{
			descriptor(strings.Repeat("a", 64), ispec.Platform{OS: "linux", Architecture: "arm64"}),
			descriptor(strings.Repeat("b", 64), ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}),
		}}
		target := ispec.Platform{OS: "linux", Architecture: "arm64"}
		_, err := matchingPlatformDescriptor(manifest, &target)
		require.ErrorContains(t, err, "multiple descriptors")
	})
}

func TestAddOCIExportMetadata(t *testing.T) {
	result := gwclient.NewResult()
	metadata := platformExportMetadata{
		Config: []byte(`{"architecture":"arm64","os":"linux","config":{"User":"101"}}`),
		Annotations: map[string]string{
			"sh.copa.chisel.release":          "ubuntu-24.04",
			"sh.copa.chisel.version":          "v1.4.2",
			types.AnnotationPatchOriginKind:   types.PatchOriginImage,
			types.AnnotationPatchOriginName:   "registry.example.com/team/app:1.0",
			types.AnnotationPatchOriginDigest: digest.FromString("source-manifest").String(),
		},
	}

	require.NoError(t, addOCIExportMetadata(result, metadata))
	assert.Equal(t, metadata.Config, result.Metadata[exptypes.ExporterImageConfigKey])
	for key, value := range metadata.Annotations {
		assert.Equal(t, []byte(value), result.Metadata[exptypes.AnnotationManifestKey(nil, key)])
	}
}

const (
	goosDarwin  = "darwin"
	goosWindows = "windows"
)

type mockControlServer struct {
	controlapi.ControlServer
}

func (s *mockControlServer) ListWorkers(context.Context, *controlapi.ListWorkersRequest) (*controlapi.ListWorkersResponse, error) {
	return &controlapi.ListWorkersResponse{
		Record: []*bk_types.WorkerRecord{},
	}, nil
}

func (s *mockControlServer) Session(controlapi.Control_SessionServer) error {
	return nil
}

func (s *mockControlServer) Status(*controlapi.StatusRequest, controlapi.Control_StatusServer) error {
	return nil
}

func (s *mockControlServer) Solve(context.Context, *controlapi.SolveRequest) (*controlapi.SolveResponse, error) {
	return &controlapi.SolveResponse{}, nil
}

type mockLLBBridgeServer struct {
	gateway.LLBBridgeServer
	caps []*caps.APICap
}

func (m *mockLLBBridgeServer) Ping(context.Context, *gateway.PingRequest) (*gateway.PongResponse, error) {
	return &gateway.PongResponse{
		FrontendAPICaps: m.caps,
		LLBCaps:         m.caps,
	}, nil
}

func (m *mockLLBBridgeServer) Solve(context.Context, *gateway.SolveRequest) (*gateway.SolveResponse, error) {
	return &gateway.SolveResponse{}, nil
}

func makeCapList(capIDs ...apicaps.CapID) []*caps.APICap {
	var (
		ls   apicaps.CapList
		caps = make([]apicaps.Cap, 0, len(capIDs))
	)

	for _, id := range capIDs {
		caps = append(caps, apicaps.Cap{
			ID:      id,
			Enabled: true,
		})
	}

	ls.Init(caps...)
	return ls.All()
}

func newMockBuildkitAPI(t *testing.T, caps ...apicaps.CapID) string {
	// Use a shorter path strategy that works across platforms
	var sockPath string
	if runtime.GOOS == goosDarwin {
		// On macOS, use /tmp directly for shorter paths to avoid socket path length limits
		sockPath = filepath.Join(utils.DefaultTempWorkingFolder, fmt.Sprintf("bk-%d.sock", time.Now().UnixNano()))
	} else {
		// On other platforms, use temp dir but with shorter name
		tmp := t.TempDir()
		sockPath = filepath.Join(tmp, "bk.sock")
	}

	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		l.Close()
		if runtime.GOOS == goosDarwin {
			os.Remove(sockPath) // Clean up manually on macOS since we're not using TempDir
		}
	})

	srv := grpc.NewServer()
	t.Cleanup(srv.Stop)

	capList := makeCapList(caps...)
	gateway.RegisterLLBBridgeServer(srv, &mockLLBBridgeServer{
		LLBBridgeServer: &gateway.UnimplementedLLBBridgeServer{},
		caps:            capList,
	})

	control := &mockControlServer{
		ControlServer: &controlapi.UnimplementedControlServer{},
	}
	controlapi.RegisterControlServer(srv, control)

	go srv.Serve(l) // nolint:errcheck

	return l.Addr().String()
}

func unwrapErrors(err error) []error {
	// `errors.Unwrap` uses this interface
	// buildkit errors may be wrapped in this
	type stdUnwrap interface {
		Unwrap() error
	}

	// The type used by `errors.Join` uses this interface
	type joinedUnwrap interface {
		Unwrap() []error
	}

	var out []error
	switch v := err.(type) {
	case stdUnwrap:
		return unwrapErrors(v.Unwrap())
	case joinedUnwrap:
		for _, e := range v.Unwrap() {
			// multiple calls to `errors.Join` may result in nested wraps, so recurse on those errors
			out = append(out, unwrapErrors(e)...)
		}
	default:
		out = append(out, err)
	}

	return out
}

func checkMissingCapsError(t *testing.T, err error, caps ...apicaps.CapID) {
	t.Helper()
	lsErr := unwrapErrors(err)
	found := make(map[apicaps.CapID]bool, len(caps))
	for _, err := range lsErr {
		check := &apicaps.CapError{}
		if errors.As(err, &check) {
			found[check.ID] = true
		}
	}
	if len(found) != len(caps) {
		t.Errorf("expected %d errors, got: %d", len(caps), len(found))
		t.Error(lsErr)
	}
}

func TestGetServerNameFromAddr(t *testing.T) {
	testCases := []struct {
		name string
		addr string
		want string
	}{
		{
			name: "hostname",
			addr: "tcp://hostname:1234",
			want: "hostname",
		},
		{
			name: "IP address",
			addr: "tcp://127.0.0.1:1234",
			want: "127.0.0.1",
		},
		{
			name: "invalid URL",
			addr: "hostname:1234",
			want: "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := getServerNameFromAddr(tc.addr)
			if got != tc.want {
				t.Errorf("getServerNameFromAddr(%q) = %q, want %q", tc.addr, got, tc.want)
			}
		})
	}
}

func TestNewClient(t *testing.T) {
	ctx := context.Background()

	t.Run("custom buildkit addr", func(t *testing.T) {
		t.Run("missing caps", func(t *testing.T) {
			t.Parallel()
			addr := newMockBuildkitAPI(t)
			ctxT, cancel := context.WithTimeout(ctx, time.Second)
			bkOpts := Opts{
				Addr: "unix://" + addr,
			}
			client, err := NewClient(ctxT, bkOpts)
			cancel()
			assert.NoError(t, err)
			defer client.Close()

			ctxT, cancel = context.WithTimeout(ctx, time.Second)
			err = ValidateClient(ctxT, client)
			cancel()
			checkMissingCapsError(t, err, requiredCaps...)
		})
		t.Run("Invalid key path", func(t *testing.T) {
			t.Parallel()
			addr := newMockBuildkitAPI(t)
			ctxT, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			bkOpts := Opts{
				Addr:    `https://` + addr,
				KeyPath: `No-Keys-Exist/Here`,
			}
			_, err := NewClient(ctxT, bkOpts)
			assert.ErrorContains(t, err, "could not read certificate/key")
		})
		t.Run("with caps", func(t *testing.T) {
			t.Parallel()
			addr := newMockBuildkitAPI(t, requiredCaps...)

			ctxT, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			bkOpts := Opts{
				Addr: "unix://" + addr,
			}
			client, err := NewClient(ctxT, bkOpts)
			assert.NoError(t, err)
			defer client.Close()

			err = ValidateClient(ctxT, client)
			assert.NoError(t, err)
		})
		t.Run("default buildkit addr", func(t *testing.T) {
			t.Parallel()
			bkOpts := Opts{} // Initialize with default values
			client, err := NewClient(context.TODO(), bkOpts)
			assert.NoError(t, err)
			defer client.Close()
			err = ValidateClient(context.TODO(), client)
			assert.NoError(t, err)
		})
	})
}

func TestArrayFile(t *testing.T) {
	type spec struct {
		desc     string
		input    []string
		expected string
	}

	tests := []spec{
		{
			desc:     "single element, must have newline at the end of the file",
			input:    []string{"line"},
			expected: "line\n",
		},
		{
			desc:     "multiple elements, must have newline at the end of the file",
			input:    []string{"line", "another"},
			expected: "line\nanother\n",
		},
		{
			desc:     "empty array produces empty file",
			input:    []string{},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			b := ArrayFile(tt.input)
			assert.Equal(t, tt.expected, string(b))
		})
	}
}

func TestSetupLabels(t *testing.T) {
	tests := []struct {
		testName      string
		configData    []byte
		expectBaseImg string
		expectImage   string
		expectError   bool
	}{
		{
			"No labels",
			[]byte(`{"config": {}}`),
			"",
			"test_image",
			false,
		},
		{
			"Labels no base",
			[]byte(`{"config": {"labels": {}}}`),
			"",
			"test_image",
			false,
		},
		{
			"Labels with base image",
			[]byte(`{"config": {"labels": {"BaseImage": "existing_base_image"}}}`),
			"existing_base_image",
			"existing_base_image",
			false,
		},
		{
			"Invalid JSON",
			[]byte(`{"config": {"labels": {"BaseImage": "existing_base_image"}`),
			"",
			"",
			true,
		},
	}
	for _, test := range tests {
		t.Run(test.testName, func(t *testing.T) {
			image := "test_image"
			baseImage, updatedConfigData, _ := setupLabels(image, test.configData)

			if test.expectError {
				assert.Equal(t, "", baseImage)
				assert.Nil(t, updatedConfigData)
			} else {
				assert.Equal(t, test.expectBaseImg, baseImage)

				var updatedConfig ispec.Image
				err := json.Unmarshal(updatedConfigData, &updatedConfig)
				assert.NoError(t, err)
				assert.Equal(t, test.expectImage, updatedConfig.Config.Labels["BaseImage"])
			}
		})
	}
}

func TestSetupLabelsPreservesBaseImageThroughAnnotationMerge(t *testing.T) {
	const image = "registry.example.com/application:latest"
	input := []byte(`{"config":{"Labels":{"existing":"preserved"}}}`)

	baseImage, withBaseImage, err := setupLabels(image, input)
	require.NoError(t, err)
	assert.Empty(t, baseImage)

	updated, err := AddImageConfigLabels(withBaseImage, map[string]string{
		"sh.copa.chisel.release": "ubuntu-24.04",
	})
	require.NoError(t, err)

	var config ispec.Image
	require.NoError(t, json.Unmarshal(updated, &config))
	assert.Equal(t, image, config.Config.Labels["BaseImage"])
	assert.Equal(t, "preserved", config.Config.Labels["existing"])
	assert.Equal(t, "ubuntu-24.04", config.Config.Labels["sh.copa.chisel.release"])
}

func TestUpdateImageConfigData(t *testing.T) {
	ctx := context.Background()

	t.Run("No base image", func(t *testing.T) {
		mockClient := &mocks.MockGWClient{}
		configData := []byte(`{"config": {"labels": {"com.example.label": "value"}}}`)
		expectedData := []byte(`{"config": {"labels": {"com.example.label": "value"}, {"BaseImage": "myimage:latest"}}}`)
		image := "myimage:latest"

		resultConfig, resultPatched, resultImage, _, _, err := updateImageConfigData(ctx, mockClient, configData, image, image, digest.FromString(image), nil)
		if err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}

		if reflect.DeepEqual(expectedData, configData) {
			t.Errorf("Expected config data to be %s, got %s", configData, resultConfig)
		}

		if resultPatched != nil {
			t.Errorf("Expected patched config to be nil, got %s", resultPatched)
		}

		if resultImage != image {
			t.Errorf("Expected image to be %s, got %s", image, resultImage)
		}
	})

	t.Run("With base image", func(t *testing.T) {
		mockClient := &mocks.MockGWClient{}
		mockClient.On("ResolveImageConfig",
			mock.Anything, "rockylinux:latest", mock.Anything).
			Return("imageConfigString", digest.FromString("rockylinux:latest"), originalTestConfig(t, []byte(`{"os":"linux","architecture":"amd64","config":{"labels":{}}}`)), nil)

		configData := copaOutputTestConfig(t, []byte(`{"os":"linux","architecture":"amd64","config":{"labels":{"BaseImage":"rockylinux:latest"}}}`))
		image := "rockylinux:latest-patched"

		resultConfig, resultPatched, resultImage, _, _, err := updateImageConfigData(ctx, mockClient, configData, image, image, digest.FromString(image), nil)
		require.NoError(t, err)

		var result ispec.Image
		require.NoError(t, json.Unmarshal(resultConfig, &result))
		assert.Equal(t, "rockylinux:latest", result.Config.Labels["BaseImage"])
		assert.Equal(t, "rockylinux:latest", resultImage, "the legacy BaseImage should be the re-patch base")
		assert.NotNil(t, resultPatched, "the patched input config should be returned for a legacy re-patch")

		mockClient.AssertExpectations(t)
	})
}

func writeOCIInputTestBlob(t *testing.T, root, mediaType string, data []byte) ispec.Descriptor {
	t.Helper()
	dgst := digest.FromBytes(data)
	path := filepath.Join(root, "blobs", dgst.Algorithm().String(), dgst.Encoded())
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return ispec.Descriptor{MediaType: mediaType, Digest: dgst, Size: int64(len(data))}
}

func newOCIInputTestSource(t *testing.T) (*ocilayout.Source, ispec.Descriptor, []byte) {
	t.Helper()
	root := t.TempDir()
	configData := []byte(`{"architecture":"amd64","os":"linux","config":{"Labels":{"BaseImage":"registry.invalid/base:latest","existing":"kept"}},"rootfs":{"type":"layers","diff_ids":[]}}`)
	configDesc := writeOCIInputTestBlob(t, root, ispec.MediaTypeImageConfig, configData)
	manifestData, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ispec.MediaTypeImageManifest,
		"config":        configDesc,
		"layers":        []ispec.Descriptor{},
	})
	require.NoError(t, err)
	manifestDesc := writeOCIInputTestBlob(t, root, ispec.MediaTypeImageManifest, manifestData)
	manifestDesc.Platform = &ispec.Platform{OS: "linux", Architecture: "amd64"}
	indexData, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     ispec.MediaTypeImageIndex,
		"manifests":     []ispec.Descriptor{manifestDesc},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, ispec.ImageLayoutFile), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, ispec.ImageIndexFile), indexData, 0o600))

	source, err := ocilayout.Open(t.Context(), root, filepath.Join(t.TempDir(), "output"), "")
	require.NoError(t, err)
	return source, manifestDesc, configData
}

func TestInitializeBuildkitConfigWithSourceKeepsResolutionLocal(t *testing.T) {
	source, manifestDesc, configData := newOCIInputTestSource(t)
	resolvedRef, err := source.ResolveReference()
	require.NoError(t, err)

	mockClient := &mocks.MockGWClient{}
	mockClient.On("ResolveImageConfig", mock.Anything, resolvedRef, mock.Anything).
		Return(resolvedRef, manifestDesc.Digest, configData, nil).
		Once()
	config, err := InitializeBuildkitConfigWithSource(t.Context(), mockClient, "example.com/acme/app:latest", "", manifestDesc.Platform, source)
	require.NoError(t, err)
	assert.Nil(t, config.PatchedConfigData)
	var image ispec.Image
	require.NoError(t, json.Unmarshal(config.ConfigData, &image))
	assert.Equal(t, "registry.invalid/base:latest", image.Config.Labels["BaseImage"])
	assert.Equal(t, "kept", image.Config.Labels["existing"])
	mockClient.AssertExpectations(t)

	solveOpt := client.SolveOpt{}
	addOCIStores(&solveOpt, OCILayoutExportOptions{state: &ociLayoutExportState{sources: []*ocilayout.Source{source}}})
	assert.NotNil(t, solveOpt.OCIStores[source.StoreID])
}

func TestCreatePreservedOnlyOCILayoutFromSourceIsAtomic(t *testing.T) {
	source, _, _ := newOCIInputTestSource(t)
	output := filepath.Join(t.TempDir(), "output")
	platform := types.PatchPlatform{
		Platform:       ispec.Platform{OS: "linux", Architecture: "amd64"},
		ShouldPreserve: true,
	}
	result := types.PatchResult{
		OriginalRef: source.Reference,
		PatchedRef:  source.Reference,
		PatchedDesc: &source.Descriptor,
		OCISource:   source,
	}
	require.NoError(t, CreateOCILayoutFromResultsWithOptions(
		output,
		[]types.PatchResult{result},
		[]types.PatchPlatform{platform},
		OCILayoutExportOptions{Atomic: true, OutputReference: "example.com/acme/app:patched"},
	))

	var index ispec.Index
	data, err := os.ReadFile(filepath.Join(output, ispec.ImageIndexFile))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &index))
	require.Len(t, index.Manifests, 1)
	assert.Equal(t, ispec.MediaTypeImageIndex, index.Manifests[0].MediaType)
	assert.Equal(t, "patched", index.Manifests[0].Annotations[ispec.AnnotationRefName])
	selectedIndexData, err := os.ReadFile(filepath.Join(output, "blobs", index.Manifests[0].Digest.Algorithm().String(), index.Manifests[0].Digest.Encoded()))
	require.NoError(t, err)
	var selectedIndex ispec.Index
	require.NoError(t, json.Unmarshal(selectedIndexData, &selectedIndex))
	require.Len(t, selectedIndex.Manifests, 1)
	assert.Equal(t, source.Descriptor.Digest, selectedIndex.Manifests[0].Digest)
	assert.NotEmpty(t, selectedIndex.Annotations["org.opencontainers.image.created"])
	assert.NotEmpty(t, selectedIndex.Annotations["sh.copa.patched"])
	_, err = os.Stat(filepath.Join(output, "blobs", source.Descriptor.Digest.Algorithm().String(), source.Descriptor.Digest.Encoded()))
	require.NoError(t, err)
	reopened, err := ocilayout.Open(t.Context(), output, filepath.Join(t.TempDir(), "next-output"), "example.com/acme/app:patched")
	require.NoError(t, err)
	platforms, err := reopened.Platforms(t.Context())
	require.NoError(t, err)
	require.Len(t, platforms, 1)
	assert.Equal(t, "amd64", platforms[0].Architecture)

	existingOutput := t.TempDir()
	err = CreateOCILayoutFromResultsWithOptions(
		existingOutput,
		[]types.PatchResult{result},
		[]types.PatchPlatform{platform},
		OCILayoutExportOptions{Atomic: true, OutputReference: "example.com/acme/app:patched"},
	)
	require.ErrorContains(t, err, "already exists")
}

func TestOCIPublicationHonorsLateCancellation(t *testing.T) {
	source, _, _ := newOCIInputTestSource(t)
	parent := t.TempDir()
	output := filepath.Join(parent, "output")
	result := types.PatchResult{OCISource: source, PatchedDesc: &source.Descriptor}
	platform := types.PatchPlatform{Platform: *source.Descriptor.Platform, ShouldPreserve: true}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	completed := false
	err := createAtomicOCILayout(ctx, output, func(staging string) error {
		// Finish a real preserved-layout export, then cancel before publication.
		err := CreateOCILayoutFromResultsWithOptions(staging,
			[]types.PatchResult{result}, []types.PatchPlatform{platform},
			OCILayoutExportOptions{OutputReference: "example.com/app:patched"},
		)
		if err != nil {
			return err
		}
		_, err = ocilayout.Open(t.Context(), staging, "", "")
		require.NoError(t, err)
		completed = true
		cancel()
		return nil
	})
	require.True(t, completed)
	require.ErrorIs(t, err, context.Canceled)
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	assert.Empty(t, entries, "late cancellation must remove staging and publish nothing")

	existing := t.TempDir()
	marker := filepath.Join(existing, "keep")
	require.NoError(t, os.WriteFile(marker, []byte("unchanged"), 0o600))
	err = createAtomicOCILayout(ctx, existing, func(string) error {
		t.Fatal("an existing destination must prevent any writes")
		return nil
	})
	require.ErrorContains(t, err, "already exists")
	data, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "unchanged", string(data))
}

// An atomic export owns the staging directory it is given. The BuildKit export
// must write into that directory, not remove and recreate it, or another local
// user could claim the path in between. An in-place export writes next to
// what --oci-dir holds and never empties it either. The solve itself fails
// here; only the directory handling before it is under test.
func TestMultiPlatformOCIExportKeepsAtomicStagingDirectory(t *testing.T) {
	c, err := client.New(t.Context(), "tcp://127.0.0.1:1")
	require.NoError(t, err)
	defer c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	amd64 := ispec.Platform{OS: "linux", Architecture: "amd64"}
	arm64 := ispec.Platform{OS: "linux", Architecture: "arm64"}
	for _, platforms := range [][]ispec.Platform{{amd64}, {amd64, arm64}} {
		for _, atomic := range []bool{true, false} {
			t.Run(fmt.Sprintf("platforms=%d/atomic=%v", len(platforms), atomic), func(t *testing.T) {
				staging, err := os.MkdirTemp(t.TempDir(), ".copa-oci-output-*")
				require.NoError(t, err)
				marker := filepath.Join(staging, "owned")
				require.NoError(t, os.WriteFile(marker, nil, 0o600))
				before, err := os.Lstat(staging)
				require.NoError(t, err)

				states := make([]llb.State, len(platforms))
				metadata := make([]platformExportMetadata, len(platforms))
				for i := range platforms {
					states[i] = llb.Scratch()
				}
				err = solveMultiPlatformOCI(ctx, c, staging, states, platforms, metadata,
					OCILayoutExportOptions{Atomic: atomic}.WithContext(ctx))
				require.Error(t, err)

				after, err := os.Lstat(staging)
				require.NoError(t, err)
				assert.True(t, os.SameFile(before, after), "the output directory must not be replaced")
				assert.Equal(t, before.Mode(), after.Mode())
				assert.FileExists(t, marker)
			})
		}
	}
}

func TestCanceledOCIExportRemovesStagingDirectory(t *testing.T) {
	source, _, _ := newOCIInputTestSource(t)
	parent := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := CreateOCILayoutFromResultsWithOptions(filepath.Join(parent, "output"),
		[]types.PatchResult{{OCISource: source, PatchedDesc: &source.Descriptor}},
		[]types.PatchPlatform{{Platform: *source.Descriptor.Platform, ShouldPreserve: true}},
		OCILayoutExportOptions{Atomic: true, OutputReference: "example.com/app:patched"}.WithContext(ctx),
	)
	require.ErrorIs(t, err, context.Canceled)
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestMapGoArch(t *testing.T) {
	cases := []struct {
		arch, variant, want string
	}{
		{"amd64", "", "x86_64"},
		{"386", "", "i386"},
		{"arm", "v7", "arm"},
		{"arm", "v5eb", "armeb"},
		{"mips64", "n32", "mipsn32"},
		{"mips64", "", "mips64"},
		{"ppc64", "le", "ppc64le"},
		{"loong64", "", "loongarch64"},
		{"xtensa", "eb", "xtensaeb"},
		{"unknown", "", "unknown"},
	}
	for _, c := range cases {
		got := mapGoArch(c.arch, c.variant)
		if got != c.want {
			t.Errorf("mapGoArch(%q,%q) = %q, want %q", c.arch, c.variant, got, c.want)
		}
	}
}

func TestIsSupportedOsType(t *testing.T) {
	supported := []string{
		utils.OSTypeAlpine,
		utils.OSTypeDebian,
		utils.OSTypeUbuntu,
		utils.OSTypeCBLMariner,
		utils.OSTypeAzureLinux,
		utils.OSTypeCentOS,
		utils.OSTypeOracle,
		utils.OSTypeRedHat,
		utils.OSTypeRocky,
		utils.OSTypeFedora,
		utils.OSTypeAmazon,
		utils.OSTypeAlma,
		utils.OSTypeSLES,
		utils.OSTypeOpenSUSELeap,
		utils.OSTypeOpenSUSETW,
		utils.OSTypeArchLinux,
	}
	for _, os := range supported {
		if !isSupportedOsType(os) {
			t.Errorf("expected %s to be supported", os)
		}
	}

	// Test non-canonical inputs that should be canonicalized to supported types
	// This tests the integration with utils.CanonicalOSType
	nonCanonicalSupported := []string{
		"opensuse leap",       // space variant (older Trivy versions)
		"opensuse tumbleweed", // space variant (older Trivy versions)
		"opensuse.leap",       // dot variant
		"opensuse.tumbleweed", // dot variant
		"suse linux enterprise server",
		"SLES",
		"openSUSE Leap",
		"openSUSE Tumbleweed",
	}
	for _, os := range nonCanonicalSupported {
		if !isSupportedOsType(os) {
			t.Errorf("expected non-canonical %q to be supported after canonicalization", os)
		}
	}

	unsupported := []string{"windows", "freebsd", "plan9"}
	for _, os := range unsupported {
		if isSupportedOsType(os) {
			t.Errorf("did not expect %s to be supported", os)
		}
	}
}

// minimal DirEntry impl.
type fakeEntry string

func (f fakeEntry) Name() string             { return string(f) }
func (fakeEntry) IsDir() bool                { return false }
func (fakeEntry) Type() fs.FileMode          { return 0 }
func (fakeEntry) Info() (fs.FileInfo, error) { return nil, nil }

func TestQemuAvailable_Mocked(t *testing.T) {
	platArm := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}}
	platAmd := &types.PatchPlatform{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}}

	tests := []struct {
		name     string
		plat     *types.PatchPlatform
		stubDir  func(string) ([]os.DirEntry, error)
		stubRead func(string) ([]byte, error)
		stubPath func(string) (string, error)
		want     bool
	}{
		{
			name: "nil platform", plat: nil,
			want: false,
		},
		{
			name: "binfmt_misc match", plat: platArm,
			stubDir:  func(string) ([]os.DirEntry, error) { return []os.DirEntry{fakeEntry("arm")}, nil },
			stubRead: func(string) ([]byte, error) { return []byte("interpreter /usr/bin/qemu-aarch64"), nil },
			stubPath: func(string) (string, error) { return "", os.ErrNotExist },
			want:     true,
		},
		{
			name: "lookPath fallback", plat: platArm,
			stubDir:  func(string) ([]os.DirEntry, error) { return []os.DirEntry{}, nil },
			stubRead: func(string) ([]byte, error) { return nil, nil },
			stubPath: func(string) (string, error) { return "/usr/bin/qemu-aarch64-static", nil },
			want:     true,
		},
		{
			name: "no match at all", plat: platAmd,
			stubDir:  func(string) ([]os.DirEntry, error) { return []os.DirEntry{}, nil },
			stubRead: func(string) ([]byte, error) { return nil, nil },
			stubPath: func(string) (string, error) { return "", os.ErrNotExist },
			want:     runtime.GOOS == goosDarwin || runtime.GOOS == goosWindows, // true on macOS/Windows due to Docker Desktop assumption
		},
	}

	// store originals
	origDir, origRead, origPath := readDir, readFile, lookPath
	defer func() { readDir, readFile, lookPath = origDir, origRead, origPath }()

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// override or reset mocks per case
			if tc.stubDir != nil {
				readDir = tc.stubDir
			} else {
				readDir = origDir
			}
			if tc.stubRead != nil {
				readFile = tc.stubRead
			} else {
				readFile = origRead
			}
			if tc.stubPath != nil {
				lookPath = tc.stubPath
			} else {
				lookPath = origPath
			}

			got := QemuAvailable(tc.plat)
			if got != tc.want {
				t.Fatalf("QemuAvailable() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOCIPlatformExportMetadataRewritesVersionAnnotation(t *testing.T) {
	tests := []struct {
		name       string
		patchedRef string
		want       string
	}{
		{
			name:       "patched tag contains original version",
			patchedRef: "example.com/app:1.0.0-patched-amd64",
			want:       "1.0.0-patched-amd64",
		},
		{
			name:       "patched tag is a suffix",
			patchedRef: "example.com/app:patched-amd64",
			want:       "1.0.0-patched-amd64",
		},
		{
			name:       "coincidental substring is not a version component",
			patchedRef: "example.com/app:11.0.0-patched",
			want:       "1.0.0-11.0.0-patched",
		},
		{
			name:       "version component after separator uses patched tag",
			patchedRef: "example.com/app:release-1.0.0-patched",
			want:       "release-1.0.0-patched",
		},
		{
			name:       "v-prefixed version uses patched tag",
			patchedRef: "example.com/app:v1.0.0-patched",
			want:       "v1.0.0-patched",
		},
		{
			name:       "v-prefixed version after separator uses patched tag",
			patchedRef: "example.com/app:release-v1.0.0-patched",
			want:       "release-v1.0.0-patched",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchedRef, err := reference.ParseNormalizedNamed(tt.patchedRef)
			require.NoError(t, err)
			originalVersion := "1.0.0"
			annotations := map[string]string{
				"org.opencontainers.image.source":  "https://example.com/source",
				"org.opencontainers.image.version": originalVersion,
			}
			result := &types.PatchResult{
				PatchedRef: patchedRef,
				PatchedDesc: &ispec.Descriptor{
					Annotations: annotations,
				},
				ConfigData: []byte("config"),
			}

			metadata := ociPlatformExportMetadata(result)

			assert.Equal(t, []byte("config"), metadata.Config)
			assert.Equal(t, tt.want, metadata.Annotations["org.opencontainers.image.version"])
			assert.Equal(t, "https://example.com/source", metadata.Annotations["org.opencontainers.image.source"])
			assert.Equal(t, originalVersion, annotations["org.opencontainers.image.version"], "source descriptor annotations must remain unchanged")
		})
	}
}

func TestOCIExporterAttrs(t *testing.T) {
	tests := []struct {
		name                 string
		exportOpts           OCILayoutExportOptions
		wantCompression      string
		wantForceCompression bool
	}{
		{
			name: "no compression options",
		},
		{
			name: "compression without force compression",
			exportOpts: OCILayoutExportOptions{
				Compression: "zstd",
			},
			wantCompression: "zstd",
		},
		{
			name: "compression with force compression",
			exportOpts: OCILayoutExportOptions{
				Compression:      "gzip",
				ForceCompression: true,
			},
			wantCompression:      "gzip",
			wantForceCompression: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			attrs := ociExporterAttrs(tc.exportOpts)

			assert.Equal(t, "true", attrs["oci-mediatypes"])
			assert.Equal(t, "false", attrs["buildinfo"])
			if tc.wantCompression == "" {
				assert.NotContains(t, attrs, "compression")
			} else {
				assert.Equal(t, tc.wantCompression, attrs["compression"])
			}
			_, hasForceCompression := attrs["force-compression"]
			assert.Equal(t, tc.wantForceCompression, hasForceCompression)
		})
	}
}

func TestHasOCILayoutInputs(t *testing.T) {
	t.Parallel()

	state := llb.Scratch()
	tests := []struct {
		name      string
		results   []types.PatchResult
		platforms []types.PatchPlatform
		want      bool
	}{
		{name: "none"},
		{
			name:    "patched state",
			results: []types.PatchResult{{PatchedState: &state}},
			want:    true,
		},
		{
			name: "preserved platform",
			platforms: []types.PatchPlatform{{
				Platform:       ispec.Platform{OS: "linux", Architecture: "amd64"},
				ShouldPreserve: true,
			}},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, hasOCILayoutInputs(tt.results, tt.platforms))
		})
	}
}

func TestPlatformsFromIndexManifest(t *testing.T) {
	linux := func(arch, variant string) *remotev1.Platform {
		return &remotev1.Platform{OS: "linux", Architecture: arch, Variant: variant}
	}

	manifest := &remotev1.IndexManifest{
		Manifests: []remotev1.Descriptor{
			{Platform: linux("amd64", "")},
			{Platform: nil}, // e.g. attestation or provenance entry
			{Platform: linux("arm64", "v8")},
			{Platform: &remotev1.Platform{OS: "unknown", Architecture: "unknown"}},
		},
	}

	got := platformsFromIndexManifest(manifest)

	want := []types.PatchPlatform{
		{Platform: ispec.Platform{OS: "linux", Architecture: "amd64"}},
		{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}}, // v8 variant stripped
	}
	assert.Equal(t, want, got)
}

func TestPlatformKeyIncludesNormalizedIdentity(t *testing.T) {
	original := ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8", OSVersion: "1", OSFeatures: []string{"b", "a"}}
	normalized := original
	normalized.Variant = ""
	normalized.OSFeatures = []string{"a", "b", "a"}
	assert.Equal(t, PlatformKey(original), PlatformKey(normalized))
	normalized.OSFeatures = []string{"c"}
	assert.NotEqual(t, PlatformKey(original), PlatformKey(normalized))
	normalized = original
	normalized.OSVersion = "2"
	assert.NotEqual(t, PlatformKey(original), PlatformKey(normalized))
}

func TestOCIExportAnnotationScopes(t *testing.T) {
	patchResult := &types.PatchResult{
		OCISource:           &ocilayout.Source{},
		ConfigData:          []byte(`{"architecture":"amd64","os":"linux"}`),
		PatchedDesc:         &ispec.Descriptor{Annotations: map[string]string{"example.scope": "descriptor"}},
		ManifestAnnotations: map[string]string{"example.scope": "body"},
	}
	metadata := ociPlatformExportMetadata(patchResult)
	result := gwclient.NewResult()
	require.NoError(t, addOCIExportMetadata(result, metadata))
	assert.Equal(t, []byte("body"), result.Metadata[exptypes.AnnotationManifestKey(nil, "example.scope")])
	assert.Equal(t, []byte("descriptor"), result.Metadata[exptypes.AnnotationManifestDescriptorKey(nil, "example.scope")])
	assert.Equal(t, "descriptor", patchResult.PatchedDesc.Annotations["example.scope"])
}

func TestOCIExportRejectsMismatchedSoleResult(t *testing.T) {
	source, desc, config := newOCIInputTestSource(t)
	state := llb.Scratch()
	err := CreateOCILayoutFromResultsWithOptions(filepath.Join(t.TempDir(), "output"),
		[]types.PatchResult{{OCISource: source, PatchedDesc: &desc, PatchedState: &state, ConfigData: config}},
		[]types.PatchPlatform{{Platform: ispec.Platform{OS: "linux", Architecture: "arm64"}}},
		OCILayoutExportOptions{Atomic: true, OutputReference: "registry.invalid/output:patched"},
	)
	require.ErrorContains(t, err, "missing OCI patch result for platform")
}

func TestPlatformKeyAvoidsDelimiterCollisions(t *testing.T) {
	for _, pair := range [][2]ispec.Platform{
		{{OS: "linux", Architecture: "amd64", OSVersion: `1+["x"]`}, {OS: "linux", Architecture: "amd64", OSVersion: "1", OSFeatures: []string{"x"}}},
		{{OS: "linux/amd64", Architecture: "v8"}, {OS: "linux", Architecture: "amd64", Variant: "v8"}},
		{{OS: "linux", Architecture: "amd64@1"}, {OS: "linux", Architecture: "amd64", OSVersion: "1"}},
		{{OS: "linux", Architecture: "amd64", Variant: "v1@2"}, {OS: "linux", Architecture: "amd64", Variant: "v1", OSVersion: "2"}},
		{{OS: "linux", Architecture: "amd64", OSFeatures: []string{"a,b"}}, {OS: "linux", Architecture: "amd64", OSFeatures: []string{"a", "b"}}},
	} {
		assert.NotEqual(t, PlatformKey(pair[0]), PlatformKey(pair[1]), "%+v must remain distinct from %+v", pair[0], pair[1])
	}
	assert.Equal(t,
		PlatformKey(ispec.Platform{OS: "linux", Architecture: "amd64"}),
		PlatformKey(ispec.Platform{OS: "linux", Architecture: "amd64", OSFeatures: []string{}}),
	)
}

func TestFormatPlatformPreservesDisplay(t *testing.T) {
	for _, test := range []struct {
		platform ispec.Platform
		want     string
	}{
		{ispec.Platform{OS: "linux", Architecture: "amd64"}, "linux/amd64"},
		{ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, "linux/arm64"},
		{ispec.Platform{OS: "windows", Architecture: "amd64", OSVersion: "10.0.1"}, "windows/amd64@10.0.1"},
		{ispec.Platform{OS: "linux", Architecture: "amd64", OSVersion: "1", OSFeatures: []string{"b", "a"}}, `linux/amd64@1+["a","b"]`},
	} {
		assert.Equal(t, test.want, FormatPlatform(test.platform))
	}
}

func TestResolveRecordedOrigin(t *testing.T) {
	source := "example.com/app:stable"
	original := digest.FromString("A")
	lineage := &types.SourceLineage{Kind: types.PatchOriginImage, Name: source, Digest: original}
	opt := sourceresolver.Opt{ImageOpt: &sourceresolver.ResolveImageOpt{ResolveMode: llb.ResolveModePreferLocal.String(), Platform: &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}}
	cfg := []byte(`{"config":{"Labels":{}}}`)
	for _, tc := range []struct {
		name         string
		selected     digest.Digest
		resolveErr   error
		immutableErr error
		recovered    digest.Digest
		wantErr      bool
	}{
		{name: "retain matching local locator", selected: original},
		{name: "reused output tag", selected: digest.FromString("P1"), recovered: original},
		{name: "moved tag", selected: digest.FromString("C"), recovered: original},
		{name: "removed tag", resolveErr: errors.New("tag gone"), recovered: original},
		{name: "original unavailable", selected: digest.FromString("P1"), immutableErr: errors.New("original gone"), wantErr: true},
		{name: "immutable source mismatch", selected: digest.FromString("P1"), recovered: digest.FromString("C"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &mocks.MockGWClient{}
			client.On("ResolveImageConfig", mock.Anything, source, opt).Return(source, tc.selected, cfg, tc.resolveErr).Once()
			wantRef := source
			if tc.selected != original || tc.resolveErr != nil {
				wantRef = "example.com/app@" + original.String()
				client.On("ResolveImageConfig", mock.Anything, wantRef, opt).Return(wantRef, tc.recovered, cfg, tc.immutableErr).Once()
			}
			ref, selected, got, err := resolveRecordedOrigin(t.Context(), client, source, lineage, opt)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, wantRef, ref)
				assert.Equal(t, original, selected)
				assert.Equal(t, cfg, got)
			}
			client.AssertExpectations(t)
		})
	}
	t.Run("reject repository mismatch before resolution", func(t *testing.T) {
		client := &mocks.MockGWClient{}
		_, _, _, err := resolveRecordedOrigin(t.Context(), client, "attacker.example.com/app:stable", lineage, opt)
		require.Error(t, err)
		client.AssertNotCalled(t, "ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestResolveRecordedOriginImmutableIndex(t *testing.T) {
	original := digest.FromString("original platform manifest")
	indexRef := "example.com/app@" + digest.FromString("original index").String()
	originRef := "example.com/app@" + original.String()
	lineage := &types.SourceLineage{Kind: types.PatchOriginImage, Name: originRef, Digest: original}
	opt := sourceresolver.Opt{ImageOpt: &sourceresolver.ResolveImageOpt{
		ResolveMode: llb.ResolveModePreferLocal.String(),
		Platform:    &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"},
	}}
	config := []byte(`{"config":{"Labels":{}}}`)
	for _, tc := range []struct {
		name     string
		selected digest.Digest
		err      error
		wantErr  bool
	}{
		{name: "selected child matches origin", selected: original},
		{name: "selected child contradicts origin", selected: digest.FromString("different child"), wantErr: true},
		{name: "index cannot be resolved", err: errors.New("index unavailable"), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &mocks.MockGWClient{}
			client.On("ResolveImageConfig", mock.Anything, indexRef, opt).Return(indexRef, tc.selected, config, tc.err).Once()
			ref, selected, got, err := resolveRecordedOrigin(t.Context(), client, indexRef, lineage, opt)
			if tc.wantErr {
				require.ErrorContains(t, err, "immutable BaseImage")
			} else {
				require.NoError(t, err)
				assert.Equal(t, indexRef, ref)
				assert.Equal(t, original, selected)
				assert.Equal(t, config, got)
			}
			client.AssertExpectations(t)
			client.AssertNotCalled(t, "ResolveImageConfig", mock.Anything, originRef, mock.Anything)
		})
	}
}

func TestResolveRecordedOriginTopLevelIndex(t *testing.T) {
	original := digest.FromString("original platform manifest")
	indexDigest := digest.FromString("original index")
	indexRef := "example.com/app@" + indexDigest.String()
	originRef := "example.com/app@" + original.String()
	lineage := &types.SourceLineage{Kind: types.PatchOriginImage, Name: originRef, Digest: original}
	platform := &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	opt := sourceresolver.Opt{ImageOpt: &sourceresolver.ResolveImageOpt{ResolveMode: llb.ResolveModePreferLocal.String(), Platform: platform}}
	config := []byte(`{"config":{"Labels":{}}}`)
	oldLocal, oldRemote := tryGetManifestFromLocal, getRemoteImageDescriptor
	t.Cleanup(func() { tryGetManifestFromLocal, getRemoteImageDescriptor = oldLocal, oldRemote })
	tryGetManifestFromLocal = func(context.Context, name.Reference) (*remote.Descriptor, remotev1.Hash, bool, error) {
		return nil, remotev1.Hash{}, false, errors.New("no local image")
	}
	for _, tc := range []struct {
		name          string
		child         digest.Digest
		unavailable   bool
		wrongIndex    bool
		wrongPlatform bool
		wrongConfig   bool
		wantErr       bool
	}{
		{name: "top-level digest selects recorded child", child: original},
		{name: "index contains another child", child: digest.FromString("other"), wantErr: true},
		{name: "index content unavailable", child: original, unavailable: true, wantErr: true},
		{name: "index digest differs", child: original, wrongIndex: true, wantErr: true},
		{name: "recorded child belongs to another platform", child: original, wrongPlatform: true, wantErr: true},
		{name: "selected config differs", child: original, wrongConfig: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			childPlatform := *platform
			if tc.wrongPlatform {
				childPlatform.Architecture = "amd64"
			}
			raw, err := json.Marshal(ispec.Index{Manifests: []ispec.Descriptor{{MediaType: ispec.MediaTypeImageManifest, Digest: tc.child, Platform: &childPlatform}}})
			require.NoError(t, err)
			getRemoteImageDescriptor = func(ref name.Reference, _ ...remote.Option) (*remote.Descriptor, error) {
				require.Equal(t, indexRef, ref.Name())
				if tc.unavailable {
					return nil, errors.New("index gone")
				}
				hash, err := remotev1.NewHash(indexDigest.String())
				require.NoError(t, err)
				if tc.wrongIndex {
					hash.Hex = digest.FromString("another index").Encoded()
				}
				return &remote.Descriptor{Descriptor: remotev1.Descriptor{Digest: hash, MediaType: remoteTypes.OCIImageIndex}, Manifest: raw}, nil
			}
			client := &mocks.MockGWClient{}
			client.On("ResolveImageConfig", mock.Anything, indexRef, opt).Return(indexRef, indexDigest, config, nil).Once()
			if !tc.wantErr || tc.wrongConfig {
				childConfig := config
				if tc.wrongConfig {
					childConfig = []byte(`{"config":{"Labels":{"different":"true"}}}`)
				}
				client.On("ResolveImageConfig", mock.Anything, originRef, opt).Return(originRef, original, childConfig, nil).Once()
			}
			ref, selected, got, err := resolveRecordedOrigin(t.Context(), client, indexRef, lineage, opt)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, indexRef, ref)
				assert.Equal(t, original, selected)
				assert.Equal(t, config, got)
			}
			client.AssertExpectations(t)
		})
	}
}

func TestUpdateImageConfigDataOriginFailurePolicy(t *testing.T) {
	original := digest.FromString("unavailable-original")
	lineage := &types.SourceLineage{Kind: types.PatchOriginImage, Name: "example.com/app:original", Digest: original}
	config := []byte(`{"config":{"Labels":{"BaseImage":"example.com/app:original","org.opencontainers.image.base.name":"example.com/os:base"}}}`)
	modern, err := AddImageConfigLabels(config, lineage.Annotations())
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		config []byte
		modern bool
	}{
		{"new origin fails", modern, true}, {"legacy remains best effort", config, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &mocks.MockGWClient{}
			client.On("ResolveImageConfig", mock.Anything, mock.Anything, mock.Anything).Return("", digest.Digest(""), []byte(nil), errors.New("not found"))
			got, patched, ref, origin, validated, err := updateImageConfigData(t.Context(), client, tc.config, "example.com/app:patched", "example.com/app:patched", digest.FromString("P1"), nil)
			if tc.modern {
				require.ErrorContains(t, err, "restore the original image")
				return
			}
			require.NoError(t, err)
			require.Nil(t, patched)
			require.Nil(t, origin)
			require.False(t, validated)
			require.Equal(t, "example.com/app:patched", ref)
			document, err := parseImageConfigLabels(got)
			require.NoError(t, err)
			require.Equal(t, "example.com/app:patched", document.labels["BaseImage"])
			require.Equal(t, "example.com/os:base", document.labels[ispec.AnnotationBaseImageName])
		})
	}
	malformed := []byte(`{"config":{"Labels":{"BaseImage":"example.com/app:original","sh.copa.patch.origin.kind":"image-ref"}}}`)
	_, _, _, _, _, err = updateImageConfigData(t.Context(), &mocks.MockGWClient{}, malformed, "example.com/app:patched", "example.com/app:patched", digest.FromString("P1"), nil)
	require.ErrorContains(t, err, "invalid patch origin metadata")
}

func TestNewSourceLineageNormalizesSelectedChild(t *testing.T) {
	selected := digest.FromString("selected child")
	lineage := newSourceLineage("example.com/app@"+digest.FromString("index").String(), selected)
	require.True(t, lineage.Valid())
	require.Equal(t, "example.com/app@"+selected.String(), lineage.Name)
}

type originMetadataGateway struct {
	gwclient.Client
	t        *testing.T
	platform *ispec.Platform
	calls    int
}

func (c *originMetadataGateway) ResolveImageConfig(context.Context, string, sourceresolver.Opt) (string, digest.Digest, []byte, error) {
	return "", "", nil, errors.New("legacy image adapter must not be used for source identity")
}

func (c *originMetadataGateway) ResolveSourceMetadata(_ context.Context, op *pb.SourceOp, opt sourceresolver.Opt) (*sourceresolver.MetaResponse, error) {
	c.calls++
	require.Contains(c.t, []string{"docker-image://example.com/app:local", "docker-image://example.com/app@" + digest.FromString("local image").String()}, op.Identifier)
	require.NotNil(c.t, opt.ImageOpt)
	require.Equal(c.t, llb.ResolveModePreferLocal.String(), opt.ImageOpt.ResolveMode)
	require.Equal(c.t, c.platform, opt.ImageOpt.Platform)
	cfg := []byte(`{"architecture":"arm64","os":"linux","config":{"Labels":{}}}`)
	return &sourceresolver.MetaResponse{Op: op, Image: &sourceresolver.ResolveImageResponse{Digest: digest.FromString("local image"), Config: cfg}}, nil
}

func TestInitializeBuildkitConfigPreservesSourceResolveOptions(t *testing.T) {
	platform := &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	gateway := &originMetadataGateway{t: t, platform: platform}
	cfg, err := InitializeBuildkitConfig(t.Context(), gateway, "example.com/app:local", platform)
	require.NoError(t, err)
	require.Equal(t, digest.FromString("local image"), cfg.SourceLineage.Digest)
	_, err = cfg.ImageState.Marshal(t.Context(), llb.Platform(*platform))
	require.NoError(t, err)
	require.Positive(t, gateway.calls)
}

func TestEnsureAuthSessionAttachesDockerCredentials(t *testing.T) {
	t.Run("attaches a session when none is set", func(t *testing.T) {
		solveOpt := &client.SolveOpt{
			Exports: []client.ExportEntry{{Type: client.ExporterOCI}},
		}

		ensureAuthSession(solveOpt)

		assert.Len(t, solveOpt.Session, 1,
			"an OCI export solve must carry Docker credentials, or BuildKit re-resolves the source image anonymously and a private registry rejects it")
	})

	t.Run("leaves a caller-supplied session alone", func(t *testing.T) {
		supplied := authprovider.NewDockerAuthProvider(authprovider.DockerAuthProviderConfig{})
		solveOpt := &client.SolveOpt{Session: []session.Attachable{supplied}}

		ensureAuthSession(solveOpt)

		require.Len(t, solveOpt.Session, 1)
		assert.Same(t, supplied, solveOpt.Session[0], "the caller's session must not be replaced")
	})

	t.Run("tolerates a nil solveOpt", func(t *testing.T) {
		assert.NotPanics(t, func() { ensureAuthSession(nil) })
	})
}

func TestOCIPublicationPreservesConcurrentDestination(t *testing.T) {
	for _, kind := range []string{"directory", "file", "dangling symlink", "directory symlink"} {
		t.Run(kind, func(t *testing.T) {
			source, _, _ := newOCIInputTestSource(t)
			parent := t.TempDir()
			output := filepath.Join(parent, "output")
			target := filepath.Join(t.TempDir(), "target")
			var before os.FileInfo
			err := createAtomicOCILayout(t.Context(), output, func(staging string) error {
				// Complete a real layout before another writer claims the destination.
				if err := CreateOCILayoutFromResultsWithOptions(staging,
					[]types.PatchResult{{OCISource: source, PatchedDesc: &source.Descriptor}},
					[]types.PatchPlatform{{Platform: *source.Descriptor.Platform, ShouldPreserve: true}},
					OCILayoutExportOptions{OutputReference: "example.com/app:patched"},
				); err != nil {
					return err
				}
				_, err := ocilayout.Open(t.Context(), staging, "", "")
				require.NoError(t, err)
				switch kind {
				case "directory":
					require.NoError(t, os.Mkdir(output, 0o700))
				case "file":
					require.NoError(t, os.WriteFile(output, []byte("keep"), 0o600))
				case "dangling symlink":
					require.NoError(t, os.Symlink(target, output))
				case "directory symlink":
					require.NoError(t, os.Mkdir(target, 0o700))
					require.NoError(t, os.Symlink(target, output))
				}
				before, err = os.Lstat(output)
				require.NoError(t, err)
				return nil
			})
			require.NotNil(t, before, "the competing destination was created after the initial check")
			assert.Error(t, err)
			after, err := os.Lstat(output)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "publication must not replace the competing destination")
			assert.Equal(t, before.Mode(), after.Mode())
			switch kind {
			case "directory":
				entries, err := os.ReadDir(output)
				require.NoError(t, err)
				assert.Empty(t, entries)
			case "file":
				data, err := os.ReadFile(output)
				require.NoError(t, err)
				assert.Equal(t, "keep", string(data))
			default:
				actualTarget, err := os.Readlink(output)
				require.NoError(t, err)
				assert.Equal(t, target, actualTarget)
			}
			entries, err := os.ReadDir(parent)
			require.NoError(t, err)
			require.Len(t, entries, 1, "publication failure removes only its staging directory")
			assert.Equal(t, "output", entries[0].Name())
		})
	}
}

func TestOCIPublicationRejectsExistingDanglingSymlink(t *testing.T) {
	parent := t.TempDir()
	output, target := filepath.Join(parent, "output"), filepath.Join(parent, "missing")
	require.NoError(t, os.Symlink(target, output))
	called := false
	err := createAtomicOCILayout(t.Context(), output, func(string) error {
		called = true
		return nil
	})
	assert.ErrorContains(t, err, "already exists")
	assert.False(t, called, "an existing symlink must reject before the writer runs")
	actualTarget, err := os.Readlink(output)
	require.NoError(t, err)
	assert.Equal(t, target, actualTarget)
	_, err = os.Lstat(target)
	assert.True(t, os.IsNotExist(err))
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "output", entries[0].Name())
}

func TestDiscoverPlatformsFromReportIncludesArchLinux(t *testing.T) {
	dir := t.TempDir()
	reports := map[string]string{
		"arch.json":   "archlinux",
		"debian.json": "debian",
	}
	for name, family := range reports {
		body := fmt.Sprintf(`{
  "SchemaVersion": 2,
  "ArtifactName": "example/%[1]s:latest",
  "ArtifactType": "container_image",
  "Metadata": {
    "OS": {"Family": %[1]q, "Name": "1"},
    "ImageConfig": {"architecture": "amd64"}
  },
  "Results": []
}`, family)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	platforms, err := DiscoverPlatformsFromReport(dir, "trivy")
	if err != nil {
		t.Fatalf("DiscoverPlatformsFromReport: %v", err)
	}

	// Both reports describe amd64 images, so each must yield its own entry
	// instead of the Arch Linux report being silently dropped.
	got := map[string]bool{}
	for _, p := range platforms {
		got[filepath.Base(p.ReportFile)] = true
		if p.ShouldPreserve {
			t.Errorf("%s: platform with a report must not be preserved", p.ReportFile)
		}
	}
	for name := range reports {
		if !got[name] {
			t.Errorf("report %s was dropped; got %v", name, got)
		}
	}
}

func TestLibraryOnlyReportDiscovery(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"SchemaVersion":2,"Metadata":{"ImageConfig":{"os":"linux","architecture":"arm64"}},"Results":[]}`)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scratch.json"), data, 0o600))
	for _, strict := range []bool{false, true} {
		found, err := DiscoverReportPlatforms(dir, "trivy", strict, []string{utils.PkgTypeLibrary})
		require.NoError(t, err)
		require.Len(t, found, 1)
		require.Equal(t, "arm64", found[0].Architecture)
	}
	found, err := DiscoverPlatformsFromReport(dir, "trivy")
	require.NoError(t, err)
	require.Empty(t, found)
	_, err = DiscoverPlatformsFromReportStrict(dir, "trivy")
	require.ErrorContains(t, err, "unsupported scan report OS")

	// An omitted distribution must not turn an explicit Windows report into a Linux target.
	data = []byte(`{"SchemaVersion":2,"Metadata":{"ImageConfig":{"os":"windows","architecture":"arm64"}},"Results":[]}`)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scratch.json"), data, 0o600))
	_, err = DiscoverReportPlatforms(dir, "trivy", true, []string{utils.PkgTypeOS, utils.PkgTypeLibrary})
	require.ErrorContains(t, err, "unsupported scan report OS")
}

func TestMixedReportDiscoveryWithoutOSFamily(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "scratch.json")
	const input = `{"apiVersion":"v1alpha2","metadata":{"config":{"arch":"amd64"}},
		"osupdates":[{"name":"demo","fixedVersion":""},{"name":"other","fixedVersion":%q}],
		"langupdates":[{"name":"example","type":"python-pkg","installedVersion":"1.0.0","fixedVersion":"1.0.1"}]}`
	mixed := []string{utils.PkgTypeOS, utils.PkgTypeLibrary}
	for _, strict := range []bool{false, true} {
		require.NoError(t, os.WriteFile(file, []byte(fmt.Sprintf(input, "")), 0o600))
		found, err := DiscoverReportPlatforms(dir, "native", strict, mixed)
		require.NoError(t, err)
		require.Len(t, found, 1)
		require.Equal(t, file, found[0].ReportFile)

		require.NoError(t, os.WriteFile(file, []byte(fmt.Sprintf(input, "1.0.1")), 0o600))
		found, err = DiscoverReportPlatforms(dir, "native", strict, mixed)
		if strict {
			require.ErrorContains(t, err, "unsupported scan report OS")
		} else {
			require.NoError(t, err)
		}
		require.Empty(t, found)
		found, err = DiscoverReportPlatforms(dir, "native", strict, []string{utils.PkgTypeLibrary})
		require.NoError(t, err)
		require.Len(t, found, 1)
	}
}

func TestLinuxLibraryReportDiscovery(t *testing.T) {
	const input = `{"SchemaVersion":2,"Metadata":{"OS":{"Family":%q},"ImageConfig":{"os":%q,"architecture":"amd64"}},
		"Results":[{"Class":"os-pkgs","Vulnerabilities":[{"PkgName":"demo","FixedVersion":%q}]},
		{"Class":"lang-pkgs","Type":"python-pkg","Vulnerabilities":[{"PkgName":"example","InstalledVersion":"1.0.0","FixedVersion":"1.0.1"}]}]}`
	mixed := []string{utils.PkgTypeOS, utils.PkgTypeLibrary}
	for _, tc := range []struct {
		name, family, osName, fix string
		selection                 []string
		want                      bool
	}{
		{"library ignores OS rows", "wolfi", "linux", "1.0.1", []string{utils.PkgTypeLibrary}, true},
		{"no OS fix", "wolfi", "linux", "", mixed, true},
		{"needs OS manager", "wolfi", "linux", "1.0.1", mixed, false},
		{"no Linux evidence", "wolfi", "", "", mixed, false},
		{"non-Linux config", "debian", "windows", "", mixed, false},
		{"conflicting Windows family", "windows", "linux", "", mixed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := fmt.Sprintf(input, tc.family, tc.osName, tc.fix)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "scan.json"), []byte(data), 0o600))
			for _, strict := range []bool{false, true} {
				found, err := DiscoverReportPlatforms(dir, "trivy", strict, tc.selection)
				if strict && !tc.want {
					require.ErrorContains(t, err, "unsupported scan report OS")
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, tc.want, len(found) == 1)
			}
		})
	}
}

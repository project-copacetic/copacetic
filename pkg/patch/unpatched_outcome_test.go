package patch

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/types"
)

// The local store can hold an older image under the tag that BuildKit just pushed.
func TestPushedResultIgnoresLocalImage(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64)
	tag := image.ref + "-patched-amd64"
	ref, err := name.ParseReference(tag)
	require.NoError(t, err)
	pushed := outcomeConfigImage(t, &outcomeAMD64)
	require.NoError(t, remote.Write(ref, pushed))
	want, err := remote.Get(ref)
	require.NoError(t, err)

	stale := image.digests["linux/amd64"]
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Api-Version", "1.49")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Os":"linux","Architecture":"amd64","Descriptor":{"mediaType":%q,"digest":%q,"size":7}}`, specs.MediaTypeImageManifest, stale)
	}))
	defer daemon.Close()
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(daemon.URL, "http://"))

	original, err := reference.ParseNormalizedNamed(image.ref)
	require.NoError(t, err)
	for description, response := range map[string]map[string]string{
		"descriptor": {exptypes.ExporterImageDescriptorKey: base64.StdEncoding.EncodeToString(
			fmt.Appendf(nil, `{"mediaType":%q,"digest":%q,"size":%d,"annotations":{"a":"b"}}`, want.MediaType, want.Digest, want.Size))},
		"digest only":     {exptypes.ExporterImageDigestKey: want.Digest.String()},
		"nothing":         {},
		"bad descriptor":  {exptypes.ExporterImageDescriptorKey: "?", exptypes.ExporterImageDigestKey: want.Digest.String()},
		"bad digest only": {exptypes.ExporterImageDigestKey: "sha256:1"},
	} {
		t.Run(description, func(t *testing.T) {
			result, err := createPatchResultWithStates(t.Context(), original, tag, &types.PatchPlatform{Platform: outcomePlatform(&outcomeAMD64)},
				nil, "docker", true, &Result{exported: exportedDescriptor(response)}, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, result.PatchedDesc)
			assert.Equal(t, digest.Digest(want.Digest.String()), result.PatchedDesc.Digest)
			assert.Equal(t, string(want.MediaType), result.PatchedDesc.MediaType)
			assert.Equal(t, want.Size, result.PatchedDesc.Size)
			assert.NotContains(t, result.PatchedDesc.Annotations, "a")
		})
	}
}

func outcomePlatform(p *v1.Platform) specs.Platform {
	return specs.Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
}

// An index in which no platform was patched must not be published as patched.
func TestIndexWithoutPatchedPlatform(t *testing.T) {
	failed := errors.New("update failed")
	skipped := fmt.Errorf("%w: requests (outside site-packages)", common.ErrNothingApplied)
	for _, tc := range []struct {
		name         string
		amd64, arm64 error
		ignore       bool
		layout       bool // --oci-dir instead of --push
		want         string
		published    bool
	}{
		{name: "current and failed", amd64: types.ErrNoUpdatesFound, arm64: failed, ignore: true, want: "no platform was patched: 1 of 2 failed"},
		{name: "current and failed, layout", amd64: types.ErrNoUpdatesFound, arm64: failed, ignore: true, layout: true, want: "no platform was patched: 1 of 2 failed"},
		{name: "both failed", amd64: failed, arm64: failed, ignore: true, want: "all platform patches failed"},
		{name: "both failed, layout", amd64: failed, arm64: failed, ignore: true, layout: true, want: "all platform patches failed"},
		{name: "nothing applied", amd64: skipped, arm64: skipped, want: "linux/amd64: requests (outside site-packages); linux/arm64: requests"},
		{name: "current and nothing applied", amd64: types.ErrNoUpdatesFound, arm64: skipped, want: "none of the reported fixes could be applied"},
		{name: "current and nothing applied, layout", amd64: types.ErrNoUpdatesFound, arm64: skipped, layout: true, want: "none of the reported fixes could be applied"},
		{name: "failed and nothing applied", amd64: failed, arm64: skipped, ignore: true, want: "no platform was patched: 1 of 2 failed"},
		{name: "patched and nothing applied", arm64: skipped, published: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
			stubPlatformPatcher(t, func(p *types.PatchPlatform) error {
				if p.Architecture == ARM64 {
					return tc.arm64
				}
				return tc.amd64
			})
			opts := outcomeOptions(image.ref)
			opts.IgnoreError = tc.ignore
			if tc.layout {
				opts.OCIDir = filepath.Join(t.TempDir(), "layout")
			} else {
				opts.Push = true
			}
			var err error
			output := captureStderr(t, func() { err = Patch(t.Context(), opts) })
			if errors.Is(tc.arm64, common.ErrNothingApplied) {
				assert.Contains(t, output, "Not Patched")
			}
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
				require.NotErrorIs(t, err, types.ErrNoUpdatesFound)
				patched, parseErr := name.ParseReference(image.ref + "-patched")
				require.NoError(t, parseErr)
				_, headErr := remote.Head(patched)
				require.Error(t, headErr, "no patched tag may exist")
				if tc.layout {
					assert.NoDirExists(t, opts.OCIDir)
				}
				return
			}
			require.NoError(t, err)
			if tc.published && !tc.layout {
				published := publishedIndex(t, image.ref+"-patched")
				assert.Equal(t, image.digests["linux/arm64"], published["linux/arm64"])
				assert.NotEqual(t, image.digests["linux/amd64"], published["linux/amd64"])
			}
		})
	}
}

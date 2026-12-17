package buildkit

import (
	"encoding/json"
	"strconv"
	"testing"

	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/types"
)

var testOldPatchLayer = testLayer{digest.FromString("old copa patch layer"), exporterHistoryComment}

func chainIDOf(layers ...testLayer) string {
	diffIDs := make([]digest.Digest, 0, len(layers))
	for _, layer := range layers {
		diffIDs = append(diffIDs, layer.diffID)
	}
	return identity.ChainID(diffIDs).String()
}

func rootFSOf(t *testing.T, config []byte) []digest.Digest {
	t.Helper()
	var image imageLayersConfig
	require.NoError(t, json.Unmarshal(config, &image))
	return image.RootFS.DiffIDs
}

func TestWithOriginalChainID(t *testing.T) {
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{"keep":"yes"}}}`)
	stale, err := AddImageConfigLabels(runtime, map[string]string{types.LabelPatchOriginalChainID: "sha256:stale"})
	require.NoError(t, err)

	output, err := WithOriginalChainID(stale, withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer))
	require.NoError(t, err)
	labels := configLabels(t, output)
	assert.Equal(t, chainIDOf(testOriginalLayer, testOldPatchLayer), labels[types.LabelPatchOriginalChainID])
	assert.Equal(t, "yes", labels["keep"])

	output, err = WithOriginalChainID(stale, runtime)
	require.NoError(t, err)
	assert.NotContains(t, configLabels(t, output), types.LabelPatchOriginalChainID, "a stale value is removed")
}

func TestFingerprintedPrefix(t *testing.T) {
	config := withTestLayers(t, []byte(`{"config":{}}`), testOriginalLayer, testOldPatchLayer, testPatchLayer)
	for _, tc := range []struct {
		name        string
		fingerprint string
		want        int
	}{
		{"one layer", chainIDOf(testOriginalLayer), 1},
		{"two layers", chainIDOf(testOriginalLayer, testOldPatchLayer), 2},
		{"every layer leaves nothing to rebuild without", chainIDOf(testOriginalLayer, testOldPatchLayer, testPatchLayer), 0},
		{"layers in another order", chainIDOf(testOldPatchLayer, testOriginalLayer), 0},
		{"a diff ID is not a chain ID", testOldPatchLayer.diffID.String(), 0},
		{"not a digest", "nonsense", 0},
		{"empty", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, fingerprintedPrefix(config, tc.fingerprint))
		})
	}
}

func TestPrefixConfigKeepsHistoryOfThePrefix(t *testing.T) {
	image := specs.Image{
		Platform: specs.Platform{OS: "linux", Architecture: "amd64"},
		Config:   specs.ImageConfig{Env: []string{"A=b"}},
		RootFS:   specs.RootFS{Type: "layers", DiffIDs: []digest.Digest{testOriginalLayer.diffID, testOldPatchLayer.diffID, testPatchLayer.diffID}},
		History: []specs.History{
			{CreatedBy: "ADD rootfs"},
			{CreatedBy: "CMD sh", EmptyLayer: true},
			{CreatedBy: "old patch", Comment: exporterHistoryComment},
			{CreatedBy: "ENV A=b", EmptyLayer: true},
			{CreatedBy: "new patch", Comment: exporterHistoryComment},
		},
	}
	config, err := json.Marshal(image)
	require.NoError(t, err)

	prefix, err := prefixConfig(config, 1)
	require.NoError(t, err)
	var got specs.Image
	require.NoError(t, json.Unmarshal(prefix, &got))
	assert.Equal(t, []digest.Digest{testOriginalLayer.diffID}, got.RootFS.DiffIDs)
	assert.Equal(t, image.History[:2], got.History, "empty entries after the prefix's last layer belong to it")
	assert.Equal(t, image.Config, got.Config)
	assert.Equal(t, image.Platform, got.Platform)

	prefix, err = prefixConfig(config, 2)
	require.NoError(t, err)
	got = specs.Image{}
	require.NoError(t, json.Unmarshal(prefix, &got))
	assert.Equal(t, image.History[:4], got.History)

	image.History = image.History[:1]
	config, err = json.Marshal(image)
	require.NoError(t, err)
	_, err = prefixConfig(config, 2)
	require.ErrorContains(t, err, "history does not describe each layer")
}

// An image patched as supplied records its own tag as BaseImage. Re-patching
// that tag in place would rebuild on the image itself and stack a layer on
// each run. The fingerprint finds the layers the last patch was built on in
// the image itself, with no lookup.
func TestRepatchFromFingerprint(t *testing.T) {
	const app = "registry.example/app:patched"
	appDigest := digest.FromString(app)
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{}}}`)
	fingerprint := chainIDOf(testOriginalLayer, testOldPatchLayer)
	inPlace := labeledConfig(t, withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer, testPatchLayer),
		map[string]string{"BaseImage": app, types.LabelPatchOriginalChainID: fingerprint})
	supported := func() bool { return true }

	t.Run("in-place tag needs no lookup", func(t *testing.T) {
		client := &mocks.MockGWClient{}
		var outcome imageConfigOutcome
		config, patched, _, lineage, validated, err := resolveImageConfigData(t.Context(), client, inPlace, app, app, appDigest, platform, supported, &outcome)
		require.NoError(t, err)
		assert.Equal(t, 2, outcome.baseLayers)
		assert.False(t, outcome.originDiscarded)
		assert.Equal(t, inPlace, patched)
		assert.Nil(t, lineage, "a fingerprint identifies layers, not an origin")
		assert.False(t, validated)
		assert.Equal(t, []digest.Digest{testOriginalLayer.diffID, testOldPatchLayer.diffID}, rootFSOf(t, config))
		assert.Equal(t, app, configLabels(t, config)["BaseImage"])
		client.AssertExpectations(t)
	})

	t.Run("layers stay bounded across in-place re-patches", func(t *testing.T) {
		input := inPlace
		for generation := range 3 {
			var outcome imageConfigOutcome
			config, patched, _, _, _, err := resolveImageConfigData(t.Context(), &mocks.MockGWClient{}, input, app, app, appDigest, platform, supported, &outcome)
			require.NoError(t, err)
			require.NotNil(t, patched)
			require.Equal(t, 2, outcome.baseLayers, "generation %d", generation)
			// Emulate the export: the original's layers, one new patch layer,
			// the supplied runtime config, and the fingerprint of the original.
			next := withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer,
				testLayer{digest.FromString("patch " + strconv.Itoa(generation)), exporterHistoryComment})
			next = labeledConfig(t, next, map[string]string{"BaseImage": app})
			next, err = WithOriginalChainID(next, config)
			require.NoError(t, err)
			require.Len(t, rootFSOf(t, next), 3, "generation %d", generation)
			input = next
		}
	})

	t.Run("derived image inheriting the fingerprint", func(t *testing.T) {
		const derivedApp = "registry.example/app:derived"
		derived := labeledConfig(t, withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer, testPatchLayer, testDerivedLayer),
			map[string]string{"BaseImage": app, types.LabelPatchOriginalChainID: fingerprint})
		var outcome imageConfigOutcome
		_, patched, image, lineage, _, err := resolveImageConfigData(t.Context(), &mocks.MockGWClient{}, derived, derivedApp, derivedApp, appDigest, platform, supported, &outcome)
		require.NoError(t, err)
		assert.Zero(t, outcome.baseLayers, "an application layer is never rebuilt without")
		assert.Nil(t, patched)
		assert.Equal(t, derivedApp, image)
		assert.NotNil(t, lineage)
	})

	t.Run("origin refused anonymously", func(t *testing.T) {
		private := newTestRegistry(t, true)
		configureCredentials(t, private.host)
		labels := repatchLabels(private.host+"/secret/os:base", digest.FromString("origin"))
		labels[types.LabelPatchOriginalChainID] = fingerprint
		copied := labeledConfig(t, withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer, testPatchLayer), labels)
		var outcome imageConfigOutcome
		config, patched, _, lineage, _, err := resolveImageConfigData(t.Context(), &mocks.MockGWClient{}, copied, app, app, appDigest, platform, supported, &outcome)
		require.NoError(t, err)
		assert.Equal(t, 2, outcome.baseLayers)
		assert.True(t, outcome.originDiscarded)
		assert.NotNil(t, patched)
		assert.Nil(t, lineage)
		for _, key := range []string{types.AnnotationPatchOriginKind, types.AnnotationPatchOriginName, types.AnnotationPatchOriginDigest} {
			assert.NotContains(t, configLabels(t, config), key)
		}
	})

	t.Run("a recoverable origin is still verified", func(t *testing.T) {
		const origin = "registry.example/app:original"
		originDigest := digest.FromString("origin")
		labels := repatchLabels(origin, originDigest)
		labels[types.LabelPatchOriginalChainID] = chainIDOf(testOriginalLayer)
		repatched := labeledConfig(t, copaOutputTestConfig(t, runtime), labels)
		client := &mocks.MockGWClient{}
		client.On("ResolveImageConfig", mock.Anything, origin, mock.Anything).Return(origin, originDigest, originalTestConfig(t, runtime), nil).Once()
		var outcome imageConfigOutcome
		_, _, _, lineage, validated, err := resolveImageConfigData(t.Context(), client, repatched, app, app, appDigest, platform, supported, &outcome)
		require.NoError(t, err)
		assert.Zero(t, outcome.baseLayers)
		assert.Equal(t, originDigest, lineage.Digest)
		assert.True(t, validated)
		client.AssertExpectations(t)
	})

	for _, tc := range []struct {
		name   string
		limit  func() bool
		digest digest.Digest
		input  []byte
	}{
		{"without layer-limit support", func() bool { return false }, appDigest, inPlace},
		{"without a resolved input digest", supported, "", inPlace},
		{
			"with a fingerprint that matches no prefix", supported, appDigest,
			labeledConfig(t, inPlace, map[string]string{types.LabelPatchOriginalChainID: chainIDOf(testOldPatchLayer)}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The BaseImage locator is used as before.
			client := &mocks.MockGWClient{}
			client.On("ResolveImageConfig", mock.Anything, app, mock.Anything).Return(app, appDigest, tc.input, nil).Once()
			var outcome imageConfigOutcome
			_, _, _, _, _, err := resolveImageConfigData(t.Context(), client, tc.input, app, app, tc.digest, platform, tc.limit, &outcome)
			require.NoError(t, err)
			assert.Zero(t, outcome.baseLayers)
			client.AssertExpectations(t)
		})
	}
}

// layerLimitGateway is a locator gateway that supports every LLB capability.
type layerLimitGateway struct{ locatorGateway }

func (g *layerLimitGateway) BuildOpts() gwclient.BuildOpts {
	return gwclient.BuildOpts{LLBCaps: pb.Caps.CapSet(pb.Caps.All())}
}

func TestInitializeBuildkitConfigReadsFingerprintedPrefix(t *testing.T) {
	const app = "example.com/app:patched"
	appDigest := digest.FromString(app)
	runtime := []byte(`{"os":"linux","architecture":"amd64","config":{"Labels":{}}}`)
	appConfig := labeledConfig(t, withTestLayers(t, runtime, testOriginalLayer, testOldPatchLayer, testPatchLayer),
		map[string]string{"BaseImage": app, types.LabelPatchOriginalChainID: chainIDOf(testOriginalLayer, testOldPatchLayer)})
	appRef := "example.com/app@" + appDigest.String()
	gateway := &layerLimitGateway{locatorGateway{t: t, images: map[string]locatorMetadata{
		app:    {appDigest, appConfig},
		appRef: {appDigest, appConfig},
	}}}
	platform := &specs.Platform{OS: "linux", Architecture: "amd64"}

	cfg, err := InitializeBuildkitConfig(t.Context(), gateway, app, platform)
	require.NoError(t, err)
	require.NotNil(t, cfg.PatchedConfigData)
	assert.Nil(t, cfg.SourceLineage)

	source := stateSourceOp(t, &cfg.ImageState, platform)
	assert.Equal(t, "docker-image://"+appRef, source.Identifier, "the original is read from the image being patched at its digest")
	assert.Equal(t, "2", source.Attrs[pb.AttrImageLayerLimit])
	assert.Equal(t, appRef, stateSource(t, &cfg.PatchedImageState, platform))
}

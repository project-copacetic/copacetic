package buildkit

import (
	"context"
	"testing"

	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The export solve must reuse the patch solve's validated results. A package
// index refresh is marked IgnoreCache, so the export clears that metadata while
// keeping every operation, and so every cache key, unchanged.
func TestSolvePlatformOCIReusesPatchSolveResults(t *testing.T) {
	platform := ispec.Platform{OS: "linux", Architecture: "amd64"}
	state := llb.Image("docker.io/library/alpine:3.19").
		Run(llb.Shlex("apk update"), llb.IgnoreCache).
		Run(llb.Shlex("apk upgrade")).Root()

	patchDef, err := state.Marshal(t.Context(), llb.Platform(platform))
	require.NoError(t, err)
	ignored := 0
	for _, metadata := range patchDef.Metadata {
		if metadata.IgnoreCache {
			ignored++
		}
	}
	require.Equal(t, 1, ignored, "the fixture must mark its index refresh IgnoreCache")

	original := buildOCIExport
	t.Cleanup(func() { buildOCIExport = original })
	var request gwclient.SolveRequest
	buildOCIExport = func(ctx context.Context, _ *client.Client, _ client.SolveOpt, build gwclient.BuildFunc) error {
		gateway := &mocks.MockGWClient{}
		gateway.On("Solve", mock.Anything, mock.MatchedBy(func(solved gwclient.SolveRequest) bool {
			request = solved
			return true
		})).Return(&gwclient.Result{}, nil)
		_, err := build(ctx, gateway)
		return err
	}

	metadata := platformExportMetadata{Config: []byte(`{"os":"linux","architecture":"amd64"}`)}
	require.NoError(t, solvePlatformOCI(t.Context(), nil, &state, &platform, metadata, &client.SolveOpt{}))

	require.NotNil(t, request.Definition)
	assert.Equal(t, patchDef.Def, request.Definition.Def, "export must solve the same operations as the patch solve")
	assert.Len(t, request.Definition.Metadata, len(patchDef.Metadata))
	for dgst, md := range request.Definition.Metadata {
		assert.False(t, md.IgnoreCache, "operation %s must reuse the patch solve's result", dgst)
	}
}

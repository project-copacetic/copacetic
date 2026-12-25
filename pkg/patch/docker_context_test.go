package patch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/types"
)

// The registry can have another image than the daemon that the user meant.
func TestMissingDockerContextStopsBeforeTheRegistry(t *testing.T) {
	var requests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer registry.Close()
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("DOCKER_CONTEXT", "missing")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	opts := &types.Options{
		Image: strings.TrimPrefix(registry.URL, "http://") + "/team/app:1.0", Scanner: "trivy", PkgTypes: "os",
		Progress: "quiet", Timeout: 30 * time.Second, Push: true,
	}
	require.ErrorContains(t, Patch(t.Context(), opts), `docker context "missing"`)
	assert.Zero(t, requests.Load())
}

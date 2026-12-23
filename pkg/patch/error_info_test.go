package patch

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestGetErrorInfoCauses(t *testing.T) {
	for _, tt := range []struct {
		name  string
		err   error
		title string
	}{
		{"no updates", fmt.Errorf("native Chisel image is current: %w", types.ErrNoUpdatesFound), "No Updates Available"},
		{"nothing examined", nothingExaminedError(&types.Options{Image: "app:1.0"}, nil), "No Platform Patched"},
		{"end of life", fmt.Errorf("patch: %w: debian 8", errEOLOperatingSystem), "End of Life OS Detected"},
		{"eol inside an image name", errors.New("failed to resolve ghcr.io/neolab/app: 503"), "Patch Failed"},
		{"missing command", errors.New("sh: apt-get: not found"), "Patch Failed"},
		{"failed command", errors.New(`process "/bin/sh -c curl https://example.com/404 || echo unauthorized" did not complete successfully: exit code: 1`), "Patch Failed"},
		{"registry not found", fmt.Errorf("resolve: %w", &transport.Error{StatusCode: http.StatusNotFound}), "Resource Not Found"},
		{"registry unauthorized", fmt.Errorf("resolve: %w", &transport.Error{StatusCode: http.StatusUnauthorized}), "Authentication Failed"},
		{"image missing in BuildKit", errors.New("failed to resolve source metadata for docker.io/library/nope:1: docker.io/library/nope:1: not found"), "Resource Not Found"},
		{"image missing in a gateway build", errors.New("failed to solve: example.com/nope:1.0: not found"), "Resource Not Found"},
		{"BuildKit unavailable", errors.New("dial tcp 127.0.0.1:1: connect: connection refused"), "Connection Failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.title, getErrorInfo(tt.err).Title)
		})
	}
}

func TestGetErrorInfoHTTPStatusMatching(t *testing.T) {
	const digestWith401 = "index-sha256:dfb9a43d51c10afbd7d979df6fd4dfef4567140144562d6ca2e4ca074564a1ab"
	const digestWith404 = "sha256:1404abcdef0123456789abcdef0123456789abcdef0123456789abcdef012345"

	tests := []struct {
		name  string
		err   string
		title string
	}{
		{"401 status code", "unexpected status from GET request: 401 Unauthorized", "Authentication Failed"},
		{"401 in parentheses", "pull failed (401)", "Authentication Failed"},
		{"unauthorized text", "denied: unauthorized: authentication required", "Authentication Failed"},
		{"404 status code", "unexpected status: 404", "Resource Not Found"},
		{"digest containing 401 is not an auth error", "failed commit on ref \"" + digestWith401 + "\": 400 Bad Request", "Patch Failed"},
		{"digest containing 404 is not a not-found error", "failed to push " + digestWith404 + ": 400 Bad Request", "Patch Failed"},
		{"port number is not a status", "dial tcp 10.0.0.1:4010: i/o timeout", "Patch Failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.title, getErrorInfo(errors.New(tt.err)).Title)
		})
	}
}

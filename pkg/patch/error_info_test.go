package patch

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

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

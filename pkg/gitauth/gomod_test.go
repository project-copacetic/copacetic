package gitauth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/session/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestNewGoModConfig(t *testing.T) {
	t.Run("all empty returns nil", func(t *testing.T) {
		cfg, err := NewGoModConfig("", "", "", "", "")
		require.NoError(t, err)
		assert.Nil(t, cfg)
		assert.True(t, cfg.Empty())
	})

	t.Run("enterprise proxy with GONOPROXY=none, GONOSUMDB, and netrc", func(t *testing.T) {
		netrcPath := filepath.Join(t.TempDir(), "netrc")
		require.NoError(t, os.WriteFile(netrcPath, []byte("machine proxy.corp.com login svc password topsecretval\n"), 0o600))

		cfg, err := NewGoModConfig(
			"",
			"https://proxy.corp.com/go,off",
			"none",
			"github.com/myorg/*",
			netrcPath,
		)
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.False(t, cfg.Empty())
		assert.True(t, cfg.HasNetrc())
		assert.NotNil(t, cfg.Attachable())
		assert.Equal(t, map[string]string{
			"GOPROXY":   "https://proxy.corp.com/go,off",
			"GONOPROXY": "none",
			"GONOSUMDB": "github.com/myorg/*",
		}, cfg.EnvVars())

		// JSON marshaling must never expose netrc secret bytes.
		marshaled, marshalErr := json.Marshal(cfg)
		require.NoError(t, marshalErr)
		assert.NotContains(t, string(marshaled), "topsecretval")
		assert.NotContains(t, string(marshaled), "NetrcBytes")
	})

	t.Run("rejects embedded credentials in --go-proxy without echo", func(t *testing.T) {
		_, err := NewGoModConfig("", "https://user:"+"supersecret"+"@proxy.corp.com/go", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "embedded credentials")
		assert.NotContains(t, err.Error(), "supersecret")
	})

	t.Run("rejects http --go-proxy", func(t *testing.T) {
		_, err := NewGoModConfig("", "http://proxy.corp.com/go", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https://")
	})

	t.Run("rejects empty --go-proxy entries", func(t *testing.T) {
		for _, bad := range []string{",", "||", "https://proxy.corp.com/go,", ",off", "https://proxy.corp.com/go||off"} {
			_, err := NewGoModConfig("", bad, "", "", "")
			require.Error(t, err, "expected empty-entry error for %q", bad)
			assert.Contains(t, err.Error(), "empty entry")
		}
	})

	t.Run("rejects oversized --go-netrc-file", func(t *testing.T) {
		big := filepath.Join(t.TempDir(), "big.netrc")
		require.NoError(t, os.WriteFile(big, []byte(strings.Repeat("a", 600*1024)), 0o600))
		_, err := NewGoModConfig("", "", "", "", big)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum allowed size")
	})

	t.Run("rejects whitespace in --go-private", func(t *testing.T) {
		_, err := NewGoModConfig("github.com/org/*; rm -rf /", "", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "whitespace or control characters")
	})

	t.Run("rejects malformed glob patterns without echoing value", func(t *testing.T) {
		_, err := NewGoModConfig("corp.example/[team", "", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "malformed glob pattern")
		assert.NotContains(t, err.Error(), "[team")

		_, err = NewGoModConfig("", "", "", "corp.example/[sumdb", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "malformed glob pattern")
		assert.NotContains(t, err.Error(), "[sumdb")

		_, err = NewGoModConfig("github.com/org/,", "", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty comma-separated pattern")
	})
}

func TestComposeSecretProviderRegistersSingleGRPCServiceAndServesBothSecrets(t *testing.T) {
	t.Setenv("TEST_COMPOSE_GIT_TOK", "git-tok-value")
	gitStore, err := ParseSpecs([]string{"github.com/myorg/=token:env:TEST_COMPOSE_GIT_TOK"})
	require.NoError(t, err)

	netrcPath := filepath.Join(t.TempDir(), "netrc")
	require.NoError(t, os.WriteFile(netrcPath, []byte("machine github.com login x-access-token password netrc-val\n"), 0o600))
	goModCfg, err := NewGoModConfig("github.com/myorg/*", "", "", "", netrcPath)
	require.NoError(t, err)

	attachable := ComposeSecretProvider(gitStore, goModCfg)
	require.NotNil(t, attachable)

	// Registering on a real gRPC server must succeed (a second Secrets service
	// registration would cause grpc.Server.RegisterService to call log.Fatalf).
	srv := grpc.NewServer()
	assert.NotPanics(t, func() {
		attachable.Register(srv)
	})

	composite := compositeSecretStore{stores: []secrets.SecretStore{gitStore.secretStore, goModCfg.secretStore}}
	vGit, err := composite.GetSecret(context.Background(), "copa-git-auth-0")
	require.NoError(t, err)
	assert.Equal(t, []byte("git-tok-value"), vGit)

	vNetrc, err := composite.GetSecret(context.Background(), GoModNetrcSecretID)
	require.NoError(t, err)
	assert.Equal(t, []byte("machine github.com login x-access-token password netrc-val\n"), vNetrc)
}

package gitauth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSpecsAndMatch(t *testing.T) {
	t.Setenv("TEST_GH_ORG_A", "tok-org-a")
	t.Setenv("TEST_GH_ORG_B", "tok-org-b")
	t.Setenv("TEST_GH_EXACT", "tok-exact")
	t.Setenv("TEST_GL_HEADER", "Bearer glpat-123")

	tmpDir := t.TempDir()
	// Include ':' and '=' in filename to verify right-hand parsing preserves file paths.
	secretFile := filepath.Join(tmpDir, "key:v1=token.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("file-secret-value\n"), 0o600))

	store, err := ParseSpecs([]string{
		"github.com/orgA/=token:env:TEST_GH_ORG_A",
		"github.com/orgB/=token:env:TEST_GH_ORG_B",
		"github.com/orgA/special=token:env:TEST_GH_EXACT",
		"https://GITLAB.CORP.COM:8443/team/subteam/=header:env:TEST_GL_HEADER",
		"git.internal:443/apps/svc.git=token:file:" + secretFile,
	})
	require.NoError(t, err)
	require.NotNil(t, store)
	assert.False(t, store.Empty())
	assert.NotNil(t, store.Attachable())

	// Same host, two different orgs get distinct opaque secret IDs.
	mA, ok := store.Match("https://github.com/orgA/repo1")
	require.True(t, ok)
	assert.Equal(t, KindToken, mA.Kind)
	assert.Equal(t, "github.com/orgA/", mA.Scope)
	assert.Equal(t, "copa-git-auth-0", mA.SecretID)

	mB, ok := store.Match("https://github.com/orgB/repo2.git")
	require.True(t, ok)
	assert.Equal(t, KindToken, mB.Kind)
	assert.Equal(t, "github.com/orgB/", mB.Scope)
	assert.Equal(t, "copa-git-auth-1", mB.SecretID)
	assert.NotEqual(t, mA.SecretID, mB.SecretID)

	// Exact match beats namespace prefix.
	mExact, ok := store.Match("https://github.com/orgA/special.git")
	require.True(t, ok)
	assert.Equal(t, "github.com/orgA/special", mExact.Scope)
	assert.Equal(t, "copa-git-auth-2", mExact.SecretID)

	// Path boundary: orgA-evil must not match orgA/.
	_, ok = store.Match("https://github.com/orgA-evil/repo")
	assert.False(t, ok)

	// Path case is preserved: orga != orgA.
	_, ok = store.Match("https://github.com/orga/repo")
	assert.False(t, ok)

	// Host matching is case-insensitive, non-443 port must match.
	mGL, ok := store.Match("https://gitlab.corp.com:8443/team/subteam/app")
	require.True(t, ok)
	assert.Equal(t, KindHeader, mGL.Kind)
	assert.Equal(t, "gitlab.corp.com:8443/team/subteam/", mGL.Scope)

	_, ok = store.Match("https://gitlab.corp.com/team/subteam/app")
	assert.False(t, ok)

	// Default port 443 is normalized away and trailing .git is normalized.
	mInternal, ok := store.Match("https://git.internal/apps/svc")
	require.True(t, ok)
	assert.Equal(t, "git.internal/apps/svc", mInternal.Scope)
	assert.Equal(t, "copa-git-auth-4", mInternal.SecretID)

	// Verify underlying secret store only exposes opaque IDs, never default or host-named aliases.
	require.NotNil(t, store.secretStore)

	val, err := store.secretStore.GetSecret(context.Background(), "copa-git-auth-4")
	require.NoError(t, err)
	assert.Equal(t, []byte("file-secret-value"), val)

	for _, forbiddenID := range []string{
		"GIT_AUTH_TOKEN",
		"GIT_AUTH_HEADER",
		"GIT_AUTH_TOKEN.github.com",
		"GIT_AUTH_HEADER.github.com",
		"GIT_AUTH_HEADER.gitlab.corp.com:8443",
	} {
		_, err := store.secretStore.GetSecret(context.Background(), forbiddenID)
		assert.Error(t, err, "forbidden alias %q must not be registered", forbiddenID)
	}
}

func TestLongestPrefixMatch(t *testing.T) {
	t.Setenv("TOK_PARENT", "parent")
	t.Setenv("TOK_CHILD", "child")

	store, err := ParseSpecs([]string{
		"gitlab.example.com/group/=token:env:TOK_PARENT",
		"gitlab.example.com/group/sub/=token:env:TOK_CHILD",
	})
	require.NoError(t, err)

	mChild, ok := store.Match("https://gitlab.example.com/group/sub/repo")
	require.True(t, ok)
	assert.Equal(t, "gitlab.example.com/group/sub/", mChild.Scope)

	mParent, ok := store.Match("https://gitlab.example.com/group/other")
	require.True(t, ok)
	assert.Equal(t, "gitlab.example.com/group/", mParent.Scope)

	// Namespace itself without a repo segment underneath does not match.
	_, ok = store.Match("https://gitlab.example.com/group")
	assert.False(t, ok)
}

func TestParseSpecsRejections(t *testing.T) {
	t.Setenv("VALID_TOK", "secret-123")
	t.Setenv("EMPTY_TOK", "   ")
	t.Setenv("NEWLINE_TOK", "line1\nline2")
	t.Setenv("ONLY_NL", "\n\r\n")

	tests := []struct {
		name      string
		specs     []string
		errSubstr string
		notEcho   string
	}{
		{
			name:      "missing equals",
			specs:     []string{"github.com/org/"},
			errSubstr: "expected <prefix>=<token|header>:<env|file>:<source>",
		},
		{
			name:      "bad kind",
			specs:     []string{"github.com/org/=bearer:env:VALID_TOK"},
			errSubstr: "credential kind",
		},
		{
			name:      "bad source type",
			specs:     []string{"github.com/org/=token:literal:secret-123"},
			errSubstr: "secret source type",
			notEcho:   "secret-123",
		},
		{
			name:      "http scheme rejected",
			specs:     []string{"http://github.com/org/=token:env:VALID_TOK"},
			errSubstr: "only https scopes",
		},
		{
			name:      "embedded credentials rejected without echo",
			specs:     []string{"https://user:supersecret@github.com/org/=token:env:VALID_TOK"},
			errSubstr: "embedded credentials",
			notEcho:   "supersecret",
		},
		{
			name:      "embedded credentials with equals rejected without echo",
			specs:     []string{"https://user:supersecret=tail@github.com/org/=token:env:VALID_TOK"},
			errSubstr: "credential kind",
			notEcho:   "supersecret",
		},
		{
			name:      "embedded numeric password with equals rejected without echo as port",
			specs:     []string{"https://alice:12345=token:env:rest@github.com/org/=token:env:VALID_TOK"},
			errSubstr: "must include at least one path segment",
			notEcho:   "12345",
		},
		{
			name:      "embedded out-of-range numeric password with equals rejected without echo as invalid port",
			specs:     []string{"https://alice:99999=token:env:rest@github.com/org/=token:env:VALID_TOK"},
			errSubstr: "invalid port",
			notEcho:   "99999",
		},
		{
			name:      "non-ASCII hostname rejected",
			specs:     []string{"İ.example/org/=token:env:VALID_TOK"},
			errSubstr: "non-ASCII hostnames",
		},
		{
			name:      "bare host without path rejected",
			specs:     []string{"github.com=token:env:VALID_TOK"},
			errSubstr: "at least one path segment",
		},
		{
			name:      "bare host with slash rejected",
			specs:     []string{"github.com/=token:env:VALID_TOK"},
			errSubstr: "at least one path segment",
		},
		{
			name:      "dot segment rejected",
			specs:     []string{"github.com/org/../other/=token:env:VALID_TOK"},
			errSubstr: "dot segment",
		},
		{
			name:      "query string rejected",
			specs:     []string{"github.com/org/repo?foo=token:env:VALID_TOK"},
			errSubstr: "query strings",
		},
		{
			name:      "percent encoding rejected",
			specs:     []string{"github.com/org%2Frepo=token:env:VALID_TOK"},
			errSubstr: "percent-encoding",
		},
		{
			name: "duplicate canonical scope rejected",
			specs: []string{
				"https://GITHUB.COM:443/org/repo.git=token:env:VALID_TOK",
				"github.com/org/repo=token:env:VALID_TOK",
			},
			errSubstr: "duplicate --git-auth scope",
		},
		{
			name:      "unset env rejected without echoing value",
			specs:     []string{"github.com/org/=token:env:ghp_accidentally_expanded_token"},
			errSubstr: "is not set",
			notEcho:   "ghp_accidentally_expanded_token",
		},
		{
			name:      "missing file rejected without echoing path",
			specs:     []string{"github.com/org/=token:file:/nonexistent/ghp_secret_marker"},
			errSubstr: "failed to read --git-auth file source",
			notEcho:   "ghp_secret_marker",
		},
		{
			name:      "empty secret after newline trim rejected",
			specs:     []string{"github.com/org/=token:env:ONLY_NL"},
			errSubstr: "is empty",
		},
		{
			name:      "multiline secret rejected without echo",
			specs:     []string{"github.com/org/=header:env:NEWLINE_TOK"},
			errSubstr: "disallowed control characters",
			notEcho:   "line1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseSpecs(tt.specs)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errSubstr)
			if tt.notEcho != "" {
				assert.NotContains(t, err.Error(), tt.notEcho)
			}
		})
	}
}

func TestBoundedSecretFileRejectsOversized(t *testing.T) {
	tmpDir := t.TempDir()
	bigFile := filepath.Join(tmpDir, "big.tok")
	require.NoError(t, os.WriteFile(bigFile, []byte(strings.Repeat("a", 600*1024)), 0o600))

	_, err := ParseSpecs([]string{"github.com/org/=token:file:" + bigFile})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds maximum allowed size")
}

func TestMatchRejectsMalformedURLs(t *testing.T) {
	t.Setenv("TOK", "val")
	store, err := ParseSpecs([]string{"github.com/org/=token:env:TOK", "i.example/org/=token:env:TOK"})
	require.NoError(t, err)

	for _, u := range []string{
		"",
		"http://github.com/org/repo",
		"https://user:pass@github.com/org/repo",
		"https://github.com/org/../other/repo",
		"https://github.com/org/repo?a=1",
		"https://github.com/org/repo#main",
		"https://github.com/org%2Frepo",
		"https://github.com/org\\repo",
		"https://İ.example/org/repo",
	} {
		_, ok := store.Match(u)
		assert.False(t, ok, "expected no match for %q", u)
	}
}

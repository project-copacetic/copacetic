package patch

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/cgi" // #nosec G504 - test-only git-http-backend CGI server
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/gitauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGitAuthLiveBuildKitIsolation runs a real cold-cache BuildKit solve
// against a local authenticated HTTPS Git server (using git-http-backend) when
// COPA_GITAUTH_BUILDKIT_ADDR, COPA_GITAUTH_TLS_CERT, and COPA_GITAUTH_TLS_KEY
// are set. The BuildKit daemon at COPA_GITAUTH_BUILDKIT_ADDR must trust the
// certificate at COPA_GITAUTH_TLS_CERT (e.g. via /etc/ssl/certs/ca-certificates.crt).
//
// It verifies:
//  1. Two private repos on the same host receive distinct opaque credentials
//     (token auth for orgA, header auth for orgB) and clone successfully.
//  2. An unmatched repo on the same host receives neither credential.
//  3. A wrong/denied credential fails fast on an Evaluate: true solve.
func TestGitAuthLiveBuildKitIsolation(t *testing.T) {
	addr := os.Getenv("COPA_GITAUTH_BUILDKIT_ADDR")
	if addr == "" {
		t.Skip("set COPA_GITAUTH_BUILDKIT_ADDR, COPA_GITAUTH_TLS_CERT, and COPA_GITAUTH_TLS_KEY to run live BuildKit gitauth integration test")
	}
	certFile := os.Getenv("COPA_GITAUTH_TLS_CERT")
	keyFile := os.Getenv("COPA_GITAUTH_TLS_KEY")
	if certFile == "" || keyFile == "" {
		t.Fatalf("COPA_GITAUTH_TLS_CERT and COPA_GITAUTH_TLS_KEY must be set to a certificate/key pair trusted by the BuildKit daemon at %s", addr)
	}

	gitExecPathOut, err := exec.Command("git", "--exec-path").Output()
	require.NoError(t, err)
	httpBackend := filepath.Join(strings.TrimSpace(string(gitExecPathOut)), "git-http-backend")
	if _, statErr := os.Stat(httpBackend); statErr != nil {
		t.Skipf("git-http-backend not available at %s", httpBackend)
	}

	// Create four bare Git repos: orgA/repo, orgB/repo, public/repo, and orgA/denied-repo
	// (distinct repo for the cold-cache denied-credential check so BuildKit cannot
	// serve commitA from the warm cache populated by step 1).
	reposRoot := t.TempDir()
	commitA := initBareTestGitRepo(t, filepath.Join(reposRoot, "orgA", "repo"), "orgA-marker")
	commitB := initBareTestGitRepo(t, filepath.Join(reposRoot, "orgB", "repo"), "orgB-marker")
	commitPub := initBareTestGitRepo(t, filepath.Join(reposRoot, "public", "repo"), "public-marker")
	commitDenied := initBareTestGitRepo(t, filepath.Join(reposRoot, "orgA", "denied-repo"), "denied-marker")

	const (
		orgAVal = "val-org-a-live-123"
		headerB = "Bearer hdr-org-b-live-456"
	)
	expectedTokenB64 := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + orgAVal))

	var mu sync.Mutex
	seenAuthByPrefix := map[string][]string{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		path := r.URL.Path

		mu.Lock()
		switch {
		case strings.HasPrefix(path, "/orgA/"):
			seenAuthByPrefix["orgA"] = append(seenAuthByPrefix["orgA"], authHdr)
		case strings.HasPrefix(path, "/orgB/"):
			seenAuthByPrefix["orgB"] = append(seenAuthByPrefix["orgB"], authHdr)
		case strings.HasPrefix(path, "/public/"):
			seenAuthByPrefix["public"] = append(seenAuthByPrefix["public"], authHdr)
		}
		mu.Unlock()

		switch {
		case strings.HasPrefix(path, "/orgA/"):
			// HTTP auth schemes are case-insensitive (RFC 7235); BuildKit sends "basic <b64>".
			scheme, rest, ok := strings.Cut(authHdr, " ")
			if !ok || !strings.EqualFold(scheme, "basic") || rest != expectedTokenB64 {
				w.Header().Set("WWW-Authenticate", `Basic realm="orgA"`)
				http.Error(w, "unauthorized orgA", http.StatusUnauthorized)
				return
			}
		case strings.HasPrefix(path, "/orgB/"):
			if authHdr != headerB {
				w.Header().Set("WWW-Authenticate", `Bearer realm="orgB"`)
				http.Error(w, "unauthorized orgB", http.StatusUnauthorized)
				return
			}
		}

		(&cgi.Handler{
			Path: httpBackend,
			Env: []string{
				"GIT_PROJECT_ROOT=" + reposRoot,
				"GIT_HTTP_EXPORT_ALL=1",
			},
		}).ServeHTTP(w, r)
	})

	listenAddr := os.Getenv("COPA_GITAUTH_LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	require.NoError(t, err)

	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	hostPort := srv.Listener.Addr().String()
	t.Logf("Authenticated HTTPS Git server listening on https://%s", hostPort)

	t.Setenv("LIVE_TOK_A", orgAVal)
	t.Setenv("LIVE_HDR_B", headerB)
	t.Setenv("LIVE_BAD_TOK", "wrong-token")

	store, err := gitauth.ParseSpecs([]string{
		hostPort + "/orgA/=token:env:LIVE_TOK_A",
		hostPort + "/orgB/=header:env:LIVE_HDR_B",
	})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	bk, err := buildkit.NewClient(ctx, buildkit.Opts{Addr: addr})
	require.NoError(t, err)
	defer bk.Close()

	solveGitRepo := func(t *testing.T, s *gitauth.Store, repoURL, commit string) (string, error) {
		t.Helper()
		solveOpt := authenticatedSolveOpt()
		require.NoError(t, attachGitAuthSession(&solveOpt, s))

		var marker string
		_, buildErr := bk.Build(ctx, solveOpt, copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
			gitOpts := []llb.GitOption{llb.KeepGitDir()}
			if s != nil {
				if m, ok := s.Match(repoURL); ok {
					switch m.Kind {
					case gitauth.KindToken:
						gitOpts = append(gitOpts, llb.AuthTokenSecret(m.SecretID), llb.AuthHeaderSecret(""), llb.GitSkipSubmodules())
					case gitauth.KindHeader:
						gitOpts = append(gitOpts, llb.AuthHeaderSecret(m.SecretID), llb.AuthTokenSecret(""), llb.GitSkipSubmodules())
					}
				} else {
					gitOpts = append(gitOpts, llb.AuthTokenSecret(""), llb.AuthHeaderSecret(""))
				}
			} else {
				gitOpts = append(gitOpts, llb.AuthTokenSecret(""), llb.AuthHeaderSecret(""))
			}

			st := llb.Git(repoURL, commit, gitOpts...)
			def, marshalErr := st.Marshal(ctx)
			if marshalErr != nil {
				return nil, marshalErr
			}
			res, solveErr := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
			if solveErr != nil {
				return nil, solveErr
			}
			ref, refErr := res.SingleRef()
			if refErr != nil {
				return nil, refErr
			}
			data, readErr := ref.ReadFile(ctx, gwclient.ReadRequest{Filename: "marker.txt"})
			if readErr != nil {
				return nil, readErr
			}
			marker = strings.TrimSpace(string(data))
			return gwclient.NewResult(), nil
		}, nil)
		return marker, buildErr
	}

	// 1. orgA succeeds with token auth.
	gotA, err := solveGitRepo(t, store, fmt.Sprintf("https://%s/orgA/repo", hostPort), commitA)
	require.NoError(t, err)
	assert.Equal(t, "orgA-marker", gotA)

	// 2. orgB on the same host succeeds with header auth.
	gotB, err := solveGitRepo(t, store, fmt.Sprintf("https://%s/orgB/repo", hostPort), commitB)
	require.NoError(t, err)
	assert.Equal(t, "orgB-marker", gotB)

	// 3. Unmatched public repo on the same host succeeds and receives NO Authorization header.
	gotPub, err := solveGitRepo(t, store, fmt.Sprintf("https://%s/public/repo", hostPort), commitPub)
	require.NoError(t, err)
	assert.Equal(t, "public-marker", gotPub)

	mu.Lock()
	for _, hdr := range seenAuthByPrefix["public"] {
		assert.Empty(t, hdr, "unmatched repo must never receive credentials from other scopes on the same host")
	}
	mu.Unlock()

	// 4. Denied credential fails fast on Evaluate: true (against a cold-cache repo).
	badStore, err := gitauth.ParseSpecs([]string{hostPort + "/orgA/=token:env:LIVE_BAD_TOK"})
	require.NoError(t, err)
	_, badErr := solveGitRepo(t, badStore, fmt.Sprintf("https://%s/orgA/denied-repo", hostPort), commitDenied)
	require.Error(t, badErr, "denied credential must fail on Evaluate: true")
	assert.NotContains(t, badErr.Error(), "wrong-token", "secret value must not appear in error output")
}

func initBareTestGitRepo(t *testing.T, barePath, marker string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(barePath), 0o755))

	workDir := t.TempDir()
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Copa Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Copa Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v failed: %s", args, string(out))
		return strings.TrimSpace(string(out))
	}

	runGit(workDir, "init", "-b", "main")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "marker.txt"), []byte(marker+"\n"), 0o600))
	runGit(workDir, "add", "marker.txt")
	runGit(workDir, "-c", "commit.gpgsign=false", "commit", "-m", "initial")
	commit := runGit(workDir, "rev-parse", "HEAD")

	runGit(filepath.Dir(barePath), "clone", "--bare", workDir, barePath)
	runGit(barePath, "update-server-info")
	return commit
}

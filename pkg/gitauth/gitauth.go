package gitauth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/secrets"
	"github.com/moby/buildkit/session/secrets/secretsprovider"
)

// Kind identifies how a Git HTTP credential is supplied to BuildKit or a Git transport.
type Kind string

const (
	// KindToken sends an HTTPS token as HTTP Basic auth with username "x-access-token"
	// (matching BuildKit's GIT_AUTH_TOKEN semantics).
	KindToken Kind = "token"
	// KindHeader sends a full HTTP Authorization header value (e.g., "Bearer <token>" or
	// "Basic <base64>", matching BuildKit's GIT_AUTH_HEADER semantics).
	KindHeader Kind = "header"
)

const (
	sourceEnv  = "env"
	sourceFile = "file"
)

// MatchResult is the transport-agnostic credential descriptor returned when a
// repository URL matches an explicit --git-auth rule.
type MatchResult struct {
	// SecretID is the opaque per-entry BuildKit session secret ID.
	SecretID string
	// Kind is KindToken or KindHeader.
	Kind Kind
	// Scope is the canonical scope string that matched (e.g. "github.com/org/" or "github.com/org/repo").
	Scope string
}

type immutableSecretStore struct {
	values map[string][]byte
}

func (s immutableSecretStore) GetSecret(_ context.Context, id string) ([]byte, error) {
	v, ok := s.values[id]
	if !ok {
		return nil, secrets.ErrNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

type rule struct {
	secretID string
	kind     Kind
	hostPort string   // lowercase host, with non-443 port if present
	segments []string // case-preserved path segments
	isPrefix bool     // true when configured with a trailing slash (namespace scope)
	scope    string   // canonical scope string
}

// Store holds parsed, validated, immutable Git authentication rules and their
// backing BuildKit secret provider.
type Store struct {
	rules       []rule
	secretStore secrets.SecretStore
	attachable  session.Attachable
}

// ParseSpecs parses and loads a list of --git-auth specifications of the form:
//
//	<prefix>=<token|header>:<env|file>:<source>
//
// Secrets are loaded eagerly from the configured environment variable or file and
// stored under opaque per-entry BuildKit secret IDs so BuildKit's implicit
// host-wide GIT_AUTH_TOKEN.<host> / GIT_AUTH_HEADER.<host> lookups can never
// leak a credential to an unrelated repository on the same host.
func ParseSpecs(specs []string) (*Store, error) {
	if len(specs) == 0 {
		return nil, nil
	}

	rules := make([]rule, 0, len(specs))
	secretMap := make(map[string][]byte, len(specs))
	seenScopes := make(map[string]struct{}, len(specs))

	for i, raw := range specs {
		r, secretVal, err := parseOneSpec(raw, i)
		if err != nil {
			return nil, err
		}
		if _, dup := seenScopes[r.scope]; dup {
			return nil, fmt.Errorf("duplicate --git-auth scope %q", r.scope)
		}
		seenScopes[r.scope] = struct{}{}
		rules = append(rules, r)
		secretMap[r.secretID] = secretVal
	}

	store := immutableSecretStore{values: secretMap}
	return &Store{
		rules:       rules,
		secretStore: store,
		attachable:  secretsprovider.NewSecretProvider(store),
	}, nil
}

// Empty reports whether the store has no rules.
func (s *Store) Empty() bool {
	return s == nil || len(s.rules) == 0
}

// Attachable returns the immutable BuildKit session secret provider, or nil if
// the store is empty.
func (s *Store) Attachable() session.Attachable {
	if s.Empty() {
		return nil
	}
	return s.attachable
}

// Match checks whether repoURL matches any configured --git-auth rule.
// Only strict HTTPS URLs without embedded credentials, queries, fragments, or
// dot segments can match. When multiple rules match, an exact repository rule
// beats any namespace prefix rule, and among prefix rules the longest segment
// prefix wins.
func (s *Store) Match(repoURL string) (MatchResult, bool) {
	if s.Empty() {
		return MatchResult{}, false
	}

	hostPort, segments, err := parseStrictHTTPSRepoURL(repoURL)
	if err != nil {
		return MatchResult{}, false
	}

	var best *rule
	bestLen := -1

	for i := range s.rules {
		r := &s.rules[i]
		if r.hostPort != hostPort {
			continue
		}
		if !r.isPrefix {
			if slicesEqual(segments, r.segments) {
				best = r
				break
			}
			continue
		}
		// A namespace prefix (e.g. github.com/myorg/) only matches repositories
		// strictly underneath it (at least one more segment).
		if len(segments) > len(r.segments) && slicesEqual(segments[:len(r.segments)], r.segments) {
			if len(r.segments) > bestLen {
				best = r
				bestLen = len(r.segments)
			}
		}
	}

	if best == nil {
		return MatchResult{}, false
	}

	return MatchResult{
		SecretID: best.secretID,
		Kind:     best.kind,
		Scope:    best.scope,
	}, true
}

func parseOneSpec(raw string, index int) (rule, []byte, error) {
	prefixPart, rhs, ok := strings.Cut(raw, "=")
	if !ok || prefixPart == "" || rhs == "" {
		return rule{}, nil, fmt.Errorf("invalid --git-auth format: expected <prefix>=<token|header>:<env|file>:<source>")
	}

	// Split right-hand side on only the first two ':' so Windows drive letters
	// (C:\...) and file paths containing ':' or '=' are preserved intact.
	// Never echo the unvalidated prefixPart in errors: a malformed credential
	// containing '=' (e.g. https://user:secret=tail@host/...) would be split
	// before '@' and leak into the error message.
	kindStr, rest, ok := strings.Cut(rhs, ":")
	if !ok {
		return rule{}, nil, fmt.Errorf("invalid --git-auth value: expected <prefix>=<token|header>:<env|file>:<source>")
	}
	sourceType, source, ok := strings.Cut(rest, ":")
	if !ok || source == "" {
		return rule{}, nil, fmt.Errorf("invalid --git-auth value: expected <prefix>=<token|header>:<env|file>:<source>")
	}

	var kind Kind
	switch Kind(kindStr) {
	case KindToken:
		kind = KindToken
	case KindHeader:
		kind = KindHeader
	default:
		return rule{}, nil, fmt.Errorf("invalid --git-auth credential kind: must be %q or %q", KindToken, KindHeader)
	}

	hostPort, segments, isPrefix, scope, err := parseScopePrefix(prefixPart)
	if err != nil {
		return rule{}, nil, err
	}

	secretBytes, err := loadSecret(sourceType, source, scope)
	if err != nil {
		return rule{}, nil, err
	}

	return rule{
		secretID: fmt.Sprintf("copa-git-auth-%d", index),
		kind:     kind,
		hostPort: hostPort,
		segments: segments,
		isPrefix: isPrefix,
		scope:    scope,
	}, secretBytes, nil
}

func parseScopePrefix(prefix string) (hostPort string, segments []string, isPrefix bool, scope string, err error) {
	if hasControlOrSpace(prefix) {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: contains whitespace or control characters")
	}
	if strings.Contains(prefix, "\\") || strings.Contains(prefix, "%") {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: contains disallowed separator or percent-encoding")
	}
	if strings.ContainsAny(prefix, "?#") {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: query strings and fragments are not allowed")
	}

	raw := prefix
	if schemeIdx := strings.Index(raw, "://"); schemeIdx >= 0 {
		scheme := strings.ToLower(raw[:schemeIdx])
		if scheme != "https" {
			return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: only https scopes are supported")
		}
		raw = raw[schemeIdx+3:]
	}

	// Reject embedded credentials without echoing the scope.
	slashIdx := strings.Index(raw, "/")
	authority := raw
	if slashIdx >= 0 {
		authority = raw[:slashIdx]
	}
	if strings.Contains(authority, "@") {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: embedded credentials are not allowed")
	}

	u, err := url.Parse("https://" + raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: must be host[:port]/path")
	}

	hostPort, err = normalizeHTTPSHostPort(u.Host)
	if err != nil {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: %w", err)
	}

	pathStr := u.EscapedPath()
	if pathStr == "" || pathStr == "/" {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: must include at least one path segment (e.g. github.com/org/ or github.com/org/repo)")
	}

	isPrefix = strings.HasSuffix(pathStr, "/")
	trimmed := strings.TrimPrefix(pathStr, "/")
	if isPrefix {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}

	segments, err = splitAndValidateSegments(trimmed)
	if err != nil {
		return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: %w", err)
	}

	if !isPrefix {
		last := segments[len(segments)-1]
		if stripped := strings.TrimSuffix(last, ".git"); stripped != last {
			if stripped == "" {
				return "", nil, false, "", fmt.Errorf("invalid --git-auth scope: empty repository name")
			}
			segments[len(segments)-1] = stripped
		}
	}

	scope = hostPort + "/" + strings.Join(segments, "/")
	if isPrefix {
		scope += "/"
	}
	return hostPort, segments, isPrefix, scope, nil
}

// parseStrictHTTPSRepoURL parses and validates an HTTPS repository URL for matching.
func parseStrictHTTPSRepoURL(repoURL string) (hostPort string, segments []string, err error) {
	if repoURL == "" || hasControlOrSpace(repoURL) {
		return "", nil, fmt.Errorf("invalid repository URL")
	}
	if strings.Contains(repoURL, "\\") || strings.Contains(repoURL, "%") {
		return "", nil, fmt.Errorf("repository URL contains disallowed characters")
	}
	if strings.ContainsAny(repoURL, "?#") {
		return "", nil, fmt.Errorf("repository URL must not contain query strings or fragments")
	}
	if !strings.HasPrefix(repoURL, "https://") {
		return "", nil, fmt.Errorf("repository URL must use https://")
	}

	rest := strings.TrimPrefix(repoURL, "https://")
	slashIdx := strings.Index(rest, "/")
	if slashIdx <= 0 {
		return "", nil, fmt.Errorf("repository URL must include host and path")
	}
	if strings.Contains(rest[:slashIdx], "@") {
		return "", nil, fmt.Errorf("repository URL must not contain embedded credentials")
	}

	u, err := url.Parse(repoURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", nil, fmt.Errorf("invalid repository URL")
	}

	hostPort, err = normalizeHTTPSHostPort(u.Host)
	if err != nil {
		return "", nil, err
	}

	pathStr := strings.TrimPrefix(u.EscapedPath(), "/")
	pathStr = strings.TrimSuffix(pathStr, "/")
	if pathStr == "" {
		return "", nil, fmt.Errorf("repository URL must include a path")
	}

	segments, err = splitAndValidateSegments(pathStr)
	if err != nil {
		return "", nil, err
	}

	// Normalize terminal ".git" consistently with git remote URLs.
	last := segments[len(segments)-1]
	if stripped := strings.TrimSuffix(last, ".git"); stripped != last {
		if stripped == "" {
			return "", nil, fmt.Errorf("repository URL has empty repository name")
		}
		segments[len(segments)-1] = stripped
	}

	return hostPort, segments, nil
}

func normalizeHTTPSHostPort(hostPort string) (string, error) {
	host := hostPort
	port := ""
	if strings.Contains(hostPort, ":") {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			// Bare IPv6 literal without port (e.g. [::1])
			if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
				h = hostPort[1 : len(hostPort)-1]
				p = ""
			} else {
				return "", fmt.Errorf("invalid host:port")
			}
		}
		host = h
		port = p
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("empty host")
	}
	// Reject non-ASCII hostnames before lowercasing so Unicode case folding
	// (e.g. 'İ' -> 'i') cannot merge distinct DNS/IDNA origins.
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return "", fmt.Errorf("non-ASCII hostnames are not supported; use punycode")
		}
	}
	host = strings.ToLower(host)

	if port != "" {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("invalid port")
		}
		if portNum == 443 {
			port = ""
		} else {
			port = strconv.Itoa(portNum)
		}
	}

	if port == "" {
		if strings.Contains(host, ":") {
			return "[" + host + "]", nil
		}
		return host, nil
	}
	return net.JoinHostPort(host, port), nil
}

func splitAndValidateSegments(pathStr string) ([]string, error) {
	parts := strings.Split(pathStr, "/")
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty path")
	}
	for _, seg := range parts {
		if seg == "" {
			return nil, fmt.Errorf("path contains empty segment")
		}
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("path contains dot segment")
		}
	}
	return parts, nil
}

func loadSecret(sourceType, source, scope string) ([]byte, error) {
	var raw []byte
	switch sourceType {
	case sourceEnv:
		if hasControlOrSpace(source) {
			return nil, fmt.Errorf("invalid --git-auth env source for %q", scope)
		}
		val, ok := os.LookupEnv(source)
		if !ok {
			// Never echo `source` in case the caller mistakenly expanded $TOKEN.
			return nil, fmt.Errorf("--git-auth env source for %q is not set", scope)
		}
		raw = []byte(val)
	case sourceFile:
		data, err := readBoundedSecretFile(source, scope)
		if err != nil {
			return nil, err
		}
		raw = data
	default:
		return nil, fmt.Errorf("invalid --git-auth secret source type for %q: must be %q or %q", scope, sourceEnv, sourceFile)
	}

	// Trim trailing newline(s) commonly present in secret files.
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("--git-auth secret for %q is empty", scope)
	}
	if len(trimmed) > secretsprovider.MaxSecretSize {
		return nil, fmt.Errorf("--git-auth secret for %q exceeds maximum allowed size (%d bytes)", scope, secretsprovider.MaxSecretSize)
	}
	if bytes.ContainsAny(trimmed, "\r\n\x00") {
		return nil, fmt.Errorf("--git-auth secret for %q contains disallowed control characters", scope)
	}

	// Copy into a private slice so callers cannot mutate the backing array.
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out, nil
}

func readBoundedSecretFile(path, scope string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 - user-supplied secret file path
	if err != nil {
		if pathErr, ok := err.(*os.PathError); ok && pathErr.Err != nil {
			return nil, fmt.Errorf("failed to read --git-auth file source for %q: %w", scope, pathErr.Err)
		}
		return nil, fmt.Errorf("failed to read --git-auth file source for %q", scope)
	}
	defer f.Close()

	// Allow up to MaxSecretSize bytes plus a small margin for trailing CR/LF
	// without letting a huge file or /dev/zero exhaust memory.
	const maxReadMargin = 64
	limit := int64(secretsprovider.MaxSecretSize + maxReadMargin + 1)
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		if pathErr, ok := err.(*os.PathError); ok && pathErr.Err != nil {
			return nil, fmt.Errorf("failed to read --git-auth file source for %q: %w", scope, pathErr.Err)
		}
		return nil, fmt.Errorf("failed to read --git-auth file source for %q", scope)
	}
	if int64(len(data)) >= limit {
		return nil, fmt.Errorf("--git-auth secret for %q exceeds maximum allowed size (%d bytes)", scope, secretsprovider.MaxSecretSize)
	}
	return data, nil
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

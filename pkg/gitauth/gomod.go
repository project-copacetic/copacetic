package gitauth

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/secrets"
	"github.com/moby/buildkit/session/secrets/secretsprovider"
)

// GoModNetrcSecretID is the opaque BuildKit session secret ID used to mount
// a user-supplied .netrc file into isolated Go module fetch steps.
const GoModNetrcSecretID = "copa-go-netrc" // #nosec G101 - BuildKit secret mount identifier, not a credential

// GoModConfig holds validated configuration for fetching private Go module
// dependencies during isolated Go binary rebuilds. Secret bytes are never
// exported so JSON serialization or callers cannot inspect or mutate them.
type GoModConfig struct {
	GoPrivate   string
	GoProxy     string
	GoNoProxy   string
	GoNoSumDB   string
	secretStore secrets.SecretStore
	attachable  session.Attachable
}

// NewGoModConfig validates private Go module settings and eagerly loads any
// .netrc file (bounded to MaxSecretSize). Returns nil, nil when no private Go
// module option is configured.
func NewGoModConfig(goPrivate, goProxy, goNoProxy, goNoSumDB, netrcFile string) (*GoModConfig, error) {
	goPrivate = strings.TrimSpace(goPrivate)
	goProxy = strings.TrimSpace(goProxy)
	goNoProxy = strings.TrimSpace(goNoProxy)
	goNoSumDB = strings.TrimSpace(goNoSumDB)
	netrcFile = strings.TrimSpace(netrcFile)

	if goPrivate == "" && goProxy == "" && goNoProxy == "" && goNoSumDB == "" && netrcFile == "" {
		return nil, nil
	}

	if err := validateGoGlobList("--go-private", goPrivate, false); err != nil {
		return nil, err
	}
	if err := validateGoProxyValue(goProxy); err != nil {
		return nil, err
	}
	if err := validateGoGlobList("--go-noproxy", goNoProxy, true); err != nil {
		return nil, err
	}
	if err := validateGoGlobList("--go-nosumdb", goNoSumDB, true); err != nil {
		return nil, err
	}

	cfg := &GoModConfig{
		GoPrivate: goPrivate,
		GoProxy:   goProxy,
		GoNoProxy: goNoProxy,
		GoNoSumDB: goNoSumDB,
	}

	if netrcFile != "" {
		raw, err := readBoundedSecretFile(netrcFile, "go-netrc")
		if err != nil {
			return nil, fmt.Errorf("failed to read --go-netrc-file: %w", err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil, fmt.Errorf("--go-netrc-file is empty")
		}
		if len(raw) > secretsprovider.MaxSecretSize {
			return nil, fmt.Errorf("--go-netrc-file exceeds maximum allowed size (%d bytes)", secretsprovider.MaxSecretSize)
		}
		if bytes.ContainsRune(raw, 0) {
			return nil, fmt.Errorf("--go-netrc-file contains disallowed NUL bytes")
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		store := immutableSecretStore{values: map[string][]byte{GoModNetrcSecretID: cp}}
		cfg.secretStore = store
		cfg.attachable = secretsprovider.NewSecretProvider(store)
	}

	return cfg, nil
}

// Empty reports whether no private Go module configuration is active.
func (c *GoModConfig) Empty() bool {
	return c == nil || (c.GoPrivate == "" && c.GoProxy == "" && c.GoNoProxy == "" && c.GoNoSumDB == "" && c.secretStore == nil)
}

// HasNetrc reports whether a .netrc secret is configured.
func (c *GoModConfig) HasNetrc() bool {
	return c != nil && c.secretStore != nil
}

// Attachable returns the BuildKit session secret provider for .netrc, or nil.
func (c *GoModConfig) Attachable() session.Attachable {
	if c == nil {
		return nil
	}
	return c.attachable
}

// EnvVars returns the Go module environment variables to set on isolated fetch
// steps.
func (c *GoModConfig) EnvVars() map[string]string {
	if c.Empty() {
		return nil
	}
	env := make(map[string]string, 4)
	if c.GoPrivate != "" {
		env["GOPRIVATE"] = c.GoPrivate
	}
	if c.GoProxy != "" {
		env["GOPROXY"] = c.GoProxy
	}
	if c.GoNoProxy != "" {
		env["GONOPROXY"] = c.GoNoProxy
	}
	if c.GoNoSumDB != "" {
		env["GONOSUMDB"] = c.GoNoSumDB
	}
	return env
}

type compositeSecretStore struct {
	stores []secrets.SecretStore
}

func (c compositeSecretStore) GetSecret(ctx context.Context, id string) ([]byte, error) {
	for _, s := range c.stores {
		if s == nil {
			continue
		}
		v, err := s.GetSecret(ctx, id)
		if err == nil {
			return v, nil
		}
		if err != secrets.ErrNotFound {
			return nil, err
		}
	}
	return nil, secrets.ErrNotFound
}

// ComposeSecretProvider combines an optional Git auth Store and an optional
// GoModConfig into a single BuildKit session.Attachable. BuildKit registers
// every Attachable on the same gRPC server, which panics/fatals on duplicate
// moby.buildkit.secrets.v1.Secrets registrations, so callers must attach at
// most one secret provider per SolveOpt.Session.
func ComposeSecretProvider(gitStore *Store, goMod *GoModConfig) session.Attachable {
	var stores []secrets.SecretStore
	if gitStore != nil && !gitStore.Empty() && gitStore.secretStore != nil {
		stores = append(stores, gitStore.secretStore)
	}
	if goMod != nil && goMod.HasNetrc() && goMod.secretStore != nil {
		stores = append(stores, goMod.secretStore)
	}
	switch len(stores) {
	case 0:
		return nil
	case 1:
		return secretsprovider.NewSecretProvider(stores[0])
	default:
		return secretsprovider.NewSecretProvider(compositeSecretStore{stores: stores})
	}
}

func validateGoGlobList(flagName, value string, allowSpecialKeywords bool) error {
	if value == "" {
		return nil
	}
	if hasControlOrSpace(value) {
		return fmt.Errorf("invalid %s: must not contain whitespace or control characters", flagName)
	}
	for _, entry := range strings.Split(value, ",") {
		if entry == "" {
			return fmt.Errorf("invalid %s: contains empty comma-separated pattern", flagName)
		}
		if allowSpecialKeywords && (entry == "none" || entry == "off") {
			continue
		}
		if _, err := path.Match(entry, ""); err != nil {
			return fmt.Errorf("invalid %s: malformed glob pattern", flagName)
		}
	}
	return nil
}

func splitGoProxyEntries(value string) []string {
	var entries []string
	start := 0
	for i := 0; i < len(value); i++ {
		if value[i] == ',' || value[i] == '|' {
			entries = append(entries, value[start:i])
			start = i + 1
		}
	}
	entries = append(entries, value[start:])
	return entries
}

func validateGoProxyValue(value string) error {
	if value == "" {
		return nil
	}
	if hasControlOrSpace(value) {
		return fmt.Errorf("invalid --go-proxy: must not contain whitespace or control characters")
	}
	// GOPROXY entries are separated by ',' or '|'; preserve empty segments so
	// inputs like ",", "||", or trailing separators are rejected immediately.
	for _, entry := range splitGoProxyEntries(value) {
		if entry == "" {
			return fmt.Errorf("invalid --go-proxy: empty entry")
		}
		if entry == "direct" || entry == "off" {
			continue
		}
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("invalid --go-proxy: entries must be https:// URLs, 'direct', or 'off'")
		}
		if u.User != nil {
			return fmt.Errorf("invalid --go-proxy: embedded credentials are not allowed; use --go-netrc-file instead")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("invalid --go-proxy: query strings and fragments are not allowed")
		}
		if _, err := normalizeHTTPSHostPort(u.Host); err != nil {
			return fmt.Errorf("invalid --go-proxy: %w", err)
		}
	}
	return nil
}

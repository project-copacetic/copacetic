package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const publicProducts = "https://endoflife.date/api/v1/products"

type endOfLifeProvider struct {
	client http.Client
	base   string
	mirror bool

	catalog  *eolResource[map[string]*eolProduct]
	mu       sync.Mutex
	releases map[eolRoute]*eolResource[eolRelease]
}

// Products and release URLs are shared across components and images in one
// invocation. Waiters have their own budgets; don't cache interrupted work.
type eolResource[T any] struct {
	lock   chan struct{}
	loaded bool
	value  T
	err    error
}

func newEOLResource[T any]() *eolResource[T] {
	return &eolResource[T]{lock: make(chan struct{}, 1)}
}

func (r *eolResource[T]) get(ctx context.Context, fetch func() (T, error)) (T, error) {
	select {
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case r.lock <- struct{}{}:
		defer func() { <-r.lock }()
	}
	if !r.loaded {
		r.value, r.err = fetch()
		r.loaded = ctx.Err() == nil
	}
	return r.value, r.err
}

func newEndOfLife(base string) (LifecycleProvider, error) {
	if base == "" {
		base = publicProducts
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || !cleanProductsURL(u) {
		return nil, errors.New("invalid endoflife products base URL")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	p := &endOfLifeProvider{
		base: u.String(), mirror: u.String() != publicProducts,
		catalog:  newEOLResource[map[string]*eolProduct](),
		releases: make(map[eolRoute]*eolResource[eolRelease]),
	}
	p.client.Timeout = 10 * time.Second
	p.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// net/http resolves relative Location headers before calling us.
		target := req.URL
		if len(via) >= 10 || target.Scheme != u.Scheme || !strings.EqualFold(target.Host, u.Host) || !cleanProductsURL(target) ||
			(target.Path != u.Path && !strings.HasPrefix(target.Path, u.Path+"/")) {
			return errors.New("disallowed endoflife redirect")
		}
		return nil
	}
	return p, nil
}

// Reject ambiguous paths rather than relying on proxies and servers to decode
// escapes, repeated slashes, backslashes and dot segments identically.
func cleanProductsURL(u *url.URL) bool {
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() != u.Path || strings.Contains(u.Path, "//") {
		return false
	}
	return u.Path == "" || u.Path == "/" || path.Clean(u.Path) == strings.TrimSuffix(u.Path, "/")
}

type eolRelease struct {
	Name    string `json:"name"`
	IsEOL   *bool  `json:"isEol"`
	EOLFrom string `json:"eolFrom"`
}

func (p *endOfLifeProvider) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	result := LookupResult{APIVersion: APIVersion}
	for i := range batch.Components {
		c := &batch.Components[i]
		if err := ctx.Err(); err != nil {
			return result, err
		}
		f := Finding{ID: c.ID, Source: endOfLifeName, Scope: Upstream, Status: Unknown}
		var release eolRelease
		var err error
		switch c.Type {
		case OS, Runtime:
			if c.Type == OS {
				f.Scope = DistributionOwner
			}
			release, err = p.lookupRelease(ctx, c)
		case OSPackage, Library:
			release, err = p.lookupPackage(ctx, c, batch.Distribution)
		}
		if err != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.Errors = append(result.Errors, ComponentError{ID: c.ID, Source: endOfLifeName, Reason: err.Error()})
			continue
		}
		if release.IsEOL != nil {
			f.Status = Supported
			if *release.IsEOL {
				f.Status = EOL
			}
		}
		// The common validator checks dates per component and support scope.
		f.EOLDate = release.EOLFrom
		result.Findings = append(result.Findings, f)
	}
	return result, nil
}

func (p *endOfLifeProvider) lookupRelease(ctx context.Context, c *Component) (eolRelease, error) {
	for _, route := range eolRoutes(c, p.mirror) {
		p.mu.Lock()
		entry := p.releases[route]
		if entry == nil {
			entry = newEOLResource[eolRelease]()
			p.releases[route] = entry
		}
		p.mu.Unlock()
		release, err := entry.get(ctx, func() (eolRelease, error) {
			var response struct {
				Result eolRelease `json:"result"`
			}
			endpoint := p.base + "/" + route.product + "/releases/" + route.cycle
			err := providerJSON(ctx, &p.client, endpoint, nil, 1<<20, &response)
			return response.Result, err
		})
		if errors.Is(err, errProviderNotFound) {
			continue // Only a real 404 permits the canonical mirror alias.
		}
		if release.Name != "" && release.Name != route.cycle {
			return eolRelease{}, err
		}
		return release, err
	}
	return eolRelease{}, nil
}

var errProviderNotFound = errors.New("provider resource not found")

// Both providers use the caller's budget, including retries. Never include
// response bodies, redirect targets or request data in reported errors.
func providerJSON(ctx context.Context, client *http.Client, endpoint string, body []byte, limit int64, dst any) error {
	for delay := time.Second; ; delay *= 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		method := http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
		if err != nil {
			return errors.New("invalid provider request")
		}
		req.Header.Set("User-Agent", "copacetic")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return errors.New("provider request failed")
		}
		if resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
			if err != nil || int64(len(data)) > limit || json.Unmarshal(data, dst) != nil {
				return errors.New("invalid or oversized provider response")
			}
			return nil
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return errProviderNotFound
		}
		if resp.StatusCode != http.StatusTooManyRequests || delay > 8*time.Second {
			return fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

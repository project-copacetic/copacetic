package lifecycle

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const DefaultEOLAPIBaseURL = "https://endoflife.date/api/v1/products"

type endOfLifeProvider struct {
	client   http.Client
	base     string
	catalog  *eolResource[eolCatalog]
	mu       sync.Mutex
	releases map[eolRoute]*eolResource[eolRelease]
}

// Waiters can leave independently; interrupted requests are never cached.
type eolResource[T any] struct {
	lock   chan struct{}
	loaded bool
	value  T
	err    error
}

func newEOLResource[T any]() *eolResource[T] {
	return &eolResource[T]{lock: make(chan struct{}, 1)}
}

func (r *eolResource[T]) get(ctx context.Context, load func(context.Context) (T, error)) (T, error) {
	select {
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	case r.lock <- struct{}{}:
		defer func() { <-r.lock }()
	}
	if !r.loaded {
		r.value, r.err = load(ctx)
		r.loaded = ctx.Err() == nil && (r.err == nil || errors.Is(r.err, errProviderNotFound))
	}
	return r.value, r.err
}

func newEndOfLife(base string) (*endOfLifeProvider, error) {
	u, err := url.Parse(cmp.Or(base, DefaultEOLAPIBaseURL))
	if err != nil || !slices.Contains([]string{"http", "https"}, u.Scheme) || u.Hostname() == "" || !cleanProductsURL(u) {
		return nil, errors.New("invalid endoflife products base URL")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	p := &endOfLifeProvider{base: u.String(), catalog: newEOLResource[eolCatalog](), releases: make(map[eolRoute]*eolResource[eolRelease])}
	p.client.Timeout = 10 * time.Second
	p.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// A response may omit the cycle name. Only an explicit 404 fallback
		// may select another product or release path.
		target := req.URL
		if len(via) >= 10 || target.Scheme != u.Scheme || !strings.EqualFold(target.Host, u.Host) || !cleanProductsURL(target) ||
			target.Path != via[0].URL.Path {
			return errors.New("disallowed endoflife redirect")
		}
		return nil
	}
	return p, nil
}

// Only an origin and a clean, unescaped path are allowed. JoinPath cleans
// dot segments and repeated slashes while preserving a trailing slash.
func cleanProductsURL(u *url.URL) bool {
	plain := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return *u == plain && u.EscapedPath() == u.Path && (u.Path == "" || u.JoinPath().Path == u.Path)
}

// ValidateEndpoint rejects a malformed mirror before attempting a patch.
func ValidateEndpoint(base string) error {
	_, err := newEndOfLife(base)
	return err
}

type eolRelease struct {
	Name, EOLFrom string
	IsEOL         *bool
	IsMaintained  *bool
}

// CheckOS requires an explicit isEol decision for the requested release.
// Missing data and API failures never establish support or end of life.
func CheckOS(ctx context.Context, base, name, version string) (bool, error) {
	p, err := newEndOfLife(base)
	if err != nil {
		return false, err
	}
	legacy, route := productRoutes(OS, strings.ToLower(name), strings.ToLower(strings.TrimSpace(version)))
	if route.product == "" {
		return false, errors.New("unknown OS release")
	}
	r, err := p.osRelease(ctx, legacy, route)
	if err != nil {
		return false, err
	}
	if r.IsEOL == nil {
		return false, errors.New("missing OS release decision")
	}
	return *r.IsEOL, nil
}

func (p *endOfLifeProvider) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	result := LookupResult{APIVersion: APIVersion}
	var catalogErr error
	for i := range batch.Components {
		c := &batch.Components[i]
		if err := ctx.Err(); err != nil {
			return result, err
		}
		// One failed catalog fetch is enough for this batch, not for later images.
		var release eolRelease
		var err error
		if c.Type == OSPackage || c.Type == Library {
			if catalogErr == nil {
				release, catalogErr = p.lookupPackage(ctx, c, batch.Distribution)
			}
			err = catalogErr
		} else {
			release, err = p.lookupRelease(ctx, c)
		}
		if err != nil && !errors.Is(err, errProviderNotFound) {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.Errors = append(result.Errors, ComponentError{ID: c.ID, Source: endOfLifeName, Reason: err.Error()})
			continue
		}
		f := Finding{ID: c.ID, Source: endOfLifeName, Scope: Upstream, Status: Unknown}
		// The optional date (sometimes the string "null" on mirrors) must
		// not invalidate an explicit decision for the requested release.
		if release.EOLFrom != "" {
			if _, err := time.Parse(time.DateOnly, release.EOLFrom); err == nil {
				f.EOLDate = release.EOLFrom
			}
		}
		if c.Type == OS {
			f.Scope = DistributionScope
		}
		if release.IsEOL != nil {
			f.Status = Supported
			if *release.IsEOL {
				f.Status = EOL
			}
		}
		result.Findings = append(result.Findings, f)
	}
	return result, nil
}

func (p *endOfLifeProvider) lookupRelease(ctx context.Context, c *Component) (eolRelease, error) {
	for _, route := range eolRoutes(c, p.base != DefaultEOLAPIBaseURL) {
		p.mu.Lock()
		resource := p.releases[route]
		if resource == nil {
			resource = newEOLResource[eolRelease]()
			p.releases[route] = resource
		}
		p.mu.Unlock()
		r, err := resource.get(ctx, func(ctx context.Context) (eolRelease, error) {
			release, err := p.release(ctx, route)
			if err == nil && release.IsEOL == nil {
				return eolRelease{}, errors.New("missing release decision")
			}
			return release, err
		})
		if errors.Is(err, errProviderNotFound) {
			continue // Only 404 permits the canonical mirror alias.
		}
		return r, err
	}
	return eolRelease{}, nil
}

// Mirrors may only serve the legacy route. Try a distinct canonical route
// on that same mirror only after a 404, within the original lookup budget.
func (p *endOfLifeProvider) osRelease(ctx context.Context, legacy, canonical eolRoute) (eolRelease, error) {
	if canonical.product == "" {
		return p.release(ctx, legacy) // Advisory-only legacy identifiers.
	}
	if p.base != DefaultEOLAPIBaseURL && legacy != canonical {
		r, err := p.release(ctx, legacy)
		if !errors.Is(err, errProviderNotFound) {
			return r, err
		}
	}
	return p.release(ctx, canonical)
}

func (p *endOfLifeProvider) release(ctx context.Context, route eolRoute) (eolRelease, error) {
	var response struct{ Result eolRelease }
	endpoint := p.base + "/" + route.product + "/releases/" + route.cycle
	err := providerJSON(ctx, &p.client, endpoint, nil, 1<<20, &response)
	if err == nil && response.Result.Name != "" && response.Result.Name != route.cycle {
		return eolRelease{}, errors.New("mismatched release cycle")
	}
	return response.Result, err
}

// CheckEOSL warns on explicit end of maintenance as well as end of life.
func CheckEOSL(base, name, version string) (bool, string, error) {
	if name == "" || version == "" {
		return false, "", errors.New("internal error: OS type and version must be provided for EOL check")
	}
	route, canonical := productRoutes(OS, strings.ToLower(name), strings.ToLower(version))
	if !legacySegment.MatchString(route.product) || !legacySegment.MatchString(route.cycle) {
		log.Warn("Unable to determine OS product and version; skipping EOL check")
		return false, "Normalization Failed", nil
	}
	p, err := newEndOfLife(base)
	if err != nil {
		return false, "", err
	}
	// Four backoffs (15s total) plus a final request.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second+p.client.Timeout)
	defer cancel()
	r, err := p.osRelease(ctx, route, canonical)
	switch {
	case errors.Is(err, errProviderNotFound):
		log.Warnf("EOL Check: OS/Version %s/%s not found in the database (404).", route.product, route.cycle)
		return false, "Not in EOL DB", nil
	case errors.Is(err, errProviderRateLimited):
		return false, "API Rate Limited", errors.New("rate limited by EOL API, retry timeout exceeded")
	case err != nil:
		return false, "", err
	case r.IsMaintained == nil && r.IsEOL == nil:
		return false, "", errors.New("missing OS release decision")
	}
	if r.EOLFrom == "" || strings.EqualFold(r.EOLFrom, "null") {
		r.EOLFrom = "Unknown"
	}
	return (r.IsMaintained != nil && !*r.IsMaintained) || (r.IsEOL != nil && *r.IsEOL), r.EOLFrom, nil
}

type providerStatus int

func (status providerStatus) Error() string {
	return fmt.Sprintf("provider returned HTTP %d", int(status))
}

const (
	errProviderNotFound    providerStatus = http.StatusNotFound
	errProviderRateLimited providerStatus = http.StatusTooManyRequests
)

// Both providers use the caller's budget, including retries. Never include
// response bodies, redirect targets or request data in reported errors.
func providerJSON[T any](ctx context.Context, client *http.Client, endpoint string, body []byte, limit int64, dst *T) error {
	for delay := time.Second; ; delay *= 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, bytes.NewReader(body))
		if err != nil {
			return errors.New("invalid provider request")
		}
		req.Header.Set("User-Agent", "copacetic")
		if body != nil {
			req.Method = http.MethodPost
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return providerIOError(ctx, err)
		}

		err = readProviderJSON(ctx, resp, limit, dst)
		if !errors.Is(err, errProviderRateLimited) || delay > 8*time.Second {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// Preserve cancellation and client timeouts without returning a URL, a
// transport error, or the caller's potentially sensitive cancellation cause.
func providerIOError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return errors.New("provider request failed")
	}
}

func readProviderJSON[T any](ctx context.Context, resp *http.Response, limit int64, dst *T) error {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return providerStatus(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return providerIOError(ctx, err)
	}
	if int64(len(data)) > limit || json.Unmarshal(data, dst) != nil {
		return errors.New("invalid or oversized provider response")
	}
	return nil
}

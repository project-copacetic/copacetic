package langmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// DefaultMinPatchBakeAge is the minimum age a newer same-major.minor patch
// release must reach before Copa automatically advances past a healthy
// first-patched version onto it. This lets the ecosystem shake out day-0
// regressions while still moving past older un-yanked buggy hotfixes (e.g.,
// axios 1.7.4 -> 1.7.x).
const DefaultMinPatchBakeAge = 7 * 24 * time.Hour

// ReleaseStatus reports whether a candidate package version has been yanked,
// retracted, or deprecated upstream, along with a safer same-line replacement
// when one is available in registry metadata.
type ReleaseStatus struct {
	YankedOrDeprecated bool
	Reason             string
	SuggestedVersion   string
}

// RegistryChecker queries upstream package registries for yanked/retracted/deprecated
// status and same-line patch health. Base URLs, bake age, and clock can be
// overridden in tests.
type RegistryChecker struct {
	Client           *http.Client
	PyPIBaseURL      string
	NpmBaseURL       string
	NuGetBaseURL     string
	MinPatchBakeAge  time.Duration
	MaxResponseBytes int64
	Now              func() time.Time
}

// NewRegistryChecker returns a RegistryChecker with conservative timeouts and
// official public registry endpoints.
func NewRegistryChecker() *RegistryChecker {
	return &RegistryChecker{
		Client:          &http.Client{Timeout: 8 * time.Second},
		PyPIBaseURL:     "https://pypi.org",
		NpmBaseURL:      "https://registry.npmjs.org",
		NuGetBaseURL:    "https://api.nuget.org",
		MinPatchBakeAge: DefaultMinPatchBakeAge,
	}
}

func (rc *RegistryChecker) now() time.Time {
	if rc != nil && rc.Now != nil {
		return rc.Now()
	}
	return time.Now().UTC()
}

func (rc *RegistryChecker) isBaked(publishedAt time.Time) bool {
	if rc == nil || rc.MinPatchBakeAge <= 0 {
		return true
	}
	// Unknown publish timestamps must never be treated as baked.
	if publishedAt.IsZero() {
		return false
	}
	return rc.now().Sub(publishedAt) >= rc.MinPatchBakeAge
}

// CheckReleaseStatus checks whether (pkgType, name, version) is yanked,
// retracted, or deprecated. Network/registry errors are returned so callers can
// decide whether to warn and continue (offline environments) or fail.
func (rc *RegistryChecker) CheckReleaseStatus(ctx context.Context, pkgType, name, version string) (*ReleaseStatus, error) {
	if rc == nil || name == "" || version == "" {
		return &ReleaseStatus{}, nil
	}
	switch pkgType {
	case utils.PythonPackages:
		return rc.checkPyPI(ctx, name, version)
	case utils.NodePackages:
		return rc.checkNpm(ctx, name, version)
	case utils.DotNetPackages:
		return rc.checkNuGet(ctx, name, version)
	default:
		return &ReleaseStatus{}, nil
	}
}

const (
	// defaultMaxRegistryJSONBytes caps PyPI/NuGet registry metadata responses.
	defaultMaxRegistryJSONBytes int64 = 4 << 20
	// npmMaxRegistryJSONBytes caps full npm packuments (popular packages such as
	// webpack, react, and typescript routinely exceed 4–16 MiB and include
	// per-version publish timestamps needed for bake-age selection).
	npmMaxRegistryJSONBytes int64 = 32 << 20
)

type countingLimitedReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (lr *countingLimitedReader) Read(p []byte) (int, error) {
	if lr.remaining <= 0 {
		var probe [1]byte
		n, err := lr.r.Read(probe[:])
		if n > 0 {
			lr.exceeded = true
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > lr.remaining {
		p = p[:lr.remaining]
	}
	n, err := lr.r.Read(p)
	lr.remaining -= int64(n)
	return n, err
}

func (rc *RegistryChecker) fetchJSON(ctx context.Context, rawURL string, out any) error {
	return rc.fetchJSONWithLimit(ctx, rawURL, defaultMaxRegistryJSONBytes, out)
}

func (rc *RegistryChecker) fetchJSONWithLimit(ctx context.Context, rawURL string, maxBytes int64, out any) error {
	if rc.MaxResponseBytes > 0 {
		maxBytes = rc.MaxResponseBytes
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	client := rc.Client
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry returned HTTP %d for %s", resp.StatusCode, rawURL)
	}
	lr := &countingLimitedReader{r: resp.Body, remaining: maxBytes}
	if err := json.NewDecoder(lr).Decode(out); err != nil {
		if lr.exceeded {
			return fmt.Errorf("registry response for %s exceeded %d byte limit", rawURL, maxBytes)
		}
		return err
	}
	// Check if unread trailing payload exceeds the limit (e.g., whitespace/trailing data).
	if lr.remaining == 0 {
		var probe [1]byte
		if n, _ := resp.Body.Read(probe[:]); n > 0 {
			return fmt.Errorf("registry response for %s exceeded %d byte limit", rawURL, maxBytes)
		}
	}
	return nil
}

func (rc *RegistryChecker) checkPyPI(ctx context.Context, name, version string) (*ReleaseStatus, error) {
	u := fmt.Sprintf("%s/pypi/%s/json", strings.TrimRight(rc.PyPIBaseURL, "/"), url.PathEscape(name))
	var payload struct {
		Releases map[string][]struct {
			Yanked            bool   `json:"yanked"`
			YankedReason      string `json:"yanked_reason"`
			UploadTimeISO8601 string `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	if err := rc.fetchJSON(ctx, u, &payload); err != nil {
		return nil, err
	}
	files, ok := payload.Releases[version]
	if !ok || len(files) == 0 {
		return &ReleaseStatus{}, nil
	}
	allYanked := true
	var reason string
	for _, f := range files {
		if !f.Yanked {
			allYanked = false
			break
		}
		if reason == "" && f.YankedReason != "" {
			reason = f.YankedReason
		}
	}

	isHealthy := func(cand string) bool {
		cFiles := payload.Releases[cand]
		if len(cFiles) == 0 {
			return false
		}
		for _, f := range cFiles {
			if !f.Yanked {
				return true
			}
		}
		return false
	}
	publishedAt := func(cand string) time.Time {
		var earliest time.Time
		for _, f := range payload.Releases[cand] {
			if f.Yanked || f.UploadTimeISO8601 == "" {
				continue
			}
			ts, err := time.Parse(time.RFC3339Nano, f.UploadTimeISO8601)
			if err != nil {
				continue
			}
			if earliest.IsZero() || ts.Before(earliest) {
				earliest = ts
			}
		}
		return earliest
	}

	if allYanked {
		if reason == "" {
			reason = "release was yanked on PyPI"
		}
		// Prefer the latest baked healthy patch on the same major.minor line;
		// if none is baked yet, fall back to the lowest healthy same-line patch
		// so we still escape the yanked release.
		suggested := findLatestBakedHealthyPatch(rc, version, isHealthy, publishedAt, payload.Releases, isValidPythonVersion, isLessThanPythonVersion)
		if suggested == "" {
			suggested = findNextHealthyPatch(version, isHealthy, payload.Releases, isValidPythonVersion, isLessThanPythonVersion)
		}
		return &ReleaseStatus{
			YankedOrDeprecated: true,
			Reason:             reason,
			SuggestedVersion:   suggested,
		}, nil
	}

	// Even when the first-patched version is not yanked, prefer the latest baked
	// non-yanked patch on the same major.minor line so we skip un-yanked buggy
	// hotfixes once follow-up bugfix patches have settled.
	if baked := findLatestBakedHealthyPatch(rc, version, isHealthy, publishedAt, payload.Releases, isValidPythonVersion, isLessThanPythonVersion); baked != "" {
		return &ReleaseStatus{
			SuggestedVersion: baked,
		}, nil
	}
	return &ReleaseStatus{}, nil
}

func (rc *RegistryChecker) checkNpm(ctx context.Context, name, version string) (*ReleaseStatus, error) {
	encoded := url.PathEscape(name)
	u := fmt.Sprintf("%s/%s", strings.TrimRight(rc.NpmBaseURL, "/"), encoded)
	var payload struct {
		Versions map[string]struct {
			Deprecated any `json:"deprecated"`
		} `json:"versions"`
		Time map[string]string `json:"time"`
	}
	if err := rc.fetchJSONWithLimit(ctx, u, npmMaxRegistryJSONBytes, &payload); err != nil {
		return nil, err
	}
	vInfo, ok := payload.Versions[version]
	if !ok {
		return &ReleaseStatus{}, nil
	}
	isHealthy := func(cand string) bool {
		_, dep := npmDeprecatedReason(payload.Versions[cand].Deprecated)
		return !dep
	}
	publishedAt := func(cand string) time.Time {
		raw := payload.Time[cand]
		if raw == "" {
			return time.Time{}
		}
		ts, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}
		}
		return ts
	}

	reason, isDep := npmDeprecatedReason(vInfo.Deprecated)
	if isDep {
		suggested := findLatestBakedHealthyPatch(rc, version, isHealthy, publishedAt, payload.Versions, isValidNodeVersion, isLessThanNodeVersion)
		if suggested == "" {
			suggested = findNextHealthyPatch(version, isHealthy, payload.Versions, isValidNodeVersion, isLessThanNodeVersion)
		}
		return &ReleaseStatus{
			YankedOrDeprecated: true,
			Reason:             reason,
			SuggestedVersion:   suggested,
		}, nil
	}

	if baked := findLatestBakedHealthyPatch(rc, version, isHealthy, publishedAt, payload.Versions, isValidNodeVersion, isLessThanNodeVersion); baked != "" {
		return &ReleaseStatus{
			SuggestedVersion: baked,
		}, nil
	}
	return &ReleaseStatus{}, nil
}

func npmDeprecatedReason(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		if strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val), true
		}
	case bool:
		if val {
			return "version is deprecated on npm", true
		}
	}
	return "", false
}

func (rc *RegistryChecker) checkNuGet(ctx context.Context, name, version string) (*ReleaseStatus, error) {
	u := fmt.Sprintf("%s/v3/registration5-gz-semver2/%s/%s.json",
		strings.TrimRight(rc.NuGetBaseURL, "/"),
		url.PathEscape(strings.ToLower(name)),
		url.PathEscape(strings.ToLower(version)),
	)
	var payload struct {
		Listed      *bool `json:"listed"`
		Deprecation *struct {
			Reasons []string `json:"reasons"`
			Message string   `json:"message"`
		} `json:"deprecation"`
	}
	if err := rc.fetchJSON(ctx, u, &payload); err != nil {
		return nil, err
	}
	if payload.Listed != nil && !*payload.Listed {
		return &ReleaseStatus{
			YankedOrDeprecated: true,
			Reason:             "package version is unlisted on NuGet",
		}, nil
	}
	if payload.Deprecation != nil {
		msg := payload.Deprecation.Message
		if msg == "" && len(payload.Deprecation.Reasons) > 0 {
			msg = strings.Join(payload.Deprecation.Reasons, ", ")
		}
		if msg == "" {
			msg = "package version is deprecated on NuGet"
		}
		return &ReleaseStatus{
			YankedOrDeprecated: true,
			Reason:             msg,
		}, nil
	}
	return &ReleaseStatus{}, nil
}

func isSameMajorMinorPatchCandidate(current, cand string) bool {
	if cand == current {
		return false
	}
	curTrim := strings.TrimPrefix(current, "v")
	curParts := strings.Split(curTrim, ".")
	if len(curParts) < 2 {
		return false
	}
	// Avoid advancing 0.0.z releases automatically: in 0.0.z, every patch increment
	// can carry breaking changes.
	if curParts[0] == "0" && curParts[1] == "0" {
		return false
	}
	curMajorMinor := curParts[0] + "." + curParts[1] + "."
	if !strings.HasPrefix(strings.TrimPrefix(cand, "v"), curMajorMinor) {
		return false
	}
	// Skip prereleases when picking a healthy replacement.
	if strings.ContainsAny(cand, "-+") || strings.Contains(cand, "a") || strings.Contains(cand, "b") || strings.Contains(cand, "rc") || strings.Contains(cand, "dev") {
		return false
	}
	return true
}

func findLatestBakedHealthyPatch[V any](
	rc *RegistryChecker,
	current string,
	isHealthy func(string) bool,
	publishedAt func(string) time.Time,
	allVersions map[string]V,
	isValid func(string) bool,
	isLess func(string, string) bool,
) string {
	var best string
	for cand := range allVersions {
		if !isSameMajorMinorPatchCandidate(current, cand) {
			continue
		}
		if !isValid(cand) || !isLess(current, cand) || !isHealthy(cand) {
			continue
		}
		if !rc.isBaked(publishedAt(cand)) {
			continue
		}
		if best == "" || isLess(best, cand) {
			best = cand
		}
	}
	return best
}

func findNextHealthyPatch[V any](
	current string,
	isHealthy func(string) bool,
	allVersions map[string]V,
	isValid func(string) bool,
	isLess func(string, string) bool,
) string {
	var best string
	for cand := range allVersions {
		if !isSameMajorMinorPatchCandidate(current, cand) {
			continue
		}
		if !isValid(cand) || !isLess(current, cand) || !isHealthy(cand) {
			continue
		}
		if best == "" || isLess(cand, best) {
			best = cand
		}
	}
	return best
}

// DefaultMetadataCheckBudget caps the total time spent across all optional
// upstream release-health lookups in a single ResolveHealthyTargetVersions call
// so unreachable public registries in air-gapped or private-mirror environments
// never exhaust the overall patch timeout.
const DefaultMetadataCheckBudget = 15 * time.Second

// ResolveHealthyTargetVersions checks each planned update against upstream
// registry metadata (PyPI yanked, npm deprecated, NuGet unlisted/deprecated)
// and same-major.minor patch maturity. It advances u.FixedVersion when:
//   - the target is yanked/deprecated and a healthier same-line patch exists, or
//   - a newer, baked (age >= MinPatchBakeAge), non-yanked patch exists on the
//     same major.minor line (skipping un-yanked buggy hotfixes like axios 1.7.4).
//
// Registry/network errors are logged at debug level and do not fail offline builds.
func ResolveHealthyTargetVersions(
	ctx context.Context,
	pkgType string,
	updates unversioned.LangUpdatePackages,
	checker *RegistryChecker,
) []string {
	if checker == nil || len(updates) == 0 {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, DefaultMetadataCheckBudget)
	defer cancel()

	type cacheKey struct{ name, ver string }
	cache := make(map[cacheKey]*ReleaseStatus)
	var notes []string

	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}
		k := cacheKey{u.Name, u.FixedVersion}
		status, cached := cache[k]
		if !cached {
			if checkCtx.Err() != nil {
				log.Debugf("Skipping remaining release-health checks for %s: metadata check budget elapsed", pkgType)
				break
			}
			var err error
			status, err = checker.CheckReleaseStatus(checkCtx, pkgType, u.Name, u.FixedVersion)
			if err != nil {
				log.Debugf("Skipping release-health check for %s@%s (%s): %v", u.Name, u.FixedVersion, pkgType, err)
				cache[k] = nil
				continue
			}
			cache[k] = status
		}
		if status == nil {
			continue
		}
		if status.YankedOrDeprecated {
			if status.SuggestedVersion != "" {
				note := fmt.Sprintf("target %s@%s is yanked/deprecated (%s); advancing to same-line patch %s",
					u.Name, u.FixedVersion, status.Reason, status.SuggestedVersion)
				log.Warn(note)
				notes = append(notes, note)
				u.FixedVersion = status.SuggestedVersion
			} else {
				note := fmt.Sprintf("target %s@%s is yanked/deprecated (%s) with no newer same-line patch available",
					u.Name, u.FixedVersion, status.Reason)
				log.Warn(note)
				notes = append(notes, note)
			}
			continue
		}
		if status.SuggestedVersion != "" && status.SuggestedVersion != u.FixedVersion {
			note := fmt.Sprintf("advancing %s@%s to latest baked same-line patch %s",
				u.Name, u.FixedVersion, status.SuggestedVersion)
			log.Infof("%s", note)
			notes = append(notes, note)
			u.FixedVersion = status.SuggestedVersion
		}
	}
	return notes
}

package langmgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
)

// ConstraintViolation describes a peer/dependent version constraint declared by
// another installed package that would be violated by a planned update.
type ConstraintViolation struct {
	Dependent  string
	Dependency string
	Constraint string
	Target     string
}

func (v ConstraintViolation) String() string {
	return fmt.Sprintf("%s requires %s %s (planned %s)", v.Dependent, v.Dependency, v.Constraint, v.Target)
}

// FormatConstraintViolations formats constraint violations into an actionable error,
// or returns nil when there are no violations.
func FormatConstraintViolations(ecosystem string, violations []ConstraintViolation) error {
	if len(violations) == 0 {
		return nil
	}
	parts := make([]string, len(violations))
	for i, v := range violations {
		parts[i] = v.String()
	}
	return fmt.Errorf("%s peer/dependent version constraint violation(s): %s", ecosystem, strings.Join(parts, "; "))
}

var pep508ReqRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:\(([^)]*)\)|([^;]*))`)

// CheckPythonRequiresDistConstraints parses Requires-Dist lines from installed
// dist-info METADATA maps (dependentPkg -> []requiresDistLines) and checks
// whether any planned update violates an unconditional constraint declared by
// another installed package. Conditional extra/marker requirements (containing
// ";") are skipped to avoid false positives on optional extras.
func CheckPythonRequiresDistConstraints(
	installedRequires map[string][]string,
	plannedTargets map[string]string,
) []ConstraintViolation {
	normPlanned := make(map[string]string, len(plannedTargets))
	for name, ver := range plannedTargets {
		if ver != "" {
			normPlanned[normalizePythonPackageName(name)] = ver
		}
	}
	if len(normPlanned) == 0 {
		return nil
	}

	var violations []ConstraintViolation
	for dependent, reqLines := range installedRequires {
		for _, raw := range reqLines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.Contains(line, ";") {
				// Skip environment-marker / extra-only requirements.
				continue
			}
			m := pep508ReqRe.FindStringSubmatch(line)
			if len(m) < 4 {
				continue
			}
			depName := normalizePythonPackageName(m[1])
			specStr := strings.TrimSpace(m[2])
			if specStr == "" {
				specStr = strings.TrimSpace(m[3])
			}
			if specStr == "" {
				continue
			}
			targetVer, ok := normPlanned[depName]
			if !ok {
				continue
			}
			if !pythonVersionSatisfiesSpec(targetVer, specStr) {
				violations = append(violations, ConstraintViolation{
					Dependent:  dependent,
					Dependency: depName,
					Constraint: specStr,
					Target:     targetVer,
				})
			}
		}
	}
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Dependent != violations[j].Dependent {
			return violations[i].Dependent < violations[j].Dependent
		}
		return violations[i].Dependency < violations[j].Dependency
	})
	return violations
}

// pythonVersionSatisfiesSpec evaluates comma-separated PEP 440 version
// specifiers (>=, <=, >, <, ==, !=, ~=) against targetVer using the package's
// Python version comparator. Unknown/unparseable clauses are treated as
// satisfied (fail-safe against exotic PEP 440 syntax).
func pythonVersionSatisfiesSpec(targetVer, specStr string) bool {
	if !isValidPythonVersion(targetVer) {
		return true
	}
	for _, clause := range strings.Split(specStr, ",") {
		c := strings.TrimSpace(clause)
		if c == "" {
			continue
		}
		switch {
		case strings.HasPrefix(c, ">="):
			bound := strings.TrimSpace(c[2:])
			if isValidPythonVersion(bound) && isLessThanPythonVersion(targetVer, bound) {
				return false
			}
		case strings.HasPrefix(c, "<="):
			bound := strings.TrimSpace(c[2:])
			if isValidPythonVersion(bound) && isLessThanPythonVersion(bound, targetVer) {
				return false
			}
		case strings.HasPrefix(c, "=="):
			bound := strings.TrimSpace(c[2:])
			if strings.HasSuffix(bound, ".*") {
				prefix := strings.TrimSuffix(bound, ".*")
				if targetVer != prefix && !strings.HasPrefix(targetVer, prefix+".") {
					return false
				}
			} else if isValidPythonVersion(bound) && (isLessThanPythonVersion(targetVer, bound) || isLessThanPythonVersion(bound, targetVer)) {
				return false
			}
		case strings.HasPrefix(c, "!="):
			bound := strings.TrimSpace(c[2:])
			if strings.HasSuffix(bound, ".*") {
				prefix := strings.TrimSuffix(bound, ".*")
				if targetVer == prefix || strings.HasPrefix(targetVer, prefix+".") {
					return false
				}
			} else if isValidPythonVersion(bound) && !isLessThanPythonVersion(targetVer, bound) && !isLessThanPythonVersion(bound, targetVer) {
				return false
			}
		case strings.HasPrefix(c, ">"):
			bound := strings.TrimSpace(c[1:])
			if isValidPythonVersion(bound) && !isLessThanPythonVersion(bound, targetVer) {
				return false
			}
		case strings.HasPrefix(c, "<"):
			bound := strings.TrimSpace(c[1:])
			if isValidPythonVersion(bound) && !isLessThanPythonVersion(targetVer, bound) {
				return false
			}
		case strings.HasPrefix(c, "~="):
			bound := strings.TrimSpace(c[2:])
			if isValidPythonVersion(bound) {
				if isLessThanPythonVersion(targetVer, bound) {
					return false
				}
				// Compatible release ~=X.Y.Z means >=X.Y.Z, ==X.Y.*
				parts := strings.Split(bound, ".")
				if len(parts) >= 2 {
					prefix := strings.Join(parts[:len(parts)-1], ".")
					if targetVer != prefix && !strings.HasPrefix(targetVer, prefix+".") {
						return false
					}
				}
			}
		}
	}
	return true
}

// NodePackageManifest is the subset of package.json needed to verify declared
// dependencies and peerDependencies against planned Node.js updates.
type NodePackageManifest struct {
	Name             string            `json:"name"`
	Dependencies     map[string]string `json:"dependencies"`
	PeerDependencies map[string]string `json:"peerDependencies"`
}

// CheckNodeDependencyConstraints checks whether any planned Node.js update
// violates dependencies or peerDependencies semver ranges declared in installed
// package.json manifests.
func CheckNodeDependencyConstraints(
	manifests []NodePackageManifest,
	plannedTargets map[string]string,
) []ConstraintViolation {
	if len(plannedTargets) == 0 {
		return nil
	}
	var violations []ConstraintViolation
	checkMap := func(dependent string, deps map[string]string) {
		for depName, rangeStr := range deps {
			targetVer, ok := plannedTargets[depName]
			if !ok || targetVer == "" {
				continue
			}
			v, err := semver.NewVersion(targetVer)
			if err != nil {
				continue
			}
			c, err := semver.NewConstraint(rangeStr)
			if err != nil {
				continue
			}
			if !c.Check(v) {
				violations = append(violations, ConstraintViolation{
					Dependent:  dependent,
					Dependency: depName,
					Constraint: rangeStr,
					Target:     targetVer,
				})
			}
		}
	}
	for i := range manifests {
		m := &manifests[i]
		dep := m.Name
		if dep == "" {
			dep = "<app>"
		}
		checkMap(dep, m.Dependencies)
		checkMap(dep, m.PeerDependencies)
	}
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Dependent != violations[j].Dependent {
			return violations[i].Dependent < violations[j].Dependent
		}
		return violations[i].Dependency < violations[j].Dependency
	})
	return violations
}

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
	Client          *http.Client
	PyPIBaseURL     string
	NpmBaseURL      string
	NuGetBaseURL    string
	MinPatchBakeAge time.Duration
	Now             func() time.Time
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

func (rc *RegistryChecker) fetchJSON(ctx context.Context, rawURL string, out any) error {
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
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
	if err := rc.fetchJSON(ctx, u, &payload); err != nil {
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
			var err error
			status, err = checker.CheckReleaseStatus(ctx, pkgType, u.Name, u.FixedVersion)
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

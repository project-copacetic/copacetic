package patch

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// BehaviorWarning surfaces evidence-backed behavioral change risks for a
// planned package transition in --dry-run plans and logs. Warnings are
// strictly informational by default and never auto-apply compatibility flags.
type BehaviorWarning struct {
	Evidence          string `json:"evidence"` // "documented_library_change" or "cwe_class_hint"
	BoundaryVersion   string `json:"boundaryVersion,omitempty"`
	CWE               string `json:"cwe,omitempty"`
	Summary           string `json:"summary"`
	RolloutHint       string `json:"rolloutHint,omitempty"`
	UpstreamReference string `json:"upstreamReference,omitempty"`
}

type curatedBehaviorNote struct {
	pkgType           string
	pkgName           string
	boundaryVersion   string // crossing installed < boundary <= target triggers warning
	summary           string
	rolloutHint       string
	upstreamReference string
}

// curatedBehaviorNotes holds reviewed upstream behavioral changes shipped in
// patch or minor security releases. Matching checks the full version transition
// (installed < boundary <= target), so jumping 1.26.16 -> 1.26.19 flags 1.26.17
// even when another CVE prompted the upgrade.
var curatedBehaviorNotes = []curatedBehaviorNote{
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "urllib3",
		boundaryVersion:   "1.26.17",
		summary:           "Cross-origin redirects now strip the Cookie header by default (CVE-2023-43804).",
		rolloutHint:       "Watch 401/403 authentication failures on routes that follow cross-host HTTP redirects.",
		upstreamReference: "https://github.com/advisories/GHSA-v845-jxx5-vc9f",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "urllib3",
		boundaryVersion:   "1.26.18",
		summary:           "HTTP 303 redirects now strip request body and Content-* headers (CVE-2023-45803).",
		rolloutHint:       "Watch 400/422 errors on POST/PUT workflows that receive 303 redirects.",
		upstreamReference: "https://github.com/advisories/GHSA-g4mx-q9vg-27p4",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "urllib3",
		boundaryVersion:   "2.0.6",
		summary:           "Cross-origin redirects now strip the Cookie header by default (CVE-2023-43804).",
		rolloutHint:       "Watch 401/403 authentication failures on routes that follow cross-host HTTP redirects.",
		upstreamReference: "https://github.com/advisories/GHSA-v845-jxx5-vc9f",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "urllib3",
		boundaryVersion:   "2.0.7",
		summary:           "HTTP 303 redirects now strip request body and Content-* headers (CVE-2023-45803).",
		rolloutHint:       "Watch 400/422 errors on POST/PUT workflows that receive 303 redirects.",
		upstreamReference: "https://github.com/advisories/GHSA-g4mx-q9vg-27p4",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "requests",
		boundaryVersion:   "2.32.0",
		summary:           "Session.verify=False no longer persists across custom HTTPAdapter setups and URL/cert validation tightened (CVE-2024-35195).",
		rolloutHint:       "Watch TLS handshake and custom adapter errors on outbound HTTPS calls.",
		upstreamReference: "https://github.com/advisories/GHSA-9wx4-h78v-vm56",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "pyyaml",
		boundaryVersion:   "5.4",
		summary:           "yaml.load() requires an explicit Loader argument; FullLoader restricts arbitrary object construction.",
		rolloutHint:       "Watch startup/config-parsing TypeError or ConstructorError exceptions.",
		upstreamReference: "https://github.com/advisories/GHSA-8q59-q68h-6hv4",
	},
	{
		pkgType:           utils.PythonPackages,
		pkgName:           "python-multipart",
		boundaryVersion:   "0.0.13",
		summary:           "Top-level `multipart` import path was deprecated/removed in favor of `python_multipart`.",
		rolloutHint:       "Watch ImportError / ModuleNotFoundError during application startup.",
		upstreamReference: "https://github.com/Kludex/python-multipart/releases/tag/0.0.13",
	},
	{
		pkgType:           utils.DotNetPackages,
		pkgName:           "System.IdentityModel.Tokens.Jwt",
		boundaryVersion:   "7.1.2",
		summary:           "Stricter JWT/JWE token length and nesting limits enforced during token validation (CVE-2024-21319).",
		rolloutHint:       "Watch IDX10500/SecurityTokenException auth failures on large or nested JWT/JWE tokens.",
		upstreamReference: "https://github.com/advisories/GHSA-59j7-ghrg-fj52",
	},
}

type cweBehaviorHint struct {
	summary     string
	rolloutHint string
}

var cweClassHints = map[string]cweBehaviorHint{
	"CWE-400": {
		summary:     "Security fix may enforce tighter input size, nesting, or resource limits.",
		rolloutHint: "Watch 413/400 rejections or limit-exceeded errors on large payloads.",
	},
	"CWE-770": {
		summary:     "Security fix may cap resource/allocation limits more strictly.",
		rolloutHint: "Watch 413/400 rejections or limit-exceeded errors on large payloads.",
	},
	"CWE-444": {
		summary:     "Security fix tightens HTTP request/header parsing (HTTP request smuggling).",
		rolloutHint: "Watch 400 Bad Request errors from legacy or non-RFC-compliant HTTP clients.",
	},
	"CWE-601": {
		summary:     "Security fix restricts redirect handling or strips sensitive headers across redirects.",
		rolloutHint: "Watch 401/403/redirect errors on SSO or cross-host redirect flows.",
	},
	"CWE-200": {
		summary:     "Security fix may strip sensitive headers, cookies, or error details previously exposed.",
		rolloutHint: "Watch 401/403 auth or downstream integration errors after redirects/forwards.",
	},
	"CWE-611": {
		summary:     "Security fix disables XML external entities (XXE) or DTD processing by default.",
		rolloutHint: "Watch XML parsing errors if legitimate inputs rely on DTDs or external entities.",
	},
	"CWE-347": {
		summary:     "Security fix tightens cryptographic/JWT signature verification.",
		rolloutHint: "Watch 401/403 token verification failures from legacy issuers.",
	},
	"CWE-20": {
		summary:     "Security fix enforces stricter input validation.",
		rolloutHint: "Watch 400/422 validation errors on edge-case or malformed inputs.",
	},
}

// EvaluateBehaviorWarnings inspects a planned version transition
// (installed -> target) and its advisory CWEs, returning:
//  1. Curated version-boundary warnings when installed < boundary <= target.
//  2. CWE-class behavioral hints when no curated note matched (so operators
//     still know what class of runtime behavior may tighten).
func EvaluateBehaviorWarnings(pkgType, pkgName, installed, target string, cweIDs []string) []BehaviorWarning {
	if target == "" || installed == "" || installed == target {
		return nil
	}
	var warnings []BehaviorWarning

	normName := normalizePolicyPackageName(pkgType, pkgName)
	for _, note := range curatedBehaviorNotes {
		if note.pkgType != pkgType {
			continue
		}
		if normalizePolicyPackageName(pkgType, note.pkgName) != normName {
			continue
		}
		if crossesVersionBoundary(installed, target, note.boundaryVersion) {
			warnings = append(warnings, BehaviorWarning{
				Evidence:          "documented_library_change",
				BoundaryVersion:   note.boundaryVersion,
				Summary:           note.summary,
				RolloutHint:       note.rolloutHint,
				UpstreamReference: note.upstreamReference,
			})
		}
	}

	if len(warnings) > 0 {
		return warnings
	}

	// Fallback: deduplicated CWE-class behavioral hints.
	seenCWE := make(map[string]bool)
	sortedCWEs := make([]string, 0, len(cweIDs))
	for _, raw := range cweIDs {
		c := strings.ToUpper(strings.TrimSpace(raw))
		if c != "" && !seenCWE[c] {
			seenCWE[c] = true
			sortedCWEs = append(sortedCWEs, c)
		}
	}
	sort.Strings(sortedCWEs)
	for _, cwe := range sortedCWEs {
		if hint, ok := cweClassHints[cwe]; ok {
			warnings = append(warnings, BehaviorWarning{
				Evidence:    "cwe_class_hint",
				CWE:         cwe,
				Summary:     fmt.Sprintf("%s: %s", cwe, hint.summary),
				RolloutHint: hint.rolloutHint,
			})
		}
	}
	return warnings
}

// crossesVersionBoundary returns true when installed < boundary <= target on
// the same major version line (so e.g. 1.26.16 -> 1.26.19 crosses 1.26.17 but
// does not spuriously match 2.0.6).
func crossesVersionBoundary(installed, target, boundary string) bool {
	iv, err := semver.NewVersion(strings.TrimPrefix(installed, "v"))
	if err != nil {
		return false
	}
	tv, err := semver.NewVersion(strings.TrimPrefix(target, "v"))
	if err != nil {
		return false
	}
	bv, err := semver.NewVersion(strings.TrimPrefix(boundary, "v"))
	if err != nil {
		return false
	}
	if iv.Major() != bv.Major() && tv.Major() != bv.Major() {
		return false
	}
	return iv.LessThan(bv) && !tv.LessThan(bv)
}

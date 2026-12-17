package patch

import (
	"fmt"
	"sort"
	"strings"
)

// BehaviorWarning surfaces evidence-backed behavioral change context for a
// planned package transition derived purely from scanner advisory metadata
// (advisory titles/URLs and standard CWE classes) — with no hardcoded
// per-package lists.
type BehaviorWarning struct {
	Evidence          string `json:"evidence"` // "advisory_summary" or "cwe_class_hint"
	AdvisoryID        string `json:"advisoryId,omitempty"`
	CWE               string `json:"cwe,omitempty"`
	Summary           string `json:"summary"`
	RolloutHint       string `json:"rolloutHint,omitempty"`
	UpstreamReference string `json:"upstreamReference,omitempty"`
}

// AdvisoryContext carries scanner-provided metadata for a single advisory row.
type AdvisoryContext struct {
	ID         string
	Title      string
	PrimaryURL string
	CweIDs     []string
}

type cweBehaviorHint struct {
	summary     string
	rolloutHint string
}

// Standard CWE categories whose security fixes commonly tighten runtime
// behavior (applicable to arbitrary packages across all ecosystems).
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

// EvaluateBehaviorWarnings derives behavioral-change warnings for an arbitrary
// package transition (installed -> target) solely from its scanner advisories
// (Title/PrimaryURL and CWE IDs).
func EvaluateBehaviorWarnings(installed, target string, advisories []AdvisoryContext) []BehaviorWarning {
	if target == "" || installed == "" || installed == target || len(advisories) == 0 {
		return nil
	}

	var warnings []BehaviorWarning
	type titleKey struct {
		advisoryID string
		title      string
	}
	seenTitle := make(map[titleKey]bool)

	// Sort advisories deterministically by ID.
	sortedAdv := make([]AdvisoryContext, len(advisories))
	copy(sortedAdv, advisories)
	sort.Slice(sortedAdv, func(i, j int) bool {
		return sortedAdv[i].ID < sortedAdv[j].ID
	})

	type cweKey struct{ id, cwe, anonymousURL string }
	references := make(map[cweKey]string)
	for _, adv := range sortedAdv {
		title := strings.TrimSpace(adv.Title)
		if title != "" {
			tk := titleKey{advisoryID: strings.TrimSpace(adv.ID), title: title}
			if !seenTitle[tk] {
				seenTitle[tk] = true
				// Attach the first matching CWE's rollout hint if this advisory carries one.
				var rolloutHint string
				for _, rawCWE := range adv.CweIDs {
					if hint, ok := cweClassHints[strings.ToUpper(strings.TrimSpace(rawCWE))]; ok {
						rolloutHint = hint.rolloutHint
						break
					}
				}
				warnings = append(warnings, BehaviorWarning{
					Evidence:          "advisory_summary",
					AdvisoryID:        adv.ID,
					Summary:           title,
					RolloutHint:       rolloutHint,
					UpstreamReference: strings.TrimSpace(adv.PrimaryURL),
				})
			}
			continue
		}
		// A CWE can describe several distinct advisories. Keep their links
		// separate and prefer a supplied URL over an empty duplicate.
		id, ref := strings.TrimSpace(adv.ID), strings.TrimSpace(adv.PrimaryURL)
		for _, rawCWE := range adv.CweIDs {
			key := cweKey{id: id, cwe: strings.ToUpper(strings.TrimSpace(rawCWE))}
			if _, ok := cweClassHints[key.cwe]; !ok {
				continue
			}
			if id == "" {
				key.anonymousURL = ref
			}
			if previous := references[key]; previous == "" || (ref != "" && ref < previous) {
				references[key] = ref
			}
		}
	}
	var fallback []BehaviorWarning
	for key, ref := range references {
		hint := cweClassHints[key.cwe]
		fallback = append(fallback, BehaviorWarning{
			Evidence:          "cwe_class_hint",
			AdvisoryID:        key.id,
			CWE:               key.cwe,
			Summary:           fmt.Sprintf("%s: %s", key.cwe, hint.summary),
			RolloutHint:       hint.rolloutHint,
			UpstreamReference: ref,
		})
	}
	sort.Slice(fallback, func(i, j int) bool {
		a, b := &fallback[i], &fallback[j]
		if a.AdvisoryID != b.AdvisoryID {
			return a.AdvisoryID < b.AdvisoryID
		}
		if a.CWE != b.CWE {
			return a.CWE < b.CWE
		}
		return a.UpstreamReference < b.UpstreamReference
	})
	return append(warnings, fallback...)
}

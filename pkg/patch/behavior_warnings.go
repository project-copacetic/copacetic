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

	type titleKey struct{ id, title string }
	type titleMetadata struct{ ref, cwe string }
	titles := make(map[titleKey]titleMetadata)
	type cweKey struct{ id, cwe, anonymousURL string }
	references := make(map[cweKey]string)
	for _, adv := range advisories {
		id, ref := strings.TrimSpace(adv.ID), strings.TrimSpace(adv.PrimaryURL)
		if title := strings.TrimSpace(adv.Title); title != "" {
			// Duplicate rows may supply the URL and the rollout hint separately.
			key := titleKey{id, title}
			meta := titles[key]
			meta.ref = mergeWarningField(meta.ref, ref)
			for _, rawCWE := range adv.CweIDs {
				cwe := strings.ToUpper(strings.TrimSpace(rawCWE))
				if _, ok := cweClassHints[cwe]; ok {
					meta.cwe = mergeWarningField(meta.cwe, cwe)
					break // Preserve the first matching CWE within each row.
				}
			}
			titles[key] = meta
			continue
		}
		// A CWE can describe several distinct advisories. Keep their links separate.
		for _, rawCWE := range adv.CweIDs {
			key := cweKey{id: id, cwe: strings.ToUpper(strings.TrimSpace(rawCWE))}
			if _, ok := cweClassHints[key.cwe]; !ok {
				continue
			}
			if id == "" {
				key.anonymousURL = ref
			}
			references[key] = mergeWarningField(references[key], ref)
		}
	}
	var warnings []BehaviorWarning
	for key, meta := range titles {
		warnings = append(warnings, BehaviorWarning{
			Evidence:          "advisory_summary",
			AdvisoryID:        key.id,
			Summary:           key.title,
			RolloutHint:       cweClassHints[meta.cwe].rolloutHint,
			UpstreamReference: meta.ref,
		})
	}
	for key, ref := range references {
		hint := cweClassHints[key.cwe]
		warnings = append(warnings, BehaviorWarning{
			Evidence:          "cwe_class_hint",
			AdvisoryID:        key.id,
			CWE:               key.cwe,
			Summary:           fmt.Sprintf("%s: %s", key.cwe, hint.summary),
			RolloutHint:       hint.rolloutHint,
			UpstreamReference: ref,
		})
	}
	// Keep titled summaries first, then order each group independently of input order.
	sort.Slice(warnings, func(i, j int) bool {
		a, b := &warnings[i], &warnings[j]
		if a.Evidence != b.Evidence {
			return a.Evidence < b.Evidence
		}
		if a.AdvisoryID != b.AdvisoryID {
			return a.AdvisoryID < b.AdvisoryID
		}
		if a.CWE != b.CWE {
			return a.CWE < b.CWE
		}
		if a.Summary != b.Summary {
			return a.Summary < b.Summary
		}
		return a.UpstreamReference < b.UpstreamReference
	})
	return warnings
}

// Prefer a supplied value and use a stable tie-break for conflicting duplicates.
func mergeWarningField(current, incoming string) string {
	if current == "" || (incoming != "" && incoming < current) {
		return incoming
	}
	return current
}

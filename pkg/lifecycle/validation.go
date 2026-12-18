package lifecycle

import (
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"
)

func unknownAnswer(reason string) *LookupResult {
	return &LookupResult{
		Findings: []Finding{{Status: Unknown, Scope: Upstream, Reason: reason}},
		Errors:   []ComponentError{{Reason: reason}},
	}
}

// validateAnswers returns an answer for each requested ID. Source and local IDs
// are assigned when expanding the answers back to the original installations.
func validateAnswers(source string, requested []Component, raw LookupResult, batchErr error) map[string]*LookupResult {
	if raw.APIVersion != "" && raw.APIVersion != APIVersion {
		batchErr = fmt.Errorf("unsupported lifecycle apiVersion %q", raw.APIVersion)
		raw = LookupResult{}
	}
	byID := make(map[string][]Finding, len(requested))
	for _, c := range requested {
		byID[c.ID] = nil
	}
	ignored := 0
	var ignoredID string
	for _, f := range raw.Findings {
		if _, ok := byID[f.ID]; !ok || f.ID == "" {
			ignoredID = f.ID
			ignored++
			continue
		}
		f.Source = ""
		byID[f.ID] = append(byID[f.ID], f)
	}
	// An explicit component failure supersedes any claims for that component,
	// but not another component or another provider's findings.
	answers := make(map[string]*LookupResult, len(requested))
	for _, e := range raw.Errors {
		if _, ok := byID[e.ID]; !ok || e.ID == "" {
			ignoredID = e.ID
			ignored++
			continue
		}
		if e.Reason == "" {
			e.Reason = "provider returned a component error"
		}
		if answers[e.ID] == nil {
			answers[e.ID] = unknownAnswer(e.Reason)
		}
	}
	if ignored > 0 {
		log.Warnf("Lifecycle provider %s: ignored %d responses with missing or unrequested IDs (last: %.80q)", source, ignored, ignoredID)
	}
	for id, findings := range byID {
		if answers[id] != nil {
			continue
		}
		switch {
		case len(findings) != 0:
			answers[id] = validateFindings(findings)
		case batchErr != nil:
			answers[id] = unknownAnswer(batchErr.Error())
		default:
			answers[id] = unknownAnswer("missing lifecycle provider answer")
		}
	}
	return answers
}

// An invalid or conflicting answer invalidates only its scope. Keep the
// rejection separate from provider-supplied values so it cannot be undone.
func validateFindings(findings []Finding) *LookupResult {
	byScope := make(map[string]Finding)
	invalid := make(map[string]string)
	badScope := false
	for _, f := range findings {
		if f.Scope != Upstream && f.Scope != DistributionOwner && f.Scope != Vendor {
			badScope = true
			continue
		}
		if prev, ok := byScope[f.Scope]; ok && prev != f {
			invalid[f.Scope] = "contradictory lifecycle findings"
		}
		byScope[f.Scope] = f
		switch f.Status {
		case EOL, Deprecated, Supported, Unknown:
		default:
			invalid[f.Scope] = "invalid lifecycle status"
		}
		if f.EOLDate != "" {
			if _, err := time.Parse(time.DateOnly, f.EOLDate); err != nil {
				invalid[f.Scope] = "invalid lifecycle EOL date"
			}
		}
	}
	var result LookupResult
	if badScope {
		const reason = "invalid lifecycle scope"
		if len(byScope) == 0 {
			return unknownAnswer(reason)
		}
		result.Errors = append(result.Errors, ComponentError{Reason: reason})
	}
	for _, scope := range []string{Upstream, DistributionOwner, Vendor} {
		f, ok := byScope[scope]
		if !ok {
			continue
		}
		if reason := invalid[scope]; reason != "" {
			reason += " for scope " + scope
			f = Finding{Status: Unknown, Scope: scope, Reason: reason}
			result.Errors = append(result.Errors, ComponentError{Reason: reason})
		}
		result.Findings = append(result.Findings, f)
	}
	return &result
}

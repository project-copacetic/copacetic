package lifecycle

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	log "github.com/sirupsen/logrus"
)

// The wire protocol separates findings and errors. Internally a scope has
// exactly one verdict, never both. A rejection cannot be undone by a later row.
//
//sumtype:decl
type verdict interface{ verdict() }
type rejected string

func (Finding) verdict()  {}
func (rejected) verdict() {}

type answer map[Scope]verdict

var (
	scopes   = []Scope{Upstream, DistributionScope, Vendor}
	statuses = []Status{Supported, EOL, Deprecated, Unknown}
)

func (a answer) add(f *Finding) {
	f.ID, f.Source = "", ""
	var dateErr error
	if f.EOLDate != "" {
		_, dateErr = time.Parse(time.DateOnly, f.EOLDate)
	}
	switch {
	case !slices.Contains(scopes, f.Scope):
		a[""] = rejected("invalid lifecycle scope")
	case !slices.Contains(statuses, f.Status):
		a[f.Scope] = rejected("invalid lifecycle status")
	case dateErr != nil:
		a[f.Scope] = rejected("invalid lifecycle EOL date")
	case a[f.Scope] != nil:
		// Missing optional data does not contradict an otherwise matching decision.
		prior, ok := a[f.Scope].(Finding)
		if !ok {
			return
		}
		if prior.Status != f.Status || (prior.EOLDate != "" && f.EOLDate != "" && prior.EOLDate != f.EOLDate) {
			a[f.Scope] = rejected("contradictory lifecycle findings")
		} else if prior.EOLDate == "" && f.EOLDate != "" {
			prior.EOLDate = f.EOLDate
			a[f.Scope] = prior
		}
	default:
		a[f.Scope] = *f
	}
}

func validateAnswers(source string, requested []Component, raw LookupResult, batchErr error) map[string]answer {
	missing := "missing lifecycle provider answer"
	if batchErr != nil {
		missing = batchErr.Error()
	}
	if raw.APIVersion != "" && raw.APIVersion != APIVersion {
		missing = fmt.Sprintf("unsupported lifecycle apiVersion %q", raw.APIVersion)
		raw = LookupResult{}
	}
	answers := make(map[string]answer, len(requested))
	for _, c := range requested {
		answers[c.ID] = answer{}
	}
	ignored := 0
	for _, f := range raw.Findings {
		if a := answers[f.ID]; a != nil && f.ID != "" {
			a.add(&f)
		} else {
			ignored++
		}
	}
	for _, e := range raw.Errors {
		if answers[e.ID] == nil || e.ID == "" {
			ignored++
			continue
		}
		answers[e.ID] = answer{Upstream: rejected(cmp.Or(e.Reason, "provider returned a component error"))}
	}
	if ignored != 0 {
		log.Warnf("Lifecycle provider %s: ignored %d responses with missing or unrequested IDs", source, ignored)
	}
	for _, a := range answers {
		if len(a) == 0 {
			a[Upstream] = rejected(missing)
		}
	}
	return answers
}

func (a answer) emit(out *LookupResult, id, source string) {
	for _, scope := range []Scope{Upstream, DistributionScope, Vendor, ""} {
		switch v := a[scope].(type) {
		case Finding:
			v.ID, v.Source = id, source
			out.Findings = append(out.Findings, v)
		case rejected:
			out.Errors = append(out.Errors, ComponentError{ID: id, Source: source, Reason: string(v)})
			if scope != "" || len(a) == 1 {
				out.Findings = append(out.Findings, Finding{ID: id, Source: source, Status: Unknown, Scope: cmp.Or(scope, Upstream), Reason: string(v)})
			}
		}
	}
}

// A transient error for one component must not hide a later image's result.
func (a answer) cacheable() bool {
	for _, v := range a {
		if _, ok := v.(rejected); ok {
			return false
		}
	}
	return true
}

package lifecycle

import (
	"context"
	"sync"
)

const endOfLifeName = "endoflife"

// Run shares release lookups and results across one CLI invocation.
type Run struct {
	provider *endOfLifeProvider
	mu       sync.Mutex
	results  []*Result
}

func NewRun(baseURL string) (*Run, error) {
	p, err := newEndOfLife(baseURL)
	if err != nil {
		return nil, err
	}
	return &Run{provider: p}, nil
}

func (run *Run) Lookup(ctx context.Context, b Batch) LookupResult {
	if run.provider == nil {
		return LookupResult{}
	}
	result, err := run.provider.Lookup(ctx, b)
	if err != nil {
		for _, c := range b.Components[len(result.Findings)+len(result.Errors):] {
			result.Errors = append(result.Errors, ComponentError{ID: c.ID, Source: endOfLifeName, Reason: err.Error()})
		}
	}
	return result
}

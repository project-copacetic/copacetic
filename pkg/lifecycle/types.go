// Package lifecycle assesses support policies independently of patch eligibility.
package lifecycle

import "context"

type (
	Kind       string
	Status     string
	Scope      string
	Owner      string
	Inspection string
)

const (
	Complete     Inspection = "complete"
	Partial      Inspection = "partial"
	NotInspected Inspection = "not-inspected"
	Disabled     Inspection = "disabled"

	APIVersion               = "v1alpha1"
	OS                Kind   = "os"
	OSPackage         Kind   = "os-package"
	Runtime           Kind   = "runtime"
	Library           Kind   = "library"
	DistributionOwner Owner  = "distribution"
	DistributionScope Scope  = "distribution"
	Upstream          Scope  = "upstream"
	Vendor            Scope  = "vendor"
	EOL               Status = "eol"
	Deprecated        Status = "deprecated"
	Supported         Status = "supported"
	Unknown           Status = "unknown"
)

type Distribution struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// Component represents an observed installation. Paths and evidence stay local.
type Component struct {
	// Keep the original distribution alias solely for legacy mirror routing.
	legacyOS string
	// Qualified Trivy identity is for local catalog matching, never reports or plugins.
	catalogPURL string

	ID        string   `json:"id"`
	Type      Kind     `json:"type"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	PURL      string   `json:"purl,omitempty"`
	Owner     Owner    `json:"owner,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Private   bool     `json:"private,omitempty"`
}

type Batch struct {
	APIVersion   string        `json:"apiVersion"`
	Platform     string        `json:"platform"`
	Distribution *Distribution `json:"distribution,omitempty"`
	Components   []Component   `json:"components"`
}

type Finding struct {
	ID      string `json:"id"`
	Status  Status `json:"status"`
	Scope   Scope  `json:"scope"`
	Source  string `json:"source,omitempty"`
	EOLDate string `json:"eolDate,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type ComponentError struct {
	ID     string `json:"id"`
	Source string `json:"source,omitempty"`
	Reason string `json:"reason"`
}

type LookupResult struct {
	APIVersion string           `json:"apiVersion"`
	Findings   []Finding        `json:"findings"`
	Errors     []ComponentError `json:"errors"`
}

type LifecycleProvider interface {
	Lookup(context.Context, Batch) (LookupResult, error)
}

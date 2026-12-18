package lifecycle

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"unicode"

	log "github.com/sirupsen/logrus"
)

// Run is shared by all image jobs in one CLI invocation. Results are local to
// each platform until the inspection (including both provider batches) ends.
type Run struct {
	Providers *Providers
	mu        sync.Mutex
	results   []*Result
}

type Result struct {
	Image      string           `json:"image"`
	Platform   string           `json:"platform"`
	Digest     string           `json:"digest,omitempty"`
	State      string           `json:"state"`
	Inspection string           `json:"inspection"`
	Gaps       []string         `json:"gaps"`
	Components []Component      `json:"components"`
	Findings   []Finding        `json:"findings"`
	Errors     []ComponentError `json:"errors"`
}

func NewResult(image, platform string) *Result {
	return &Result{
		Image: image, Platform: platform, State: "input", Inspection: "not-inspected",
		Gaps: []string{}, Components: []Component{}, Findings: []Finding{}, Errors: []ComponentError{},
	}
}

// Assess assigns entry-local IDs. The OS is checked before the inventory;
// discovery order, concurrent checks and plugin reply order never assign IDs.
func (r *Result) Assess(ctx context.Context, providers *Providers, components []Component) {
	if len(components) == 0 {
		return
	}
	components = installations(components)
	for i := range components {
		c := &components[i]
		c.ID = fmt.Sprintf("c%d", len(r.Components)+i+1)
		if c.Type == OS {
			switch c.Name {
			case rhelID:
				c.legacyOS, c.Name = c.Name, "redhat"
			case "alma":
				c.legacyOS, c.Name = c.Name, almaLinuxID
			}
		}
	}
	r.Components = append(r.Components, components...)
	b := Batch{APIVersion: APIVersion, Platform: r.Platform, Components: components}
	if os := r.Components[0]; os.Type == OS {
		b.Distribution = &Distribution{ID: os.Name, Version: os.Version}
	}
	result := providers.Lookup(ctx, b)
	r.Findings = append(r.Findings, result.Findings...)
	r.Errors = append(r.Errors, result.Errors...)
}

// Keep distinct installations (including identical copies) separate. Multiple
// observations at the same location are one installation, not multiple votes.
func installations(components []Component) []Component {
	for i := range components {
		c := &components[i]
		slices.Sort(c.Paths)
		c.Paths = slices.Compact(c.Paths)
	}
	compare := func(a, b Component) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), slices.Compare(a.Paths, b.Paths))
	}
	slices.SortFunc(components, func(a, b Component) int {
		return cmp.Or(compare(a, b), cmp.Compare(a.Evidence, b.Evidence), cmp.Compare(a.PURL, b.PURL))
	})
	out := components[:0]
	for _, c := range components {
		if len(out) > 0 && compare(out[len(out)-1], c) == 0 {
			prev := &out[len(out)-1]
			prev.Private = prev.Private || c.Private
			if c.Owner != "" {
				prev.Owner = c.Owner
			}
			if prev.PURL == "" {
				prev.PURL = c.PURL
			}
			if c.Evidence != "" && !strings.HasSuffix(prev.Evidence, c.Evidence) {
				prev.Evidence = strings.TrimPrefix(prev.Evidence+"; "+c.Evidence, "; ")
			}
			continue
		}
		out = append(out, c)
	}
	return out
}

func (r *Result) OSStatus() string {
	if len(r.Components) == 0 || r.Components[0].Type != OS {
		return Unknown
	}
	status := Unknown
	for _, f := range r.Findings {
		if f.ID != r.Components[0].ID {
			continue
		}
		if f.Status == EOL {
			return EOL
		}
		if f.Status == Supported {
			status = Supported
		}
	}
	return status
}

func (run *Run) Record(r *Result) {
	slices.Sort(r.Gaps)
	r.Gaps = slices.Compact(r.Gaps)
	slices.SortFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Status, b.Status),
			cmp.Compare(a.Source, b.Source), cmp.Compare(a.EOLDate, b.EOLDate), cmp.Compare(a.Reason, b.Reason))
	})
	slices.SortFunc(r.Errors, func(a, b ComponentError) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Reason, b.Reason))
	})
	run.mu.Lock()
	defer run.mu.Unlock()
	run.results = append(run.results, r)
	r.summary()
}

// A filename, package field or provider reason may contain terminal controls.
func display(value string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, value)
}

func (r *Result) summary() {
	if r.Inspection == "disabled" {
		return
	}
	prefix := fmt.Sprintf("Lifecycle for %s (%s, input image)", r.Image, r.Platform)
	if r.OSStatus() == Unknown {
		log.Warnf("%s: OS support check inconclusive; proceeding without a confirmed OS status", prefix)
	}
	if len(r.Gaps) > 0 {
		log.Warnf("%s: %s (%d inspection gaps): %s", prefix, r.Inspection, len(r.Gaps), display(r.Gaps[0]))
	}
	if len(r.Errors) > 0 {
		log.Warnf("%s: %d provider errors; %s: %s", prefix, len(r.Errors), r.Errors[0].Source, display(r.Errors[0].Reason))
	}
	counts := map[string]int{}
	byID := make(map[string][]Finding)
	for _, f := range r.Findings {
		byID[f.ID] = append(byID[f.ID], f)
	}
	var table bytes.Buffer
	rows := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	printed := false
	for _, c := range r.Components {
		flagged := false
		groups := make(map[Finding][]string)
		var order []Finding
		counted := map[string]bool{}
		for _, f := range byID[c.ID] {
			if f.Status == EOL || f.Status == Deprecated {
				flagged = true
			}
			source := f.Source
			f.Source = ""
			if len(groups[f]) == 0 {
				order = append(order, f)
			}
			groups[f] = append(groups[f], source)
		}
		if !flagged {
			continue
		}
		for _, f := range order {
			status := f.Status
			if f.Status == EOL && f.Scope == Upstream && (c.Type == OSPackage || c.Owner == DistributionOwner) {
				status += " (informational: distribution-owned)"
			} else if (f.Status == EOL || f.Status == Deprecated) && !counted[f.Status] {
				counts[f.Status]++
				counted[f.Status] = true
			}
			if !printed {
				fmt.Fprintln(rows, "COMPONENT\tVERSION\tSTATUS\tSCOPE\tEOL DATE\tLOCATION\tSOURCE\tREASON")
				printed = true
			}
			fmt.Fprintf(rows, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", display(c.Name), display(c.Version), status, f.Scope, f.EOLDate,
				display(strings.Join(c.Paths, ", ")), strings.Join(groups[f], ", "), display(f.Reason))
		}
	}
	if printed && log.IsLevelEnabled(log.InfoLevel) {
		_ = rows.Flush()
		log.Info(prefix)
		fmt.Fprint(log.StandardLogger().Out, table.String())
	}
	if counts[EOL]+counts[Deprecated] > 0 {
		log.Warnf("%s: %d EOL, %d deprecated installations. Upgrade the base image or republish affected applications on supported versions.", prefix, counts[EOL], counts[Deprecated])
	}
}

// Write publishes the entire invocation at once. Never truncate an existing
// report or expose a partially written inventory if encoding or writing fails.
func (run *Run) Write(name string) error {
	run.mu.Lock()
	defer run.mu.Unlock()
	slices.SortFunc(run.results, func(a, b *Result) int {
		return cmp.Or(cmp.Compare(a.Image, b.Image), cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Digest, b.Digest))
	})
	f, err := os.CreateTemp(filepath.Dir(name), ".copa-lifecycle-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(struct {
		APIVersion string    `json:"apiVersion"`
		Results    []*Result `json:"results"`
	}{APIVersion, append([]*Result{}, run.results...)})
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), name)
}

func (run *Run) HasResults() bool {
	run.mu.Lock()
	defer run.mu.Unlock()
	return len(run.results) > 0
}

package lifecycle

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	log "github.com/sirupsen/logrus"
)

type Result struct {
	Image      string           `json:"image"`
	Platform   string           `json:"platform"`
	Digest     string           `json:"digest,omitempty"`
	State      string           `json:"state"`
	Inspection Inspection       `json:"inspection"`
	Gaps       []string         `json:"gaps"`
	Components []Component      `json:"components"`
	Findings   []Finding        `json:"findings"`
	Errors     []ComponentError `json:"errors"`
}

func NewResult(image, platform string) *Result {
	return &Result{
		Image: image, Platform: platform, State: "input", Inspection: NotInspected,
		Gaps: []string{}, Components: []Component{}, Findings: []Finding{}, Errors: []ComponentError{},
	}
}

// Assign IDs only after sorting the observed installations. The first batch
// is the OS, when known; subsequent lookups inherit its distribution.
func (r *Result) Assess(ctx context.Context, run *Run, components []Component) {
	if len(components) == 0 {
		return
	}
	components = installations(components)
	for i := range components {
		components[i].ID = fmt.Sprintf("c%d", len(r.Components)+i+1)
	}
	r.Components = append(r.Components, components...)
	batch := Batch{Platform: r.Platform, Components: components}
	if os := r.Components[0]; os.Type == OS {
		batch.Distribution = &Distribution{ID: os.Name, Version: os.Version}
	}
	answers := run.Lookup(ctx, batch)
	r.Findings = append(r.Findings, answers.Findings...)
	r.Errors = append(r.Errors, answers.Errors...)
}

func installations(cs []Component) []Component {
	for i := range cs {
		c := &cs[i]
		slices.Sort(c.Paths)
		c.Paths = slices.Compact(c.Paths)
		if alias := osAliases[c.Name]; c.Type == OS && alias != "" {
			c.legacyOS, c.Name = c.Name, alias
		}
	}
	compare := func(a, b Component) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version),
			slices.Compare(a.Paths, b.Paths), cmp.Compare(a.packageIdentity(), b.packageIdentity()))
	}
	slices.SortFunc(cs, func(a, b Component) int {
		return cmp.Or(compare(a, b), cmp.Compare(a.Evidence, b.Evidence))
	})
	out := cs[:0]
	for _, c := range cs {
		if len(out) == 0 || compare(out[len(out)-1], c) != 0 {
			out = append(out, c)
			continue
		}
		prev := &out[len(out)-1]
		prev.Owner = cmp.Or(prev.Owner, c.Owner)
		prev.Private = prev.Private || c.Private
		if !strings.HasSuffix(prev.Evidence, c.Evidence) {
			prev.Evidence = strings.TrimPrefix(prev.Evidence+"; "+c.Evidence, "; ")
		}
	}
	return out
}

var osAliases = map[string]string{rhelID: "redhat", "alma": almaLinuxID}

func (r *Result) OSStatus() Status {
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

func (r *Result) Gap(err error) {
	if err != nil {
		r.Gaps = append(r.Gaps, err.Error())
	}
}

func (run *Run) Record(r *Result) {
	if r.Inspection == Complete && len(r.Gaps) > 0 {
		r.Inspection = Partial
	}
	slices.Sort(r.Gaps)
	r.Gaps = slices.Compact(r.Gaps)
	slices.SortFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Status, b.Status), cmp.Compare(a.Source, b.Source))
	})
	slices.SortFunc(r.Errors, func(a, b ComponentError) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Reason, b.Reason))
	})
	run.mu.Lock()
	defer run.mu.Unlock()
	run.results = append(run.results, r)
	if r.Inspection != Disabled {
		r.summary()
	}
}

// Never print terminal controls from an image or provider.
var controls = regexp.MustCompile(`[^\pL\pM\pN\pP\pS ]`)

func display(s string) string { return controls.ReplaceAllString(s, " ") }

func providerReason(reason string) string {
	if len(reason) > 1024 {
		reason = reason[:1024] + "…"
	}
	return display(reason)
}

func (r *Result) summary() {
	prefix := fmt.Sprintf("Lifecycle for %s (%s, input image)", display(r.Image), display(r.Platform))
	if r.OSStatus() == Unknown {
		log.Warnf("%s: OS support check inconclusive; proceeding without a confirmed OS status", prefix)
	}
	if len(r.Gaps) > 0 {
		log.Warnf("%s: %s (%d inspection gaps): %s", prefix, r.Inspection, len(r.Gaps), display(r.Gaps[0]))
	}
	if len(r.Errors) > 0 {
		log.Warnf("%s: %d provider errors; %s: %s", prefix, len(r.Errors), r.Errors[0].Source, display(r.Errors[0].Reason))
	}

	r.printFindings(prefix)
}

func (c *Component) informational(f *Finding) bool {
	return f.Status == EOL && f.Scope == Upstream && (c.Type == OSPackage || c.Owner == DistributionOwner)
}

func (r *Result) printFindings(prefix string) {
	// Keep disagreement visible for flagged installations. Group identical
	// claims by source for display only; the JSON retains each provider's vote.
	byID := map[string][]Finding{}
	sources := map[Finding][]string{}
	flagged := map[string]bool{}
	for _, f := range r.Findings {
		source := f.Source
		f.Source = ""
		if len(sources[f]) == 0 {
			byID[f.ID] = append(byID[f.ID], f)
		}
		sources[f] = append(sources[f], source)
		if f.Status == EOL || f.Status == Deprecated {
			flagged[f.ID] = true
		}
	}
	if len(flagged) == 0 {
		return
	}
	counts := map[Status]map[string]bool{EOL: {}, Deprecated: {}}
	show := log.IsLevelEnabled(log.InfoLevel)
	var buf strings.Builder
	rows := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(rows, "COMPONENT\tVERSION\tSTATUS\tSCOPE\tEOL DATE\tLOCATION\tSOURCE\tREASON")
	for _, c := range r.Components {
		if !flagged[c.ID] {
			continue
		}
		for _, f := range byID[c.ID] {
			status := string(f.Status)
			if c.informational(&f) {
				status += " (informational: distribution-owned)"
			} else if ids := counts[f.Status]; ids != nil {
				ids[c.ID] = true
			}
			if !show {
				continue
			}
			fmt.Fprintf(rows, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", display(c.Name), display(c.Version), status, f.Scope, display(f.EOLDate),
				display(strings.Join(c.Paths, ", ")), strings.Join(sources[f], ", "), display(f.Reason))
		}
	}
	if show {
		_ = rows.Flush()
		log.Info(prefix)
		fmt.Fprint(log.StandardLogger().Out, buf.String())
	}
	if eol, deprecated := len(counts[EOL]), len(counts[Deprecated]); eol+deprecated > 0 {
		log.Warnf("%s: %d EOL, %d deprecated installations. Upgrade the base image or republish affected applications on supported versions.", prefix, eol, deprecated)
	}
}

// Publish once by rename so a failed write cannot truncate an existing report.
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
	doc := struct {
		APIVersion string    `json:"apiVersion"`
		Results    []*Result `json:"results"`
	}{APIVersion, append([]*Result{}, run.results...)}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err = errors.Join(enc.Encode(doc), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

func (run *Run) HasResults() bool {
	run.mu.Lock()
	defer run.mu.Unlock()
	return len(run.results) > 0
}

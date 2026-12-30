package patch

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
)

func (t *lifecycleTarget) assessInventory(ctx context.Context, run *lifecycle.Run) {
	t.result.Gaps = append(t.result.Gaps, "Scanner inventory cannot establish filesystem coverage or file ownership.")
	t.result.Assess(ctx, run, t.reportInventory(run))
}

func (t *lifecycleTarget) reportInventory(run *lifecycle.Run) []lifecycle.Component {
	if t.updates == nil || len(t.updates.Packages) == 0 {
		t.result.Gaps = append(t.result.Gaps, "No scanner package inventory available.")
		return nil
	}
	if !t.verifiedReport {
		t.result.Gaps = append(t.result.Gaps, "Skipped Trivy inventory: image configuration digest or platform could not be verified.")
		return nil
	}
	var found []lifecycle.Component
	private := map[string]bool{}
	for _, entry := range t.updates.Packages {
		c, ok := reportComponent(entry)
		// Even a rejected entry can identify a private repository for another copy.
		if c.Private {
			key := c.PrivacyKey()
			private[key] = true
			run.RememberPrivate(key)
		}
		if ok {
			found = append(found, c)
		}
	}
	// Privacy applies to every observation of the project, not just one version.
	for i := range found {
		found[i].Private = private[found[i].PrivacyKey()]
	}
	if skipped := len(t.updates.Packages) - len(found); skipped > 0 {
		t.result.Gaps = append(t.result.Gaps, fmt.Sprintf("Skipped %d conflicting or unversioned Trivy package entries.", skipped))
	}
	return found
}

// Trivy moves the epoch into a qualifier. Keep a single version for PURL and package comparisons.
func restoreEpoch(p *packageurl.PackageURL, value string) bool {
	if value == "" || (p.Type != packageurl.TypeDebian && p.Type != packageurl.TypeRPM) {
		return true
	}
	epoch, err := strconv.ParseUint(value, 10, 32)
	if err != nil || strings.Contains(p.Version, ":") {
		return false
	}
	if epoch != 0 {
		p.Version = strconv.FormatUint(epoch, 10) + ":" + p.Version
	}
	return true
}

func reportComponent(entry unversioned.ReportPackage) (lifecycle.Component, bool) {
	if entry.PURL == nil {
		return lifecycle.Component{}, false
	}
	p := *entry.PURL
	valid := p.Version != "" && restoreEpoch(&p, p.Qualifiers.Map()["epoch"]) &&
		(entry.Version == "" || entry.Version == p.Version)
	// Trivy lowercases both parts of a Go PURL. Recover the case-sensitive
	// module path only when the full scanner name agrees with that PURL.
	if p.Type == packageurl.TypeGolang && entry.Name != "" {
		ns, name, ok := strings.CutLast(entry.Name, "/")
		if !ok {
			ns, name = "", entry.Name
		}
		if strings.EqualFold(ns, p.Namespace) && strings.EqualFold(name, p.Name) {
			p.Namespace, p.Name = ns, name
		} else {
			valid = false
		}
	}
	c := lifecycle.Component{Type: lifecycle.Library, Ecosystem: p.Type, Name: p.Name, Version: p.Version, Evidence: "Trivy package inventory"}
	if entry.Path != "" {
		c.Paths = []string{path.Join("/", entry.Path)}
	}
	switch p.Type {
	case packageurl.TypeDebian, packageurl.TypeRPM, packageurl.TypeApk:
		c.Type, c.Owner = lifecycle.OSPackage, lifecycle.DistributionOwner
		// Trivy lowercases APK PURLs, but the installed name can be mixed case.
		if p.Type == packageurl.TypeApk && strings.EqualFold(entry.Name, p.Name) {
			c.Name = entry.Name
		}
	case packageurl.TypeGem:
		// RubyGems has flat, case-sensitive names. A namespace or an
		// encoded path separator cannot identify an installed gem.
		if p.Namespace != "" || strings.ContainsAny(p.Name, `/\`) {
			return lifecycle.Component{}, false
		}
	case packageurl.TypePyPi:
		p.Name = lifecycle.NormalizePyPIName(p.Name)
		c.Name = p.Name
		entry.Name = lifecycle.NormalizePyPIName(entry.Name)
	default:
		if p.Namespace != "" {
			c.Name = p.Namespace + "/" + p.Name
		}
		if p.Type == packageurl.TypeNPM {
			c.Name = strings.ToLower(c.Name)
		}
	}
	c.SetPackageURL(&p)
	if !valid || entry.Name == "" {
		return c, valid // Some scanner records supply only a PURL.
	}
	switch p.Type {
	case packageurl.TypeMaven:
		return c, entry.Name == p.Name || entry.Name == c.Name || (p.Namespace != "" && entry.Name == p.Namespace+":"+p.Name)
	case packageurl.TypeRPM, packageurl.TypePyPi, packageurl.TypeGem:
		return c, entry.Name == p.Name
	default:
		return c, strings.EqualFold(entry.Name, p.Name) || strings.EqualFold(entry.Name, c.Name)
	}
}

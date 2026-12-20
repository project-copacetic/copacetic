package lifecycle

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

type eolCatalog map[packageKey]*eolProduct

type eolProduct struct {
	Name        string
	Identifiers []struct{ Type, ID string }
	Releases    []eolRelease
}

// Package versions, installation qualifiers and subpaths are not identity.
type packageKey struct{ kind, namespace, name, repository, tag, download, vcs string }

// SetPackageURL separates the public PURL from repository-specific identity.
// Even URL paths can carry credentials, so qualifiers never leave the client.
func (c *Component) SetPackageURL(raw *packageurl.PackageURL) {
	p := *raw
	p.Subpath = ""
	p.Qualifiers = slices.DeleteFunc(slices.Clone(p.Qualifiers), func(q packageurl.Qualifier) bool {
		return q.Key != "repository_url" && q.Key != "tag_id" && q.Key != "download_url" && q.Key != "vcs_url"
	})
	c.catalogPURL = ""
	if len(p.Qualifiers) > 0 {
		c.catalogPURL = p.ToString()
		c.Private = true
	}
	p.Qualifiers = nil
	c.PURL = p.ToString()
}

func (c *Component) packageIdentity() string { return cmp.Or(c.catalogPURL, c.PURL) }

// Catalog entries (no observed version) must identify a whole package.
func eolPackageKey(raw, version string) (packageKey, bool) {
	p, err := packageurl.FromString(raw)
	if err != nil || cmp.Or(p.Version, version) != version || (version == "" && p.Subpath != "") {
		return packageKey{}, false
	}
	name := p.Name
	switch p.Type {
	case packageurl.TypeNuget:
		name = strings.ToLower(name)
	case packageurl.TypePyPi:
		name = NormalizePyPIName(name)
	}
	q := p.Qualifiers.Map()
	return packageKey{p.Type, p.Namespace, name, q["repository_url"], q["tag_id"], q["download_url"], q["vcs_url"]}, true
}

func (p *endOfLifeProvider) loadCatalog(ctx context.Context) (eolCatalog, error) {
	var response struct{ Result []eolProduct }
	if err := providerJSON(ctx, &p.client, p.base+"/full", nil, 16<<20, &response); err != nil {
		return nil, err
	}
	index := make(eolCatalog)
	for i := range response.Result {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		product := &response.Result[i]
		for _, id := range product.Identifiers {
			if id.Type != "purl" {
				continue
			}
			key, ok := eolPackageKey(id.ID, "")
			if !ok {
				continue
			}
			if prev, exists := index[key]; exists && prev != product {
				index[key] = nil // Ambiguous, even if only one product has a matching cycle.
			} else {
				index[key] = product
			}
		}
	}
	return index, nil
}

var distroVersion = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+(?:\.[0-9]+)*)(?:[-+~][a-zA-Z0-9.+~_-]+)?$`)

func (p *endOfLifeProvider) lookupPackage(ctx context.Context, c *Component, dist *Distribution) (eolRelease, error) {
	key, ok := eolPackageKey(c.packageIdentity(), c.Version)
	version := c.Version
	switch key.kind {
	case packageurl.TypeDebian, packageurl.TypeRPM, packageurl.TypeApk:
		version = distroVersion.ReplaceAllString(version, "$1")
	case packageurl.TypeGolang:
		version = strings.TrimPrefix(version, "v")
	}
	if !ok || !eolNumeric.MatchString(version) {
		return eolRelease{}, nil
	}
	products, err := p.catalog.get(ctx, p.loadCatalog)
	product, exists := products[key]
	// Only the observed distribution can supply a missing native namespace.
	if !exists && c.Type == OSPackage && key.namespace == "" && dist != nil {
		key.namespace = dist.ID
		product = products[key]
	}
	return product.match(version), err
}

// Prefer the longest whole-component prefix of the validated version.
func (product *eolProduct) match(version string) eolRelease {
	if product == nil || product.Name == "" {
		return eolRelease{}
	}
	var best eolRelease
	for _, r := range product.Releases {
		if r.Name == best.Name {
			best = eolRelease{Name: r.Name} // A tied cycle is unknown.
		} else if len(r.Name) > len(best.Name) && strings.HasPrefix(version+".", r.Name+".") {
			best = r
		}
	}
	return best
}

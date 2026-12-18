package lifecycle

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

type eolProduct struct {
	Name        string `json:"name"`
	Identifiers []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"identifiers"`
	Releases []eolRelease `json:"releases"`
}

// Only compare package identities. Installation details are not part of the
// upstream policy, but keep repository qualifiers that distinguish products.
func eolPackageKey(p *packageurl.PackageURL) string {
	p.Version, p.Subpath = "", ""
	p.Qualifiers = slices.DeleteFunc(p.Qualifiers, func(q packageurl.Qualifier) bool {
		return q.Key != "repository_url" && q.Key != "tag_id"
	})
	if p.Type == packageurl.TypeNuget {
		p.Name = strings.ToLower(p.Name)
	}
	return p.ToString()
}

func (p *endOfLifeProvider) loadCatalog(ctx context.Context) (map[string]*eolProduct, error) {
	var response struct {
		Result []eolProduct `json:"result"`
	}
	err := providerJSON(ctx, &p.client, p.base+"/full", nil, 16<<20, &response)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && !errors.Is(err, errProviderNotFound) {
		return nil, err
	}
	index := make(map[string]*eolProduct)
	for i := range response.Result {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		product := &response.Result[i]
		for _, id := range product.Identifiers {
			if id.Type != "purl" {
				continue
			}
			pkg, err := packageurl.FromString(id.ID)
			if err != nil || pkg.Version != "" || pkg.Subpath != "" {
				continue
			}
			key := eolPackageKey(&pkg)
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
	pkg, err := packageurl.FromString(c.PURL)
	if err != nil || c.Version == "" || (pkg.Version != "" && pkg.Version != c.Version) {
		return eolRelease{}, nil
	}
	version := c.Version
	switch pkg.Type {
	case packageurl.TypeDebian, packageurl.TypeRPM, packageurl.TypeApk:
		// Distribution epochs and revisions don't select an upstream cycle.
		m := distroVersion.FindStringSubmatch(version)
		if m == nil {
			return eolRelease{}, nil
		}
		version = m[1]
	case packageurl.TypeGolang:
		version = strings.TrimPrefix(version, "v")
	}
	if !eolNumeric.MatchString(version) {
		return eolRelease{}, nil
	}
	products, err := p.catalog.get(ctx, func() (map[string]*eolProduct, error) {
		return p.loadCatalog(ctx)
	})
	if err != nil {
		return eolRelease{}, err
	}
	product, exists := products[eolPackageKey(&pkg)]
	// Native package databases need not record a namespace. Only the
	// observed distribution can supply it, never a same-name package lookup.
	if !exists && c.Type == OSPackage && pkg.Namespace == "" && dist != nil {
		pkg.Namespace = dist.ID
		product = products[eolPackageKey(&pkg)]
	}
	if product == nil || product.Name == "" {
		return eolRelease{}, nil
	}
	// The API lists cycles, not a universal major/minor rule. Prefer the
	// longest matching sequence of whole numeric components, never a tie.
	var best eolRelease
	ambiguous := false
	for _, release := range product.Releases {
		cycle := release.Name
		if !eolNumeric.MatchString(cycle) || (version != cycle && !strings.HasPrefix(version, cycle+".")) {
			continue
		}
		if len(cycle) > len(best.Name) {
			best, ambiguous = release, false
		} else if cycle == best.Name {
			ambiguous = true
		}
	}
	if ambiguous {
		return eolRelease{}, nil
	}
	return best, nil
}

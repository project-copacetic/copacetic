package lifecycle

import (
	"cmp"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var (
	depsAliases    = map[string]string{"go": packageurl.TypeGolang, "rubygems": packageurl.TypeGem}
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
)

// NormalizePyPIName applies PEP 503 project name normalization.
func NormalizePyPIName(name string) string {
	return pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
}

// parsePackageURL retains the original spelling of Go module paths. After
// validating the typed PURL, use the parser's generic path decoding to avoid
// packageurl-go's lowercasing of both Go namespace and name.
func parsePackageURL(raw string) (packageurl.PackageURL, error) {
	p, err := packageurl.FromString(raw)
	if err != nil || p.Type != packageurl.TypeGolang {
		return p, err
	}
	_, rest, _ := strings.Cut(raw, ":")
	_, path, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	exact, err := packageurl.FromString("pkg:generic/" + path)
	p.Namespace, p.Name = exact.Namespace, exact.Name
	return p, err
}

func (c *Component) depsEcosystem() string {
	e := strings.ToLower(c.Ecosystem)
	return cmp.Or(depsAliases[e], e)
}

// PrivacyKey conservatively groups case variants for disclosure decisions only.
// Provider lookups and results use the case-sensitive component identity.
func (c *Component) PrivacyKey() string {
	e := c.depsEcosystem()
	if e == packageurl.TypePyPi {
		return e + ":" + NormalizePyPIName(c.Name)
	}
	return e + ":" + strings.ToLower(c.Name)
}

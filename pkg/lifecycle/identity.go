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

func (c *Component) depsEcosystem() string {
	e := strings.ToLower(c.Ecosystem)
	return cmp.Or(depsAliases[e], e)
}

// PrivacyKey identifies the project, not a particular installation or release.
func (c *Component) PrivacyKey() string {
	e := c.depsEcosystem()
	if e == packageurl.TypePyPi {
		return e + ":" + NormalizePyPIName(c.Name)
	}
	return e + ":" + strings.ToLower(c.Name)
}

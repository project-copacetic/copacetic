package lifecycle

import (
	"cmp"
	"regexp"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

var (
	depsAliases        = map[string]string{"go": packageurl.TypeGolang, "rubygems": packageurl.TypeGem}
	depsPyPISeparators = regexp.MustCompile(`[-_.]+`)
)

func (c *Component) depsEcosystem() string {
	e := strings.ToLower(c.Ecosystem)
	return cmp.Or(depsAliases[e], e)
}

// PrivacyKey identifies the project, not a particular installation or release.
func (c *Component) PrivacyKey() string {
	e, name := c.depsEcosystem(), strings.ToLower(c.Name)
	if e == packageurl.TypePyPi {
		name = depsPyPISeparators.ReplaceAllString(name, "-")
	}
	return e + ":" + name
}

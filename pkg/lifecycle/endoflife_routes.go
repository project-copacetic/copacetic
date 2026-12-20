package lifecycle

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

const (
	debianID    = "debian"
	rhelID      = "rhel"
	marinerID   = "cbl-mariner"
	almaLinuxID = "almalinux"
)

type eolRoute struct{ product, cycle string }

var (
	eolNumeric      = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,5}$`)
	goRelease       = regexp.MustCompile(`^(?:go|v)?([0-9]+\.[0-9]+)(?:\.[0-9]+)?(?:[-+ ][a-z0-9():_.,+ -]+)?$`)
	goSuffixVersion = regexp.MustCompile(`[-+ ].*[0-9]+\.[0-9]+`)
	legacySegment   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
)

var debianCycles = map[string]string{
	"buzz": "1", "rex": "1", "bo": "1", "hamm": "2", "slink": "2", "potato": "2",
	"woody": "3", "sarge": "3", "etch": "4", "lenny": "5", "squeeze": "6", "wheezy": "7",
	"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// Only these products are sent by the lifecycle provider. Empty aliases keep
// the input name; 0 keeps the full version. CheckEOSL uses the legacy column for mirrors.
var eolProducts = map[string]struct {
	kind               Kind
	legacy, canonical  string
	legacyParts, parts int
}{
	debianID:        {OS, "", "", 1, 1},
	"ubuntu":        {OS, "", "", 2, 2},
	"alpine":        {OS, "", "alpine-linux", 2, 2},
	"centos":        {OS, "", "", 1, 1},
	"centos-stream": {OS, "", "", 1, 1},
	rhelID:          {OS, "", "", 1, 1},
	"redhat":        {OS, "", rhelID, 0, 1},
	"rocky":         {OS, "", "rocky-linux", 1, 1},
	"alma":          {OS, "", almaLinuxID, 1, 1},
	almaLinuxID:     {OS, "", "", 0, 1},
	"fedora":        {OS, "", "", 0, 1},
	"oracle":        {OS, "", "oracle-linux", 0, 1},
	"amazon":        {OS, "amazon-linux", "amazon-linux", 0, 0},
	"mariner":       {OS, marinerID, marinerID, 1, 1},
	marinerID:       {OS, "", "", 1, 1},
	"azurelinux":    {OS, "azure-linux", "azure-linux", 1, 1},
	"opensuse-leap": {OS, "", "opensuse", 0, 2},
	"sles":          {OS, "", "", 0, 2},
	"go":            {Runtime, "", "", 2, 2},
	"python":        {Runtime, "", "", 2, 2},
	"dotnet":        {Runtime, "", "", 1, 1},
	"nodejs":        {Runtime, "", "", 1, 1},
}

// SameOSFamily compares distribution IDs by product rather than mirror
// spelling (for example, redhat and rhel refer to the same distribution).
func SameOSFamily(left, right string) bool {
	product := func(name string) string {
		name = strings.ToLower(strings.TrimSpace(name))
		return cmp.Or(eolProducts[name].canonical, name)
	}
	return product(left) == product(right)
}

func releaseVersion(name, version string) string {
	switch name {
	case debianID:
		return cmp.Or(debianCycles[version], version)
	case "ubuntu":
		return strings.TrimSpace(strings.TrimSuffix(version, "lts"))
	case "go":
		// Allow vendor suffixes, but not snapshots or competing versions.
		m := goRelease.FindStringSubmatch(version)
		if m == nil || strings.Contains(version, "devel") || goSuffixVersion.MatchString(version) {
			return ""
		}
		return m[1]
	default:
		return version
	}
}

func productRoutes(kind Kind, name, version string) (legacy, canonical eolRoute) {
	spec, known := eolProducts[name]
	if !known || spec.kind != kind {
		return eolRoute{name, version}, eolRoute{}
	}
	version = releaseVersion(name, version)
	if kind == Runtime {
		version = strings.TrimPrefix(version, "v")
	}
	parts := strings.SplitN(version, ".", 3)
	major := parts[0]
	if name == "amazon" && slices.Contains([]string{"2", "2023"}, major) {
		spec.parts = 1
	}
	if (name == "dotnet" && slices.Contains([]string{"1", "2", "3"}, major)) || (name == "nodejs" && major == "0") {
		spec.parts, spec.legacyParts = 2, 2
	}
	cycles := [...]string{version, major, strings.Join(parts[:min(2, len(parts))], ".")}
	legacy = eolRoute{cmp.Or(spec.legacy, name), cycles[spec.legacyParts]}
	if !eolNumeric.MatchString(version) {
		// Legacy callers also use distro suffixes and unmapped Debian codenames.
		// Never truncate an unsafe value into a valid-looking URL segment.
		if !legacySegment.MatchString(version) || (name == debianID && strings.IndexAny(version, "0123456789") != 0) {
			legacy.cycle = version
		}
		return legacy, eolRoute{}
	}
	if kind == Runtime && len(parts) < spec.parts {
		return eolRoute{}, eolRoute{}
	}
	canonical = eolRoute{cmp.Or(spec.canonical, name), cycles[spec.parts]}
	return legacy, canonical
}

func eolRoutes(c *Component, mirror bool) []eolRoute {
	name := strings.ToLower(c.Name)
	if mirror {
		name = cmp.Or(c.legacyOS, name)
	}
	legacy, canonical := productRoutes(c.Type, name, strings.ToLower(strings.TrimSpace(c.Version)))
	if canonical.product == "" {
		return nil
	}
	if mirror && legacy != canonical {
		return []eolRoute{legacy, canonical}
	}
	return []eolRoute{canonical}
}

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
	eolNumeric    = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,5}$`)
	legacySegment = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)
)

var debianCycles = map[string]string{
	"buzz": "1", "rex": "1", "bo": "1", "hamm": "2", "slink": "2", "potato": "2",
	"woody": "3", "sarge": "3", "etch": "4", "lenny": "5", "squeeze": "6", "wheezy": "7",
	"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// Only these products are sent by the lifecycle provider. Empty aliases keep
// the input name; 0 keeps the full version. CheckEOSL uses the legacy column for mirrors.
var eolProducts = map[string]struct {
	legacy, canonical  string
	legacyParts, parts int
}{
	debianID:        {"", "", 1, 1},
	"ubuntu":        {"", "", 2, 2},
	"alpine":        {"", "alpine-linux", 2, 2},
	"centos":        {"", "", 1, 1},
	"centos-stream": {"", "", 1, 1},
	rhelID:          {"", "", 1, 1},
	"redhat":        {"", rhelID, 0, 1},
	"rocky":         {"", "rocky-linux", 1, 1},
	"alma":          {"", almaLinuxID, 1, 1},
	almaLinuxID:     {"", "", 0, 1},
	"fedora":        {"", "", 0, 1},
	"oracle":        {"", "oracle-linux", 0, 1},
	"amazon":        {"amazon-linux", "amazon-linux", 0, 0},
	"mariner":       {marinerID, marinerID, 1, 1},
	marinerID:       {"", "", 1, 1},
	"azurelinux":    {"azure-linux", "azure-linux", 1, 1},
	"opensuse-leap": {"", "opensuse", 0, 2},
	"sles":          {"", "", 0, 2},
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
	default:
		return version
	}
}

func productRoutes(name, version string) (legacy, canonical eolRoute) {
	spec, known := eolProducts[name]
	if !known {
		return eolRoute{name, version}, eolRoute{}
	}
	version = releaseVersion(name, version)
	parts := strings.SplitN(version, ".", 3)
	major := parts[0]
	if name == "amazon" && slices.Contains([]string{"2", "2023"}, major) {
		spec.parts = 1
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
	canonical = eolRoute{cmp.Or(spec.canonical, name), cycles[spec.parts]}
	return legacy, canonical
}

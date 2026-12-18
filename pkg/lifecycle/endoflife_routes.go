package lifecycle

import (
	"regexp"
	"strings"
)

const (
	rhelID      = "rhel"
	almaLinuxID = "almalinux"
)

type eolRoute struct{ product, cycle string }

var (
	eolNumeric      = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,5}$`)
	goRelease       = regexp.MustCompile(`^(?:go|v)?([0-9]+\.[0-9]+)(?:\.[0-9]+)?(?:[-+ ][a-z0-9():_.,+ -]+)?$`)
	goSuffixVersion = regexp.MustCompile(`[-+ ].*[0-9]+\.[0-9]+`)
)

var debianCycles = map[string]string{
	"buzz": "1", "rex": "1", "bo": "1", "hamm": "2", "slink": "2", "potato": "2",
	"woody": "3", "sarge": "3", "etch": "4", "lenny": "5", "squeeze": "6", "wheezy": "7",
	"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// Only fixed products and numeric cycles may become URL segments. A mirror's
// first route follows pkg/utils/eol.go, including its version granularity.
func eolRoutes(c *Component, mirror bool) []eolRoute {
	name, version := strings.ToLower(c.Name), strings.ToLower(strings.TrimSpace(c.Version))
	if mirror && c.legacyOS != "" {
		name = c.legacyOS
	}
	switch {
	case c.Type == OS && name == "debian":
		if cycle, ok := debianCycles[version]; ok {
			version = cycle
		}
	case c.Type == OS && name == "ubuntu":
		version = strings.TrimSpace(strings.TrimSuffix(version, "lts"))
	case c.Type == Runtime && name == "go":
		// Accept toolchain vendor/build suffixes, but never a development
		// snapshot or multiple competing version numbers.
		m := goRelease.FindStringSubmatch(version)
		if m == nil || strings.Contains(version, "devel") || goSuffixVersion.MatchString(version) {
			return nil
		}
		version = m[1]
	case c.Type == Runtime:
		version = strings.TrimPrefix(version, "v")
	}
	if !eolNumeric.MatchString(version) {
		return nil
	}
	major, rest, hasMinor := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	series := major + "." + minor
	if c.Type == Runtime {
		switch name {
		case "go", "python":
		case "dotnet":
			// .NET Core 1-3 used major.minor, .NET 5+ uses major.
			if major != "1" && major != "2" && major != "3" {
				return []eolRoute{{name, major}}
			}
		case "nodejs":
			if major != "0" {
				return []eolRoute{{name, major}}
			}
		default:
			return nil
		}
		if !hasMinor {
			return nil
		}
		return []eolRoute{{name, series}}
	}

	legacy, canonical := eolRoute{name, version}, eolRoute{name, major}
	switch name {
	case "alpine", "ubuntu":
		if hasMinor {
			legacy.cycle = series
		}
		canonical.cycle = legacy.cycle
		if name == "alpine" {
			canonical.product = "alpine-linux"
		}
	case "debian", "centos", rhelID:
		legacy = canonical
	case "redhat":
		canonical.product = rhelID
	case "rocky":
		legacy.cycle, canonical.product = major, "rocky-linux"
	case "alma":
		legacy.cycle, canonical.product = major, almaLinuxID
	case almaLinuxID, "fedora":
	case "oracle":
		canonical.product = "oracle-linux"
	case "amazon":
		legacy.product, canonical.product = "amazon-linux", "amazon-linux"
		if major != "2" && major != "2023" {
			canonical.cycle = version
		}
	case "mariner", "cbl-mariner":
		canonical.product = "cbl-mariner"
		legacy = canonical
	case "azurelinux":
		canonical.product = "azure-linux"
		legacy = canonical
	case "opensuse-leap", "sles":
		if hasMinor {
			canonical.cycle = series
		}
		if name == "opensuse-leap" {
			canonical.product = "opensuse"
		}
	default:
		return nil
	}
	if mirror && legacy != canonical {
		return []eolRoute{legacy, canonical}
	}
	return []eolRoute{canonical}
}

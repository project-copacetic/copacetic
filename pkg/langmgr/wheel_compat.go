package langmgr

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PythonTargetABI describes the target container's libc environment so wheels
// installed by an external Python tooling container (e.g. Debian python:X.Y-slim)
// can be validated before copying into the target image.
type PythonTargetABI struct {
	// Libc is "glibc", "musl", or "" when unknown.
	Libc string
	// Major and Minor are the target libc version (e.g. glibc 2.31 or musl 1.2).
	Major int
	Minor int
	// Arch is the canonical wheel arch suffix (e.g. "x86_64", "aarch64").
	Arch string
}

var (
	manylinuxModernRe = regexp.MustCompile(`^manylinux_(\d+)_(\d+)_(.+)$`)
	musllinuxRe       = regexp.MustCompile(`^musllinux_(\d+)_(\d+)_(.+)$`)
	linuxBareRe       = regexp.MustCompile(`^linux_(.+)$`)
)

// legacyManylinuxFloor maps legacy PEP 513/571/599 manylinux tags to their
// minimum glibc (major, minor) floor.
var legacyManylinuxFloor = map[string][2]int{
	"manylinux1":    {2, 5},
	"manylinux2010": {2, 12},
	"manylinux2014": {2, 17},
}

// ParsePythonWheelTags extracts all "Tag:" values from a dist-info WHEEL file.
func ParsePythonWheelTags(wheelContent []byte) []string {
	var tags []string
	for _, raw := range strings.Split(string(wheelContent), "\n") {
		line := strings.TrimSpace(raw)
		if after, ok := strings.CutPrefix(line, "Tag:"); ok {
			tag := strings.TrimSpace(after)
			if tag != "" {
				tags = append(tags, tag)
			}
		}
	}
	return tags
}

// ValidatePythonWheelTags checks whether at least one Tag in wheelTags is
// compatible with targetABI. Pure-Python wheels ("*-none-any") always pass.
// Platform-specific wheels must satisfy the target's libc family and version
// floor; unproven "linux_<arch>" tags are rejected when target libc is known.
func ValidatePythonWheelTags(pkgName string, wheelTags []string, targetABI PythonTargetABI) error {
	if len(wheelTags) == 0 {
		return nil
	}
	var reasons []string
	for _, tag := range wheelTags {
		ok, reason := isWheelTagCompatible(tag, targetABI)
		if ok {
			return nil
		}
		if reason != "" {
			reasons = append(reasons, fmt.Sprintf("%s (%s)", tag, reason))
		}
	}
	return fmt.Errorf("wheel for %s is incompatible with target libc (%s): %s",
		pkgName, formatTargetABI(targetABI), strings.Join(reasons, "; "))
}

func formatTargetABI(abi PythonTargetABI) string {
	if abi.Libc == "" {
		return "unknown"
	}
	if abi.Major > 0 || abi.Minor > 0 {
		if abi.Arch != "" {
			return fmt.Sprintf("%s %d.%d/%s", abi.Libc, abi.Major, abi.Minor, abi.Arch)
		}
		return fmt.Sprintf("%s %d.%d", abi.Libc, abi.Major, abi.Minor)
	}
	return abi.Libc
}

func isWheelTagCompatible(tag string, targetABI PythonTargetABI) (bool, string) {
	parts := strings.Split(tag, "-")
	if len(parts) < 3 {
		return true, ""
	}
	plat := strings.TrimSpace(parts[len(parts)-1])
	if plat == "" || plat == "any" {
		return true, ""
	}
	// If target libc could not be detected, do not falsely reject valid wheels.
	if targetABI.Libc == "" {
		return true, ""
	}

	// Check modern manylinux_X_Y_<arch>.
	if m := manylinuxModernRe.FindStringSubmatch(plat); len(m) == 4 {
		if targetABI.Libc != "glibc" {
			return false, fmt.Sprintf("requires glibc, target uses %s", targetABI.Libc)
		}
		reqMaj, _ := strconv.Atoi(m[1])
		reqMin, _ := strconv.Atoi(m[2])
		if targetABI.Arch != "" && m[3] != targetABI.Arch {
			return false, fmt.Sprintf("arch %s != target %s", m[3], targetABI.Arch)
		}
		if targetABI.Major > 0 && (targetABI.Major < reqMaj || (targetABI.Major == reqMaj && targetABI.Minor < reqMin)) {
			return false, fmt.Sprintf("requires glibc >= %d.%d, target has %d.%d", reqMaj, reqMin, targetABI.Major, targetABI.Minor)
		}
		return true, ""
	}

	// Check legacy manylinux1/2010/2014_<arch>.
	for prefix, floor := range legacyManylinuxFloor {
		if strings.HasPrefix(plat, prefix+"_") {
			if targetABI.Libc != "glibc" {
				return false, fmt.Sprintf("requires glibc, target uses %s", targetABI.Libc)
			}
			arch := strings.TrimPrefix(plat, prefix+"_")
			if targetABI.Arch != "" && arch != targetABI.Arch {
				return false, fmt.Sprintf("arch %s != target %s", arch, targetABI.Arch)
			}
			if targetABI.Major > 0 && (targetABI.Major < floor[0] || (targetABI.Major == floor[0] && targetABI.Minor < floor[1])) {
				return false, fmt.Sprintf("requires glibc >= %d.%d, target has %d.%d", floor[0], floor[1], targetABI.Major, targetABI.Minor)
			}
			return true, ""
		}
	}

	// Check musllinux_X_Y_<arch>.
	if m := musllinuxRe.FindStringSubmatch(plat); len(m) == 4 {
		if targetABI.Libc != "musl" {
			return false, fmt.Sprintf("requires musl, target uses %s", targetABI.Libc)
		}
		reqMaj, _ := strconv.Atoi(m[1])
		reqMin, _ := strconv.Atoi(m[2])
		if targetABI.Arch != "" && m[3] != targetABI.Arch {
			return false, fmt.Sprintf("arch %s != target %s", m[3], targetABI.Arch)
		}
		if targetABI.Major > 0 && (targetABI.Major < reqMaj || (targetABI.Major == reqMaj && targetABI.Minor < reqMin)) {
			return false, fmt.Sprintf("requires musl >= %d.%d, target has %d.%d", reqMaj, reqMin, targetABI.Major, targetABI.Minor)
		}
		return true, ""
	}

	// Unproven bare linux_<arch> wheels built inside a tooling container carry no
	// libc floor guarantee and frequently link against the tooling container's
	// newer glibc symbols.
	if linuxBareRe.MatchString(plat) {
		return false, "unproven linux_<arch> wheel tag has no libc floor guarantee"
	}

	return true, ""
}

// ParseTargetABIOutput parses the single-line "<libc> <major>.<minor> <arch>"
// probe output produced by detectTargetPythonABI.
func ParseTargetABIOutput(raw string) PythonTargetABI {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return PythonTargetABI{}
	}
	abi := PythonTargetABI{Libc: strings.ToLower(fields[0])}
	if len(fields) >= 2 {
		verParts := strings.Split(fields[1], ".")
		if len(verParts) >= 2 {
			abi.Major, _ = strconv.Atoi(verParts[0])
			abi.Minor, _ = strconv.Atoi(verParts[1])
		}
	}
	if len(fields) >= 3 {
		abi.Arch = fields[2]
	}
	return abi
}

// ParseStagedWheelTags parses "<pkgName>\t<tag>" lines extracted from staged
// /copa-pkgs/*.dist-info/WHEEL files in the tooling container.
func ParseStagedWheelTags(raw []byte) map[string][]string {
	out := make(map[string][]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pkg, tag, ok := strings.Cut(line, "\t")
		if !ok || pkg == "" || tag == "" {
			continue
		}
		out[pkg] = append(out[pkg], strings.TrimSpace(tag))
	}
	return out
}

package langmgr

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/containerd/platforms"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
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

const wheelTagPart = `[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*`

var (
	wheelTagRe        = regexp.MustCompile(`^` + wheelTagPart + `-` + wheelTagPart + `-` + wheelTagPart + `$`)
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

// ValidatePythonWheelTags checks whether at least one Tag in wheelTags is
// compatible with targetABI. Pure-Python wheels ("*-none-any") always pass.
// Platform-specific wheels must satisfy the target's libc family and version
// floor; native wheels require positive evidence of compatibility.
func ValidatePythonWheelTags(pkgName string, wheelTags []string, targetABI PythonTargetABI) error {
	if len(wheelTags) == 0 {
		return fmt.Errorf("missing wheel tags for %s", pkgName)
	}
	for _, tag := range wheelTags {
		if !wheelTagRe.MatchString(tag) {
			return fmt.Errorf("malformed wheel tag %q for %s", tag, pkgName)
		}
	}
	var reasons []string
	for _, tag := range wheelTags {
		parts := strings.SplitN(tag, "-", 3) // wheelTagRe validated all three fields above.
		if parts[1] == "none" && parts[2] == "any" {
			return nil
		}
		// WHEEL may compress several platform alternatives into one Tag.
		for plat := range strings.SplitSeq(parts[2], ".") {
			ok, reason := isWheelPlatformCompatible(plat, targetABI)
			if ok {
				return nil
			}
			reasons = append(reasons, fmt.Sprintf("%s (%s)", plat, reason))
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

func isWheelPlatformCompatible(plat string, targetABI PythonTargetABI) (bool, string) {
	if targetABI.Libc == "" || targetABI.Major == 0 || targetABI.Arch == "" {
		return false, "unknown target libc, version or architecture"
	}

	// Check modern manylinux_X_Y_<arch>.
	if m := manylinuxModernRe.FindStringSubmatch(plat); len(m) == 4 {
		if targetABI.Libc != "glibc" {
			return false, fmt.Sprintf("requires glibc, target uses %s", targetABI.Libc)
		}
		reqMaj, _ := strconv.Atoi(m[1])
		reqMin, _ := strconv.Atoi(m[2])
		if m[3] != targetABI.Arch {
			return false, fmt.Sprintf("arch %s != target %s", m[3], targetABI.Arch)
		}
		if targetABI.Major < reqMaj || (targetABI.Major == reqMaj && targetABI.Minor < reqMin) {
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
			if arch != targetABI.Arch {
				return false, fmt.Sprintf("arch %s != target %s", arch, targetABI.Arch)
			}
			if targetABI.Major < floor[0] || (targetABI.Major == floor[0] && targetABI.Minor < floor[1]) {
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
		if m[3] != targetABI.Arch {
			return false, fmt.Sprintf("arch %s != target %s", m[3], targetABI.Arch)
		}
		if targetABI.Major < reqMaj || (targetABI.Major == reqMaj && targetABI.Minor < reqMin) {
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

	return false, "unrecognized wheel platform"
}

// uname describes the kernel, which can be 64-bit even when the target
// userspace and its Python interpreter are 32-bit. Use the same OCI platform
// that selected the tooling image, falling back to uname only when unspecified.
func wheelArchitecture(target *ispec.Platform, machine string) string {
	if target == nil || target.Architecture == "" {
		return machine
	}
	platform := platforms.Normalize(*target)
	switch platform.Architecture {
	case "amd64":
		return "x86_64"
	case "386":
		return "i686"
	case "arm64":
		return "aarch64"
	case "arm":
		switch platform.Variant {
		case "v5":
			return "armv5tel"
		case "v6", "v7", "v8":
			return "arm" + platform.Variant + "l"
		default:
			return ""
		}
	default:
		return platform.Architecture
	}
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

func validateStagedWheelTags(data []byte, abi PythonTargetABI) error {
	var wheels map[string][]string
	if err := json.Unmarshal(data, &wheels); err != nil {
		return fmt.Errorf("reading staged wheel tags: %w", err)
	}
	if len(wheels) == 0 {
		return fmt.Errorf("no staged wheel metadata found")
	}
	for wheel, tags := range wheels {
		if err := ValidatePythonWheelTags(wheel, tags, abi); err != nil {
			return err
		}
	}
	return nil
}

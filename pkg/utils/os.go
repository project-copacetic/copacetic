package utils

import (
	"strings"
)

// Canonical supported OS (distribution) identifiers used across Copacetic.
// Centralizing them avoids string literal drift and enables IDE refactors.
// These values correspond to normalized distro 'Type' values in manifests and
// inputs to GetPackageManager.
const (
	OSTypeAlpine       = "alpine"
	OSTypeDebian       = "debian"
	OSTypeUbuntu       = "ubuntu"
	OSTypeCBLMariner   = "cbl-mariner"
	OSTypeAzureLinux   = "azurelinux"
	OSTypeCentOS       = "centos"
	OSTypeCentOSStream = "centos-stream"
	OSTypeOracle       = "oracle"
	OSTypeRedHat       = "redhat"
	OSTypeRocky        = "rocky"
	OSTypeFedora       = "fedora"
	OSTypeAmazon       = "amazon"
	OSTypeAlma         = "alma"
	OSTypeAlmaLinux    = "almalinux"
	OSTypeSLES         = "sles"
	OSTypeOpenSUSELeap = "opensuse-leap"
	OSTypeOpenSUSETW   = "opensuse-tumbleweed"
	OSTypeArchLinux    = "archlinux"
)

// RPMDistros is a helper slice listing rpm-family OS identifiers.
var RPMDistros = []string{
	OSTypeCBLMariner,
	OSTypeAzureLinux,
	OSTypeCentOS,
	OSTypeCentOSStream,
	OSTypeOracle,
	OSTypeRedHat,
	OSTypeRocky,
	OSTypeFedora,
	OSTypeAmazon,
	OSTypeAlma,
	OSTypeAlmaLinux,
	OSTypeSLES,
	OSTypeOpenSUSELeap,
	OSTypeOpenSUSETW,
}

// DistributionID keeps lifecycle identities distinct even when the same
// package manager handles both distributions.
func DistributionID(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "centos stream", OSTypeCentOSStream:
		return OSTypeCentOSStream
	default:
		return CanonicalOSType(name)
	}
}

func CanonicalOSType(osType string) string {
	os := strings.ToLower(osType)

	// NOTE: Order matters! More specific matches must come before less specific ones
	// since strings.Contains will match substrings. For example:
	// - "opensuse-tumbleweed" and "opensuse-leap" must be checked before any generic "opensuse" check
	// - "almalinux" must be checked before "alma"
	// - "azurelinux" must be checked before "azure"

	switch {
	// openSUSE variants - check specific distros before any generic patterns
	case strings.Contains(os, OSTypeOpenSUSELeap), strings.Contains(os, "opensuse leap"), strings.Contains(os, "opensuse.leap"):
		return OSTypeOpenSUSELeap
	case strings.Contains(os, OSTypeOpenSUSETW), strings.Contains(os, "opensuse tumbleweed"), strings.Contains(os, "opensuse.tumbleweed"):
		return OSTypeOpenSUSETW

	// SUSE Enterprise - check after openSUSE variants
	case strings.Contains(os, OSTypeSLES), strings.Contains(os, "suse linux enterprise server"):
		return OSTypeSLES

	// AlmaLinux - check "almalinux" before "alma"
	case strings.Contains(os, OSTypeAlmaLinux):
		return OSTypeAlmaLinux
	case strings.Contains(os, OSTypeAlma):
		return OSTypeAlma

	// Azure Linux - check before generic patterns
	case strings.Contains(os, OSTypeAzureLinux), strings.Contains(os, "azure linux"):
		return OSTypeAzureLinux

	// CBL-Mariner
	case strings.Contains(os, OSTypeCBLMariner), strings.Contains(os, "mariner"):
		return OSTypeCBLMariner

	// Red Hat variants
	case strings.Contains(os, OSTypeRedHat), strings.Contains(os, "red hat"):
		return OSTypeRedHat

	// Other distros (no substring conflicts)
	case strings.Contains(os, OSTypeAlpine):
		return OSTypeAlpine
	case strings.Contains(os, OSTypeDebian):
		return OSTypeDebian
	case strings.Contains(os, OSTypeUbuntu):
		return OSTypeUbuntu
	case strings.Contains(os, OSTypeAmazon):
		return OSTypeAmazon
	case strings.Contains(os, OSTypeCentOS):
		return OSTypeCentOS
	case strings.Contains(os, OSTypeRocky):
		return OSTypeRocky
	case strings.Contains(os, OSTypeFedora):
		return OSTypeFedora
	case strings.Contains(os, OSTypeOracle):
		return OSTypeOracle
	case strings.Contains(os, OSTypeArchLinux):
		return OSTypeArchLinux
	default:
		return ""
	}
}

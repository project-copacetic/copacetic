package vex

import (
	"strings"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/package-url/packageurl-go"
	log "github.com/sirupsen/logrus"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const (
	pkgTypeAPK = "apk"
	pkgTypeDeb = "deb"
	pkgTypeRPM = "rpm"
)

const (
	armV5 = "arm/v5"
	armV6 = "arm/v6"
	armV7 = "arm/v7"
)

// packagePURLArch maps an image architecture, with a variant for 32-bit arm, to
// the name each package format gives it, where the two differ.
var packagePURLArch = map[string]map[string]string{
	pkgTypeAPK: {"amd64": "x86_64", "arm64": "aarch64", "386": "x86", armV7: "armv7", armV6: "armhf"},
	pkgTypeDeb: {"386": "i386", "arm": "armhf", armV5: "armel", armV6: "armel", "ppc64le": "ppc64el"},
	pkgTypeRPM: {"amd64": "x86_64", "arm64": "aarch64", "386": "i686", armV7: "armv7hl"},
}

// productPURL identifies a patched image, given as name@digest or as an image
// reference with a tag. A tag is no version of a pkg:oci PURL, which is a
// digest, so it becomes a qualifier.
func productPURL(image string) string {
	if strings.Contains(image, "@") {
		return "pkg:oci/" + image
	}
	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		log.Warnf("Patched image name %q is not a valid reference; using it in the VEX document as is", image)
		return "pkg:oci/" + image
	}
	qualifiers := packageurl.Qualifiers{{Key: "repository_url", Value: named.Name()}}
	if tagged, ok := reference.TagNameOnly(named).(reference.Tagged); ok {
		qualifiers = append(qualifiers, packageurl.Qualifier{Key: "tag", Value: tagged.Tag()})
	}
	_, name := splitNamespace(named.Name())
	return packageurl.NewPackageURL(packageurl.TypeOCI, "", name, "", qualifiers, "").ToString()
}

// componentPURL identifies the installed, vulnerable package the way the scan
// of the unpatched image does, so consumers can match the two. The scanner's own
// PURL is best: only the scanner knows each package's architecture, which for
// packages such as Debian's "all" is not the image's. pkgType is the format of
// the image's OS packages.
func componentPURL(u *unversioned.UpdatePackage, pkgType string, metadata *unversioned.Metadata) string {
	if u.PURL != "" {
		if _, err := packageurl.FromString(u.PURL); err == nil {
			return u.PURL
		}
		log.Warnf("Ignoring malformed package URL %q of %s", u.PURL, u.Name)
	}

	version := u.InstalledVersion
	if version == "" {
		version = u.FixedVersion
	}
	switch u.Type {
	case utils.PythonPackages:
		name := strings.ToLower(strings.ReplaceAll(u.Name, "_", "-"))
		return packageurl.NewPackageURL(packageurl.TypePyPi, "", name, version, nil, "").ToString()
	case utils.NodePackages:
		namespace, name := splitNamespace(strings.ToLower(u.Name))
		return packageurl.NewPackageURL(packageurl.TypeNPM, namespace, name, version, nil, "").ToString()
	case utils.GoModules, utils.GoBinary:
		namespace, name := splitNamespace(strings.ToLower(u.Name))
		return packageurl.NewPackageURL(packageurl.TypeGolang, namespace, name, version, nil, "").ToString()
	case utils.DotNetPackages:
		return packageurl.NewPackageURL(packageurl.TypeNuget, "", u.Name, version, nil, "").ToString()
	}

	var qualifiers packageurl.Qualifiers
	addQualifier := func(key, value string) {
		if value != "" {
			qualifiers = append(qualifiers, packageurl.Qualifier{Key: key, Value: value})
		}
	}
	addQualifier("arch", packageArch(pkgType, &metadata.Config))
	osInfo := metadata.OS
	if osInfo.Version != "" {
		if pkgType == pkgTypeAPK {
			addQualifier("distro", osInfo.Version)
		} else {
			addQualifier("distro", osInfo.Type+"-"+osInfo.Version)
		}
	}
	name, namespace := u.Name, osInfo.Type
	switch pkgType {
	case pkgTypeAPK:
		name = strings.ToLower(name)
	case pkgTypeDeb, pkgTypeRPM:
		namespace = ftypes.OSType(osInfo.Type).PurlNamespace()
		if epoch, rest, ok := strings.Cut(version, ":"); ok {
			version = rest
			if epoch != "0" {
				addQualifier("epoch", epoch)
			}
		}
	}
	return packageurl.NewPackageURL(pkgType, namespace, name, version, qualifiers, "").ToString()
}

func packageArch(pkgType string, config *unversioned.Config) string {
	// Scanners can use another name, such as x86_64 for amd64. They also write arm/v7 as
	// arm/7, or as arm because it is the default.
	platform := platforms.Normalize(ispec.Platform{Architecture: config.Arch, Variant: config.Variant})
	arch := platform.Architecture
	if name, ok := packagePURLArch[pkgType][platform.Architecture+"/"+platform.Variant]; ok {
		return name
	}
	if name, ok := packagePURLArch[pkgType][arch]; ok {
		return name
	}
	return arch
}

func splitNamespace(name string) (namespace, base string) {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[:i], name[i+1:]
	}
	return "", name
}

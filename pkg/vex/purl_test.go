package vex

import (
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
)

// The expected values are the package URLs Trivy v0.77 reports.
func TestComponentPURL(t *testing.T) {
	metadata := func(osType, version, arch, variant string) *unversioned.Metadata {
		return &unversioned.Metadata{
			OS:     unversioned.OS{Type: osType, Version: version},
			Config: unversioned.Config{Arch: arch, Variant: variant},
		}
	}
	tests := []struct {
		name     string
		update   unversioned.UpdatePackage
		pkgType  string
		metadata *unversioned.Metadata
		want     string
	}{
		{
			"rpm epoch and arch",
			unversioned.UpdatePackage{Name: "openssl-libs", InstalledVersion: "1:1.1.1k-9.el8_7"},
			"rpm", metadata("rocky", "8.7", "amd64", ""),
			"pkg:rpm/rocky/openssl-libs@1.1.1k-9.el8_7?arch=x86_64&distro=rocky-8.7&epoch=1",
		},
		{
			"rpm suse namespace",
			unversioned.UpdatePackage{Name: "libstdc++6", InstalledVersion: "12.3.0-150000.1.5.1"},
			"rpm", metadata("opensuse-leap", "15.4", "arm64", "v8"),
			"pkg:rpm/opensuse/libstdc%2B%2B6@12.3.0-150000.1.5.1?arch=aarch64&distro=opensuse-leap-15.4",
		},
		{
			"apk",
			unversioned.UpdatePackage{Name: "libcrypto3", InstalledVersion: "3.3.0-r2"},
			"apk", metadata("alpine", "3.20.0", "amd64", ""),
			"pkg:apk/alpine/libcrypto3@3.3.0-r2?arch=x86_64&distro=3.20.0",
		},
		{
			"apk on arm v7",
			unversioned.UpdatePackage{Name: "zlib", InstalledVersion: "1.3.1-r0"},
			"apk", metadata("alpine", "3.20.0", "arm", "v7"),
			"pkg:apk/alpine/zlib@1.3.1-r0?arch=armv7&distro=3.20.0",
		},
		{
			"apk on arm without a variant",
			unversioned.UpdatePackage{Name: "zlib", InstalledVersion: "1.3.1-r0"},
			"apk", metadata("alpine", "3.20.0", "arm", ""),
			"pkg:apk/alpine/zlib@1.3.1-r0?arch=armv7&distro=3.20.0",
		},
		{
			"deb",
			unversioned.UpdatePackage{Name: "bsdutils", InstalledVersion: "1:2.38.1-5+b1"},
			"deb", metadata("debian", "12.0", "amd64", ""),
			"pkg:deb/debian/bsdutils@2.38.1-5%2Bb1?arch=amd64&distro=debian-12.0&epoch=1",
		},
		{
			"deb with another name of the architecture",
			unversioned.UpdatePackage{Name: "zlib1g", InstalledVersion: "1.2.13-1"},
			"deb", metadata("debian", "12.0", "x86_64", ""),
			"pkg:deb/debian/zlib1g@1.2.13-1?arch=amd64&distro=debian-12.0",
		},
		{
			"apk with another name of the architecture",
			unversioned.UpdatePackage{Name: "zlib", InstalledVersion: "1.3.1-r0"},
			"apk", metadata("alpine", "3.20.0", "aarch64", ""),
			"pkg:apk/alpine/zlib@1.3.1-r0?arch=aarch64&distro=3.20.0",
		},
		{
			"deb on arm v7",
			unversioned.UpdatePackage{Name: "zlib1g", InstalledVersion: "1.2.13-1"},
			"deb", metadata("debian", "12.0", "arm", "v7"),
			"pkg:deb/debian/zlib1g@1.2.13-1?arch=armhf&distro=debian-12.0",
		},
		{
			"deb on arm v6",
			unversioned.UpdatePackage{Name: "zlib1g", InstalledVersion: "1.2.13-1"},
			"deb", metadata("debian", "12.0", "arm", "v6"),
			"pkg:deb/debian/zlib1g@1.2.13-1?arch=armel&distro=debian-12.0",
		},
		{
			"deb on arm v5 without the v",
			unversioned.UpdatePackage{Name: "zlib1g", InstalledVersion: "1.2.13-1"},
			"deb", metadata("debian", "12.0", "arm", "5"),
			"pkg:deb/debian/zlib1g@1.2.13-1?arch=armel&distro=debian-12.0",
		},
		{
			"the scanner's own PURL wins",
			unversioned.UpdatePackage{Name: "tzdata", InstalledVersion: "2023c-5", PURL: "pkg:deb/debian/tzdata@2023c-5?arch=all&distro=debian-12.0"},
			"deb", metadata("debian", "12.0", "amd64", ""),
			"pkg:deb/debian/tzdata@2023c-5?arch=all&distro=debian-12.0",
		},
		{
			"malformed PURL is ignored",
			unversioned.UpdatePackage{Name: "tzdata", InstalledVersion: "2023c-5", PURL: "tzdata"},
			"deb", metadata("debian", "12.0", "amd64", ""),
			"pkg:deb/debian/tzdata@2023c-5?arch=amd64&distro=debian-12.0",
		},
		{
			"npm scope",
			unversioned.UpdatePackage{Name: "@babel/runtime", InstalledVersion: "7.0.0", Type: utils.NodePackages},
			"deb", metadata("debian", "12.0", "amd64", ""),
			"pkg:npm/%40babel/runtime@7.0.0",
		},
		{
			"pypi name",
			unversioned.UpdatePackage{Name: "Flask_Cors", InstalledVersion: "3.0.0", Type: utils.PythonPackages},
			"deb", metadata("debian", "12.0", "amd64", ""),
			"pkg:pypi/flask-cors@3.0.0",
		},
		{
			"go module",
			unversioned.UpdatePackage{Name: "golang.org/x/net", InstalledVersion: "v0.7.0", Type: utils.GoBinary},
			"library", metadata("", "", "amd64", ""),
			"pkg:golang/golang.org/x/net@v0.7.0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, componentPURL(&tt.update, tt.pkgType, tt.metadata))
		})
	}
}

func TestProductPURL(t *testing.T) {
	for image, want := range map[string]string{
		"nginx@sha256:abc":                           "pkg:oci/nginx@sha256:abc",
		"docker.io/library/nginx:1-patched":          "pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1-patched",
		"registry.example:5000/team/app:1.0-patched": "pkg:oci/app?repository_url=registry.example:5000%2Fteam%2Fapp&tag=1.0-patched",
	} {
		assert.Equal(t, want, productPURL(image))
	}
}

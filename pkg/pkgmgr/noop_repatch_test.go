package pkgmgr

import (
	"context"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// A run that applies no update, such as a report whose every fixed version is
// invalid under --ignore-errors, returns the image as supplied. Returning the
// original instead would drop every earlier patch of a re-patched image. The
// skipped packages are reported as errored, so they are not claimed as fixed.
func TestNoUpdateKeepsSuppliedImage(t *testing.T) {
	invalid := unversioned.UpdatePackages{{Name: "pkg", FixedVersion: "not a version!"}}
	for _, tc := range []struct {
		name    string
		install func(config *buildkit.Config) (*llb.State, []string, error)
	}{
		{"apk", func(config *buildkit.Config) (*llb.State, []string, error) {
			return (&apkManager{config: config}).InstallUpdates(context.Background(), &unversioned.UpdateManifest{OSUpdates: invalid}, true)
		}},
		{"pacman", func(config *buildkit.Config) (*llb.State, []string, error) {
			return (&pacmanManager{config: config}).InstallUpdates(context.Background(), &unversioned.UpdateManifest{OSUpdates: invalid}, true)
		}},
		{"rpm", func(config *buildkit.Config) (*llb.State, []string, error) {
			manifest := &unversioned.UpdateManifest{OSUpdates: invalid}
			manifest.Metadata.OS.Type = utils.OSTypeCBLMariner
			return (&rpmManager{config: config}).InstallUpdates(context.Background(), manifest, true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original, supplied := llb.Image("registry.example/app:original"), llb.Image("registry.example/app:patched")

			state, errPkgs, err := tc.install(&buildkit.Config{ImageState: original, PatchedImageState: supplied, PatchedConfigData: []byte(`{"config":{}}`)})
			require.NoError(t, err)
			assert.Equal(t, []string{"pkg"}, errPkgs)
			assert.Same(t, supplied.Output(), state.Output())

			state, _, err = tc.install(&buildkit.Config{ImageState: original})
			require.NoError(t, err)
			assert.Same(t, original.Output(), state.Output())
		})
	}
}

func TestRejectedUpdateNames(t *testing.T) {
	cmp := VersionComparer{isValidAPKVersion, isLessThanAPKVersion}
	requested := unversioned.UpdatePackages{
		{Name: "a", FixedVersion: "1.0-r1"},
		{Name: "b", FixedVersion: "bad!"},
		{Name: "b", FixedVersion: "worse!"},
		// One valid and one invalid update for the same package: the package
		// is updated, but not checked against the invalid one.
		{Name: "c", FixedVersion: "2.0-r1"},
		{Name: "c", FixedVersion: "nope!"},
	}
	assert.Equal(t, []string{"b", "c"}, rejectedUpdateNames(requested, cmp))
	assert.Empty(t, rejectedUpdateNames(unversioned.UpdatePackages{{Name: "a", FixedVersion: "1.0-r1"}}, cmp))
}

// A package the scanner reported installed but that is missing from the
// patch result is not counted as fixed.
func TestMissingScannedPackageIsNotFixed(t *testing.T) {
	cmp := VersionComparer{isValidAPKVersion, isLessThanAPKVersion}
	updates, err := GetUniqueLatestUpdates(unversioned.UpdatePackages{
		{Name: "musl", InstalledVersion: "1.2.5-r0", FixedVersion: "1.2.5-r1"},
		{Name: "musl", InstalledVersion: "1.2.5-r0", FixedVersion: "1.2.5-r3"},
	}, cmp, false)
	require.NoError(t, err)
	require.Equal(t, unversioned.UpdatePackages{{Name: "musl", InstalledVersion: "1.2.5-r0", FixedVersion: "1.2.5-r3"}}, updates)

	errPkgs, err := validateAPKPackageVersions(updates, cmp, []byte("zlib-1.3.1-r1\n"), true)
	require.NoError(t, err)
	assert.Equal(t, []string{"musl"}, errPkgs)
}

// A missing package of unknown installed version may have been removed by the
// upgrade, which does not fail the patch, but is not reported as fixed.
func TestMissingPackageOfUnknownVersionIsNotFixed(t *testing.T) {
	cmp := VersionComparer{isValidAPKVersion, isLessThanAPKVersion}
	errPkgs, err := validateAPKPackageVersions(unversioned.UpdatePackages{{Name: "musl", FixedVersion: "1.2.5-r3"}}, cmp, []byte("zlib-1.3.1-r1\n"), false)
	require.NoError(t, err)
	assert.Equal(t, []string{"musl"}, errPkgs)
}

// An RPM missing after the patch is compared with its fixed version including
// epochs, so 1:9.0-1 is below 2:1.0-1.
func TestMissingRPMComparesEpochs(t *testing.T) {
	cmp := VersionComparer{isValidRPMVersion, isLessThanRPMVersion}
	updates := unversioned.UpdatePackages{{Name: "openssl", InstalledVersion: "1:9.0-1", FixedVersion: "2:1.0-1"}}
	result := []byte("zlib\t1.3.1-1\tx86_64\n")
	errPkgs, err := validateRPMPackageVersions(updates, cmp, result, true)
	require.NoError(t, err, "ignored, the package is only withheld")
	assert.Equal(t, []string{"openssl"}, errPkgs)
	_, err = validateRPMPackageVersions(updates, cmp, result, false)
	require.ErrorContains(t, err, "installed package openssl was not present in the patch result")
}

// An installed RPM is compared with its fixed version including epochs, which
// the results manifest records and outrank the version.
func TestInstalledRPMComparesEpochs(t *testing.T) {
	cmp := VersionComparer{isValidRPMVersion, isLessThanRPMVersion}
	for _, tc := range []struct {
		name, installed, fixed string
		meetsFix               bool
	}{
		{"a higher version at a lower epoch is not fixed", "1:9.0-1", "2:1.0-1", false},
		{"no epoch is epoch 0", "(none):9.0-1", "1:1.0-1", false},
		{"a higher epoch is fixed", "2:1.0-1", "1:9.0-1", true},
		{"an epoch the report omits", "1:1.0-1", "1.0-1", true},
		{"no epoch on either side", "(none):1.0-2", "1.0-1", true},
		{"a manifest without the epoch field", "1.0-2", "1.0-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updates := unversioned.UpdatePackages{{Name: "openssl", InstalledVersion: "1.0-0", FixedVersion: tc.fixed}}
			errPkgs, err := validateRPMPackageVersions(updates, cmp, []byte("openssl\t"+tc.installed+"\tx86_64\n"), false)
			if tc.meetsFix {
				require.NoError(t, err)
				assert.Empty(t, errPkgs)
			} else {
				require.ErrorContains(t, err, "lower than required")
				assert.Equal(t, []string{"openssl"}, errPkgs)
			}
		})
	}
}

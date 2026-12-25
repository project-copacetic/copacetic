package patch

import (
	"encoding/json"
	"strings"
	"testing"

	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/project-copacetic/copacetic/pkg/vex"
)

// A report whose only fix cannot be applied must not produce an image.
func TestCoreRefusesToExportAnUnpatchedImage(t *testing.T) {
	source := openSolveTestSource(t)
	ref, err := source.ResolveReference()
	require.NoError(t, err)
	client := &mocks.MockGWClient{}
	client.On("ResolveImageConfig", mock.Anything, ref, mock.Anything).Return(ref, source.Descriptor.Digest,
		[]byte(`{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`), nil)
	client.On("BuildOpts").Return(gwclient.BuildOpts{LLBCaps: pb.Caps.CapSet(nil)})
	solved := gwclient.NewResult()
	solved.SetRef(&nativeManifestTestReference{})
	client.On("Solve", mock.Anything, mock.Anything).Return(solved, nil)

	_, err = ExecutePatchCore(&Context{Context: t.Context(), Client: client}, &Options{
		OCISource:      source,
		TargetPlatform: &types.PatchPlatform{Platform: specs.Platform{OS: LINUX, Architecture: "amd64"}},
		Updates: &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
			Name: "org.apache.logging.log4j:log4j-core", Type: "jar", InstalledVersion: "2.14.0", FixedVersion: "2.17.1",
			PkgPath: "app/app.jar", VulnerabilityID: "CVE-1",
		}}},
	})
	require.ErrorIs(t, err, common.ErrNothingApplied)
	require.ErrorContains(t, err, "log4j-core (Copa cannot patch jar packages)")
}

// A VEX document names a Go module without the file that contains it, so a fix in
// go.mod says nothing while a binary still has the vulnerable version.
func TestVEXWithholdsGoModuleStillInBinary(t *testing.T) {
	module := unversioned.UpdatePackage{
		Name: "github.com/Example/lib", Type: utils.GoModules, PkgPath: "app/go.mod", VulnerabilityID: "CVE-1",
		InstalledVersion: "v0.34.0", FixedVersion: "0.34.1", AdvisoryFixedVersions: "0.34.1",
	}
	binary := module
	binary.Type, binary.PkgPath, binary.InstalledVersion = utils.GoBinary, "usr/bin/app", "0.34.0"
	outcome := func(u *unversioned.UpdatePackage, status unversioned.TargetOutcomeStatus) unversioned.TargetOutcome {
		return unversioned.TargetOutcome{
			Name: u.Name, Type: u.Type, PkgPath: u.PkgPath, InstalledVersion: u.InstalledVersion, ObservedVersion: "0.34.1", Status: status,
		}
	}
	report := &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{module, binary}}
	for status, claimed := range map[unversioned.TargetOutcomeStatus]bool{
		unversioned.TargetStatusFailed:   false,
		unversioned.TargetStatusVerified: true,
	} {
		validated := validatedUpdateManifest(report, nil, nil, []unversioned.TargetOutcome{
			outcome(&module, unversioned.TargetStatusVerified), outcome(&binary, status),
		}, []string{utils.GoModules, utils.GoBinary})
		document, err := (&vex.OpenVex{}).CreateVEXDocument(validated, "org/app:fixed", "")
		if err == nil {
			require.True(t, json.Valid([]byte(document)))
		}
		assert.Equal(t, claimed, strings.Contains(document, "CVE-1"), status)
	}
}

// NuGet IDs ignore case, so another spelling is another copy of the same package.
func TestVEXWithholdsNuGetPackageInAnotherSpelling(t *testing.T) {
	fixed := unversioned.UpdatePackage{
		Name: "Newtonsoft.Json", Type: utils.DotNetPackages, PkgPath: "a/app.deps.json", VulnerabilityID: "CVE-1",
		InstalledVersion: "12.0.3", FixedVersion: "13.0.1",
	}
	open := fixed
	open.Name, open.PkgPath = "newtonsoft.json", "b/app.deps.json"
	validated := validatedUpdateManifest(&unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{fixed, open}}, nil, nil, []unversioned.TargetOutcome{
		{Name: fixed.Name, Type: fixed.Type, PkgPath: fixed.PkgPath, InstalledVersion: "12.0.3", ObservedVersion: "13.0.1", Status: unversioned.TargetStatusVerified},
		{Name: open.Name, Type: open.Type, PkgPath: open.PkgPath, InstalledVersion: "12.0.3", Status: unversioned.TargetStatusFailed},
	}, []string{utils.DotNetPackages})
	assert.Empty(t, validated.LangUpdates)
}

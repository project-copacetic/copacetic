package patch

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/project-copacetic/copacetic/pkg/vex"
)

// The local store can hold an older image under the tag that BuildKit just pushed.
func TestPushedResultIgnoresLocalImage(t *testing.T) {
	image := pushOutcomeIndex(t, outcomeAMD64)
	tag := image.ref + "-patched-amd64"
	ref, err := name.ParseReference(tag)
	require.NoError(t, err)
	pushed := outcomeConfigImage(t, &outcomeAMD64)
	require.NoError(t, remote.Write(ref, pushed))
	want, err := remote.Get(ref)
	require.NoError(t, err)

	stale := image.digests["linux/amd64"]
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Api-Version", "1.49")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"Os":"linux","Architecture":"amd64","Descriptor":{"mediaType":%q,"digest":%q,"size":7}}`, specs.MediaTypeImageManifest, stale)
	}))
	defer daemon.Close()
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(daemon.URL, "http://"))

	original, err := reference.ParseNormalizedNamed(image.ref)
	require.NoError(t, err)
	for description, response := range map[string]map[string]string{
		"descriptor": {exptypes.ExporterImageDescriptorKey: base64.StdEncoding.EncodeToString(
			fmt.Appendf(nil, `{"mediaType":%q,"digest":%q,"size":%d,"annotations":{"a":"b"}}`, want.MediaType, want.Digest, want.Size))},
		"digest only":     {exptypes.ExporterImageDigestKey: want.Digest.String()},
		"nothing":         {},
		"bad descriptor":  {exptypes.ExporterImageDescriptorKey: "?", exptypes.ExporterImageDigestKey: want.Digest.String()},
		"bad digest only": {exptypes.ExporterImageDigestKey: "sha256:1"},
	} {
		t.Run(description, func(t *testing.T) {
			result, err := createPatchResultWithStates(t.Context(), original, tag, &types.PatchPlatform{Platform: outcomePlatform(&outcomeAMD64)},
				nil, "docker", true, &Result{exported: exportedDescriptor(response)}, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, result.PatchedDesc)
			assert.Equal(t, digest.Digest(want.Digest.String()), result.PatchedDesc.Digest)
			assert.Equal(t, string(want.MediaType), result.PatchedDesc.MediaType)
			assert.Equal(t, want.Size, result.PatchedDesc.Size)
			assert.NotContains(t, result.PatchedDesc.Annotations, "a")
		})
	}
}

func outcomePlatform(p *v1.Platform) specs.Platform {
	return specs.Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
}

// An index in which no platform was patched must not be published as patched.
func TestIndexWithoutPatchedPlatform(t *testing.T) {
	failed := errors.New("update failed")
	skipped := fmt.Errorf("%w: requests (outside site-packages)", errNothingApplied)
	for _, tc := range []struct {
		name         string
		amd64, arm64 error
		ignore       bool
		layout       bool // --oci-dir instead of --push
		want         string
		published    bool
	}{
		{name: "current and failed", amd64: types.ErrNoUpdatesFound, arm64: failed, ignore: true, want: "no platform was patched: 1 of 2 failed"},
		{name: "current and failed, layout", amd64: types.ErrNoUpdatesFound, arm64: failed, ignore: true, layout: true, published: true},
		{name: "both failed", amd64: failed, arm64: failed, ignore: true, want: "all platform patches failed"},
		{name: "both failed, layout", amd64: failed, arm64: failed, ignore: true, layout: true, want: "all platform patches failed"},
		{name: "nothing applied", amd64: skipped, arm64: skipped, want: "linux/amd64: requests (outside site-packages); linux/arm64: requests"},
		{name: "current and nothing applied", amd64: types.ErrNoUpdatesFound, arm64: skipped, want: "none of the reported fixes could be applied"},
		{name: "failed and nothing applied", amd64: failed, arm64: skipped, ignore: true, want: "no platform was patched: 1 of 2 failed"},
		{name: "patched and nothing applied", arm64: skipped, published: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := pushOutcomeIndex(t, outcomeAMD64, outcomeARM64)
			stubPlatformPatcher(t, func(p *types.PatchPlatform) error {
				if p.Architecture == ARM64 {
					return tc.arm64
				}
				return tc.amd64
			})
			opts := outcomeOptions(image.ref)
			opts.IgnoreError = tc.ignore
			if tc.layout {
				opts.OCIDir = filepath.Join(t.TempDir(), "layout")
			} else {
				opts.Push = true
			}
			var err error
			output := captureStderr(t, func() { err = Patch(t.Context(), opts) })
			if errors.Is(tc.arm64, errNothingApplied) {
				assert.Contains(t, output, "Not Patched")
			}
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
				require.NotErrorIs(t, err, types.ErrNoUpdatesFound)
				patched, parseErr := name.ParseReference(image.ref + "-patched")
				require.NoError(t, parseErr)
				_, headErr := remote.Head(patched)
				require.Error(t, headErr, "no patched tag may exist")
				if tc.layout {
					assert.NoDirExists(t, opts.OCIDir)
				}
				return
			}
			require.NoError(t, err)
			if tc.published && !tc.layout {
				published := publishedIndex(t, image.ref+"-patched")
				assert.Equal(t, image.digests["linux/arm64"], published["linux/arm64"])
				assert.NotEqual(t, image.digests["linux/amd64"], published["linux/amd64"])
			}
		})
	}
}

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
		TargetPlatform: &types.PatchPlatform{Platform: outcomePlatform(&outcomeAMD64)},
		Updates: &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
			Name: "requests", Type: utils.PythonPackages, InstalledVersion: "2.31.0", FixedVersion: "2.31.1",
			PkgPath: "var/task/requests-2.31.0.dist-info/METADATA", VulnerabilityID: "CVE-1",
		}}},
	})
	require.ErrorIs(t, err, errNothingApplied)
	require.ErrorContains(t, err, "requests (")
}

func TestNothingAppliedError(t *testing.T) {
	osFix := unversioned.UpdatePackage{Name: "curl", FixedVersion: "2"}
	osNoFix := unversioned.UpdatePackage{Name: "zlib"}
	python := unversioned.UpdatePackage{Name: "requests", Type: utils.PythonPackages, FixedVersion: "2"}
	jar := unversioned.UpdatePackage{Name: "log4j", Type: "jar", FixedVersion: "2"}
	outcome := func(status unversioned.TargetOutcomeStatus) []unversioned.TargetOutcome {
		return []unversioned.TargetOutcome{{Name: "requests", Type: utils.PythonPackages, Status: status, Reason: "why"}}
	}
	manifest := func(osUpdates []unversioned.UpdatePackage, lang ...unversioned.UpdatePackage) *unversioned.UpdateManifest {
		return &unversioned.UpdateManifest{OSUpdates: osUpdates, LangUpdates: lang}
	}
	for _, tc := range []struct {
		name                string
		updates             *unversioned.UpdateManifest
		osErrs, langErrs    []string
		outcomes            []unversioned.TargetOutcome
		outcomePackageTypes []string
		want                string // "" if something was applied or there was nothing to apply
	}{
		{name: "no report"},
		{name: "no fixes", updates: manifest([]unversioned.UpdatePackage{osNoFix})},
		{name: "OS package applied", updates: manifest([]unversioned.UpdatePackage{osFix})},
		{name: "OS package failed", updates: manifest([]unversioned.UpdatePackage{osNoFix, osFix}), osErrs: []string{"curl"}, want: "could be applied: curl"},
		{name: "OS package failed, library applied", updates: manifest([]unversioned.UpdatePackage{osFix}, python), osErrs: []string{"curl"}, outcomes: outcome(unversioned.TargetStatusVerified)},
		{name: "library skipped", updates: manifest(nil, python), outcomes: outcome(unversioned.TargetStatusSkipped), want: "requests (why)"},
		{name: "library without outcome", updates: manifest(nil, python), outcomePackageTypes: []string{utils.PythonPackages}, want: "could be applied"},
		{name: "error list, applied", updates: manifest(nil, python)},
		{name: "error list, failed", updates: manifest(nil, python), langErrs: []string{"requests"}, want: "requests"},
		{name: "type without a manager", updates: manifest(nil, jar), want: "log4j (Copa cannot patch jar packages)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := nothingAppliedError(tc.updates, tc.osErrs, tc.langErrs, tc.outcomes, tc.outcomePackageTypes)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errNothingApplied)
			require.ErrorContains(t, err, tc.want)
		})
	}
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

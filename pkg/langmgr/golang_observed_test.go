package langmgr

import (
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

func observedTestManager(files map[string][]byte) *golangManager {
	reads := 0
	return &golangManager{config: &buildkit.Config{Client: &fakeGatewayClient{ref: &fakeGatewayReference{files: files, reads: &reads}}}}
}

// Another dependency can raise a module above the requested version, to one that
// lacks the fix of its own release branch.
func TestGoModuleOutcomeNamesTheVersionInUse(t *testing.T) {
	const advisory = "1.2.4, 1.3.2"
	goMod := func(version string) []byte {
		return []byte("module example.org/app\n\ngo 1.24.0\n\nrequire example.org/lib " + version + "\n")
	}
	for inUse, fixed := range map[string]bool{"v1.2.4": true, "v1.3.1": false, "v1.3.2": true} {
		t.Run(inUse, func(t *testing.T) {
			gm := observedTestManager(map[string][]byte{
				"/app/go.mod": goMod("v1.2.3"), "/workspace/go.mod": goMod(inUse),
			})
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, PkgPath: "app/go.mod", VulnerabilityID: "CVE-1",
				InstalledVersion: "v1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: advisory,
			}}}, false)
			require.NoError(t, err)
			outcomes := gm.LastTargetOutcomes()
			require.Len(t, outcomes, 1)
			assert.Equal(t, inUse, outcomes[0].ObservedVersion)
			assert.Equal(t, fixed, report.AdvisorySatisfied(utils.GoModules, advisory, outcomes[0].ObservedVersion))
		})
	}
}

func TestObservedGoModuleVersions(t *testing.T) {
	const module = "module example.org/app\n\ngo 1.22\n"
	for _, tt := range []struct {
		name, goMod, goSum, goWork string
		want                       []string
	}{
		{name: "requirement", goMod: module + "require example.org/lib v1.5.0\n", want: []string{"v1.5.0"}},
		{name: "replacement", goMod: module + "require example.org/lib v1.2.4\nreplace example.org/lib => example.org/lib v1.6.0\n", want: []string{"v1.6.0"}},
		{
			name: "workspace replacement", goMod: module + "require example.org/lib v1.2.4\n",
			goWork: "go 1.22\nuse .\nreplace example.org/lib => example.org/lib v1.7.0\n", want: []string{"v1.7.0"},
		},
		{name: "go.sum only", goMod: module, goSum: "example.org/lib v1.2.4 h1:a=\nexample.org/lib v1.3.0 h1:b=\n", want: []string{"v1.2.4", "v1.3.0"}},
		{
			name: "raised by a dependency that go.mod does not list", goMod: "module example.org/app\n\ngo 1.16\n\nrequire example.org/lib v1.2.4\n",
			goSum: "example.org/lib v1.2.4/go.mod h1:a=\nexample.org/lib v1.3.0 h1:b=\n", want: []string{"v1.2.4", "v1.3.0"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := observeGoModUpdates([]byte(tt.goMod), []byte(tt.goSum), goWorkReplaces(t, tt.goWork),
				unversioned.LangUpdatePackages{{Name: "example.org/lib", FixedVersion: "v1.2.4"}})
			require.NoError(t, err)
			assert.Equal(t, map[string][]string{"example.org/lib": tt.want}, got)
		})
	}
}

func TestWeakestGoVersion(t *testing.T) {
	update := &unversioned.UpdatePackage{Type: utils.GoBinary, AdvisoryFixedVersions: "1.2.4, 1.3.2"}
	assert.Equal(t, "v1.3.1", weakestGoVersion(update, []string{"v1.2.4", "v1.3.1", "v1.3.2"}))
	assert.Equal(t, "v1.2.4", weakestGoVersion(update, []string{"v1.3.2", "v1.2.4"}))
	assert.Equal(t, "v1.2.0", weakestGoVersion(&unversioned.UpdatePackage{}, []string{"v1.3.2", "v1.2.0"}))
}

// A go.work file governs modules below it wherever it is in the image.
func TestGoModuleBelowAWorkspace(t *testing.T) {
	goMod := []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.3\n")
	updated := []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n")
	const replace = "replace example.org/lib => ./localcopy\n"
	for _, tt := range []struct {
		name    string
		files   map[string]string
		wantErr string
	}{
		{name: "none"},
		{name: "replaces the module", files: map[string]string{"/srv/team/go.work": "go 1.24.0\nuse ./svc\n" + replace}, wantErr: "contents are unversioned"},
		{name: "further up", files: map[string]string{"/srv/go.work": "go 1.24.0\nuse ./team/svc\n" + replace}, wantErr: "contents are unversioned"},
		{name: "does not use the module", files: map[string]string{"/srv/team/go.work": "go 1.24.0\nuse ./other\n" + replace}},
		{name: "uses no module", files: map[string]string{"/srv/team/go.work": "go 1.24.0\n"}},
		{name: "the nearest one counts", files: map[string]string{
			"/srv/team/go.work": "go 1.24.0\nuse ./svc\n", "/srv/go.work": "go 1.24.0\nuse ./team/svc\n" + replace,
		}},
		{name: "malformed", files: map[string]string{"/srv/team/go.work": "use use use\n"}, wantErr: "failed to parse go.work"},
	} {
		for _, inImage := range []bool{false, true} {
			t.Run(tt.name, func(t *testing.T) {
				files := map[string][]byte{"/srv/team/svc/go.mod": goMod, "/workspace/go.mod": updated}
				if inImage {
					// The fake gateway does not run commands, so the module already has the update.
					files[goCheckFile], files["/srv/team/svc/go.mod"] = []byte("ok"), updated
				}
				for name, content := range tt.files {
					files[name] = []byte(content)
				}
				gm := observedTestManager(files)
				state := llb.Scratch()
				_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
					Name: "example.org/lib", Type: utils.GoModules, PkgPath: "srv/team/svc/go.mod",
					InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
				}}}, false)
				if tt.wantErr != "" {
					require.ErrorContains(t, err, tt.wantErr)
					assert.Equal(t, unversioned.TargetStatusFailed, gm.LastTargetOutcomes()[0].Status)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, unversioned.TargetStatusVerified, gm.LastTargetOutcomes()[0].Status)
			})
		}
	}
}

// A finding without a path concerns every module, in a workspace or not.
func TestModulesOutsideAWorkspaceAreVerified(t *testing.T) {
	member := []byte("module example.org/a\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n")
	for name, tt := range map[string]struct{ standalone, dir, wantErr string }{
		"up to date":          {standalone: "require example.org/lib v1.2.4\n", dir: "/opt/standalone"},
		"replaced":            {standalone: "require example.org/lib v1.2.4\nreplace example.org/lib => ./copy\n", dir: "/opt/standalone", wantErr: "contents are unversioned"},
		"not updated":         {standalone: "require example.org/lib v1.2.3\n", dir: "/opt/standalone", wantErr: "expected 1.2.4 or newer"},
		"in the module cache": {standalone: "require example.org/lib v1.2.3\n", dir: "/go/pkg/mod/example.org/b@v1.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			gm := observedTestManager(map[string][]byte{
				goCheckFile: []byte("ok"), goModDetectFile: []byte("/opt/ws/a " + tt.dir),
				"/opt/ws/go.work": []byte("go 1.24.0\nuse ./a\n"), "/opt/ws/a/go.mod": member,
				tt.dir + "/go.mod": []byte("module example.org/b\n\ngo 1.24.0\n\n" + tt.standalone),
			})
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
			}}}, false)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.Equal(t, unversioned.TargetStatusFailed, gm.LastTargetOutcomes()[0].Status)
		})
	}
}

// All members of a workspace are built with the highest version that one requires
// and with the replacements of all.
func TestWorkspaceMembersShareVersions(t *testing.T) {
	const advisory = "1.2.4, 1.3.2"
	for name, tt := range map[string]struct {
		sibling, want, wantErr string
	}{
		"lower":         {sibling: "require example.org/lib v1.2.0\n", want: "v1.2.4"},
		"without a fix": {sibling: "require example.org/lib v1.3.1\n", want: "v1.3.1"},
		"with a fix":    {sibling: "require example.org/lib v1.3.2\n", want: "v1.2.4"},
		"replaced":      {sibling: "require example.org/lib v1.2.4\nreplace example.org/lib => example.org/lib v1.3.1\n", want: "v1.3.1"},
		"local copy":    {sibling: "replace example.org/lib => ./copy\n", wantErr: "contents are unversioned"},
	} {
		for _, inImage := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				member := []byte("module example.org/a\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n")
				files := map[string][]byte{
					"/srv/go.work": []byte("go 1.24.0\nuse (\n./a\n./b\n)\n"), "/srv/a/go.mod": member, "/workspace/go.mod": member,
					"/srv/b/go.mod": []byte("module example.org/b\n\ngo 1.24.0\n\n" + tt.sibling),
				}
				if inImage {
					files[goCheckFile] = []byte("ok")
				}
				gm := observedTestManager(files)
				state := llb.Scratch()
				_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
					Name: "example.org/lib", Type: utils.GoModules, PkgPath: "srv/a/go.mod", InstalledVersion: "v1.2.3",
					FixedVersion: "1.2.4", AdvisoryFixedVersions: advisory, VulnerabilityID: "CVE-1",
				}}}, false)
				if tt.wantErr != "" {
					require.ErrorContains(t, err, tt.wantErr)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tt.want, gm.LastTargetOutcomes()[0].ObservedVersion)
			})
		}
	}
}

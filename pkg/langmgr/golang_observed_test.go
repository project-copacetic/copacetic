package langmgr

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/solver/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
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
				"/app/go.mod": goMod("v1.2.3"), "/src/app/go.mod": goMod(inUse),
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
				files := map[string][]byte{"/srv/team/svc/go.mod": goMod, "/src/srv/team/svc/go.mod": updated}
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
		sibling, want, wantErr, workspace string
	}{
		"lower":         {sibling: "require example.org/lib v1.2.0\n", want: "v1.2.4"},
		"without a fix": {sibling: "require example.org/lib v1.3.1\n", want: "v1.3.1"},
		"with a fix":    {sibling: "require example.org/lib v1.3.2\n", want: "v1.2.4"},
		"replaced":      {sibling: "require example.org/lib v1.2.4\nreplace example.org/lib => example.org/lib v1.3.1\n", want: "v1.3.1"},
		"replaces a version that a dependency can require": {
			sibling: "require example.org/net v0.43.0\nreplace example.org/lib v1.5.0 => example.org/lib v1.2.0\n", wantErr: "expected 1.2.4 or newer",
		},
		"replaces a lower version": {sibling: "replace example.org/lib v1.2.0 => example.org/lib v1.1.0\n", want: "v1.2.4"},
		"local copy":               {sibling: "replace example.org/lib => ./copy\n", wantErr: "contents are unversioned"},
		"overridden by go.work": {
			sibling: "replace example.org/lib v1.5.0 => ./copy\n", workspace: "replace example.org/lib => example.org/lib v1.3.2\n", want: "v1.2.4",
		},
		"another version in go.work": {
			sibling: "replace example.org/lib v1.5.0 => ./copy\n", workspace: "replace example.org/lib v1.6.0 => example.org/lib v1.3.2\n", wantErr: "contents are unversioned",
		},
	} {
		for _, inImage := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				member := []byte("module example.org/a\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n")
				files := map[string][]byte{
					"/srv/go.work": []byte("go 1.24.0\nuse (\n./a\n./b\n)\n" + tt.workspace), "/srv/a/go.mod": member, "/src/srv/a/go.mod": member,
					"/srv/b/go.mod": []byte("module example.org/b\n\ngo 1.24.0\n\n" + tt.sibling),
				}
				if tt.sibling == "" {
					files["/srv/b/go.mod"] = []byte("module example.org/lib\n\ngo 1.24.0\n")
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

// With --ignore-errors, an outcome is what the final image has: a failed module
// neither lends its rejected updates to others nor takes theirs away.
func TestIgnoredGoModuleFailures(t *testing.T) {
	goMod := func(requirements string) []byte {
		return []byte("module example.org/m\n\ngo 1.24.0\n\n" + requirements)
	}
	const uuid, text = "require example.org/uuid v1.6.0\n", "require example.org/text v0.3.8\n"
	update := func(name, installed, fixed string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: "example.org/" + name, Type: utils.GoModules, InstalledVersion: installed, FixedVersion: fixed}
	}
	for name, tt := range map[string]struct {
		files map[string][]byte
		want  map[string]unversioned.TargetOutcomeStatus
	}{
		"a workspace member lacks what another module has": {
			files: map[string][]byte{
				"/app/a/go.mod": goMod("require example.org/uuid v1.3.0\n"), "/app/b/go.mod": goMod(text + "replace example.org/text => ./text\n"),
				"/srv/solo/go.mod": goMod(uuid),
			},
			want: map[string]unversioned.TargetOutcomeStatus{"example.org/uuid": unversioned.TargetStatusFailed, "example.org/text": unversioned.TargetStatusFailed},
		},
		"another module fails for its own reason": {
			files: map[string][]byte{
				"/app/a/go.mod": goMod(uuid), "/app/b/go.mod": goMod(""), "/srv/solo/go.mod": goMod(text + "replace example.org/text => ./text\n"),
			},
			want: map[string]unversioned.TargetOutcomeStatus{"example.org/uuid": unversioned.TargetStatusVerified, "example.org/text": unversioned.TargetStatusFailed},
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{
				goCheckFile: []byte("ok"), goModDetectFile: []byte("/app/a /app/b /srv/solo"), "/app/go.work": []byte("go 1.24.0\nuse (\n./a\n./b\n)\n"),
			}
			for file, content := range tt.files {
				files[file] = content
			}
			gm := observedTestManager(files)
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{
				update("uuid", "v1.3.0", "1.6.0"), update("text", "v0.3.7", "0.3.8"),
			}}, true)
			require.NoError(t, err)
			got := map[string]unversioned.TargetOutcomeStatus{}
			for _, outcome := range gm.LastTargetOutcomes() {
				got[outcome.Name] = outcome.Status
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// A workspace can use modules outside its own directory, and is the only place
// that names them if the search finds others first.
func TestWorkspaceMembersElsewhere(t *testing.T) {
	goMod := func(version string) []byte {
		return []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib " + version + "\n")
	}
	for _, tt := range []struct {
		name, path string
		files      map[string][]byte
		inImage    bool
		want       unversioned.TargetOutcomeStatus
	}{
		{name: "sibling directory", path: "svc/go.mod", inImage: true, want: unversioned.TargetStatusVerified, files: map[string][]byte{
			"/app/go.work": []byte("go 1.24.0\nuse ../svc\n"), "/svc/go.mod": goMod("v1.2.4"),
		}},
		{name: "sibling directory, tooling", path: "svc/go.mod", want: unversioned.TargetStatusVerified, files: map[string][]byte{
			"/app/go.work": []byte("go 1.24.0\nuse ../svc\n"), "/svc/go.mod": goMod("v1.2.3"), "/src/svc/go.mod": goMod("v1.2.4"),
		}},
		{name: "in two workspaces", path: "svc/go.mod", want: unversioned.TargetStatusFailed, files: map[string][]byte{
			"/app/go.work": []byte("go 1.24.0\nuse ../svc\nreplace example.org/lib => example.org/lib v1.2.3\n"),
			"/svc/go.work": []byte("go 1.24.0\nuse .\n"), "/svc/go.mod": goMod("v1.2.3"), "/src/svc/go.mod": goMod("v1.2.4"),
		}},
		{name: "not found by the search", want: unversioned.TargetStatusFailed, inImage: true, files: map[string][]byte{
			goModDetectFile: []byte("/opt/app"), "/opt/app/go.mod": goMod("v1.2.4"),
			"/app/go.work": []byte("go 1.24.0\nuse ./svc\n"), "/app/svc/go.mod": goMod("v1.2.3"),
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.inImage {
				tt.files[goCheckFile] = []byte("ok")
			}
			gm := observedTestManager(tt.files)
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, PkgPath: tt.path, InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
			}}}, true)
			require.NoError(t, err)
			assert.Equal(t, tt.want, gm.LastTargetOutcomes()[0].Status)
		})
	}
}

// Without Go in the image, one module that cannot be updated leaves the others.
func TestIgnoredToolingFailureKeepsOtherModules(t *testing.T) {
	goMod := func(version, more string) []byte {
		return []byte("module example.org/m\n\ngo 1.24.0\n\nrequire example.org/lib " + version + "\n" + more)
	}
	files := map[string][]byte{
		"/srv/a/go.mod": goMod("v1.2.3", ""), "/srv/broken/go.mod": goMod("v1.2.4", "replace example.org/lib => ./lib\n"),
		"/src/srv/a/go.mod": goMod("v1.2.4", ""), "/src/srv/broken/go.mod": goMod("v1.2.4", "replace example.org/lib => ./lib\n"),
	}
	update := func(dir string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: "example.org/lib", Type: utils.GoModules, PkgPath: dir + "/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4"}
	}
	manifest := &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{update("srv/broken"), update("srv/a")}}
	files["/srv/go.work"] = []byte("go 1.24.0\nuse ./broken\nreplace example.org/lib => ./lib\n")

	gm := observedTestManager(files)
	state := llb.Scratch()
	_, _, err := gm.InstallUpdates(t.Context(), &state, manifest, false)
	require.ErrorContains(t, err, "contents are unversioned")

	_, _, err = gm.InstallUpdates(t.Context(), &state, manifest, true)
	require.NoError(t, err)
	got := map[string]unversioned.TargetOutcomeStatus{}
	for _, outcome := range gm.LastTargetOutcomes() {
		got[outcome.PkgPath] = outcome.Status
	}
	assert.Equal(t, map[string]unversioned.TargetOutcomeStatus{
		"srv/broken/go.mod": unversioned.TargetStatusFailed, "srv/a/go.mod": unversioned.TargetStatusVerified,
	}, got)
}

// The vendored sources of a workspace are next to its go.work file.
func TestWorkspaceVendorDirectoryIsUpdated(t *testing.T) {
	goMod := func(version string) []byte {
		return []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib " + version + "\n")
	}
	for _, tt := range []struct{ vendored, inImage bool }{{vendored: true}, {}, {vendored: true, inImage: true}, {inImage: true}} {
		vendored := tt.vendored
		files := map[string][]byte{
			"/app/go.work": []byte("go 1.24.0\nuse ./svc\n"), "/app/svc/go.mod": goMod("v1.2.3"), "/src/app/svc/go.mod": goMod("v1.2.4"),
		}
		if vendored {
			files["/app/vendor/modules.txt"] = []byte("## workspace\n")
			files[stagedGoPath("/app/vendor/modules.txt")] = []byte("## workspace\n")
		}
		if tt.inImage {
			// Go updates the module through its nearest workspace, and /app is another one.
			files[goCheckFile] = []byte("ok")
			files["/app/svc/go.work"], files["/app/svc/go.mod"] = []byte("go 1.24.0\nuse .\n"), goMod("v1.2.4")
		}
		gm := observedTestManager(files)
		image := llb.Image("app")
		state, _, err := gm.InstallUpdates(t.Context(), &image, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
			Name: "example.org/lib", Type: utils.GoModules, PkgPath: "app/svc/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
		}}}, false)
		require.NoError(t, err)
		definition, err := state.Marshal(t.Context())
		require.NoError(t, err)
		commands, removed := "", false
		for _, encoded := range definition.Def {
			var op pb.Op
			require.NoError(t, op.UnmarshalVT(encoded))
			if exec := op.GetExec(); exec != nil {
				commands += exec.Meta.Cwd + ": " + strings.Join(exec.Meta.Args, " ") + "\n"
			}
			for _, action := range op.GetFile().GetActions() {
				removed = removed || action.GetRm().GetPath() == "/app/vendor"
			}
		}
		assert.Equal(t, vendored, strings.Contains(commands, "/copa-go/src/app: sh -c go work vendor"), commands)
		assert.Equal(t, vendored, removed)
	}
}

// Metadata that cannot be read stops only the modules that depend on it.
func TestUnreadableGoMetadataKeepsOtherModules(t *testing.T) {
	const good = "module example.org/m\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"
	for name, files := range map[string]map[string]string{
		"malformed go.mod": {"/srv/bad/go.mod": "module"},
		"missing go.mod":   {},
		"malformed go.work": {
			"/srv/bad/go.mod": good, "/srv/bad/go.work": "use (",
		},
		"malformed go.mod of another workspace member": {
			"/srv/bad/go.mod": good, "/srv/bad/go.work": "go 1.24.0\nuse (\n.\n./member\n)\n", "/srv/bad/member/go.mod": "module",
		},
	} {
		t.Run(name, func(t *testing.T) {
			content := map[string][]byte{goCheckFile: []byte("ok"), "/srv/good/go.mod": []byte(good)}
			for file, data := range files {
				content[file] = []byte(data)
			}
			update := func(dir string) unversioned.UpdatePackage {
				return unversioned.UpdatePackage{Name: "example.org/lib", Type: utils.GoModules, PkgPath: dir + "/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4"}
			}
			manifest := &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{update("srv/bad"), update("srv/good")}}
			gm := observedTestManager(content)
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, manifest, false)
			require.Error(t, err)

			_, _, err = gm.InstallUpdates(t.Context(), &state, manifest, true)
			require.NoError(t, err)
			got := map[string]unversioned.TargetOutcomeStatus{}
			for _, outcome := range gm.LastTargetOutcomes() {
				got[outcome.PkgPath] = outcome.Status
			}
			assert.Equal(t, map[string]unversioned.TargetOutcomeStatus{
				"srv/bad/go.mod": unversioned.TargetStatusFailed, "srv/good/go.mod": unversioned.TargetStatusVerified,
			}, got)
		})
	}
}

// A build can start in every workspace that uses a module, wherever it is.
func TestEveryWorkspaceIsVerified(t *testing.T) {
	for name, tt := range map[string]struct {
		second string
		want   unversioned.TargetOutcomeStatus
	}{
		"second workspace has the fix": {"", unversioned.TargetStatusVerified},
		"second workspace replaces it": {"replace example.org/lib => example.org/lib v1.2.3\n", unversioned.TargetStatusFailed},
		// A dependency can raise the version to one that is replaced.
		"replacement on another branch": {"replace example.org/lib v1.5.0 => example.org/lib v1.3.1\n", unversioned.TargetStatusFailed},
		"replacement with the fix":      {"replace example.org/lib v1.5.0 => example.org/lib v1.3.2\n", unversioned.TargetStatusVerified},
	} {
		t.Run(name, func(t *testing.T) {
			gm := observedTestManager(map[string][]byte{
				goCheckFile:    []byte("ok"),
				"/app/go.work": []byte("go 1.24.0\nuse ../svc\n"), "/opt/app/go.work": []byte("go 1.24.0\nuse ../../svc\n" + tt.second),
				"/svc/go.mod": []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"),
			})
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, PkgPath: "svc/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4, 1.3.2",
			}}}, true)
			require.NoError(t, err)
			assert.Equal(t, tt.want, gm.LastTargetOutcomes()[0].Status)
		})
	}
}

// A module before go 1.17 does not list what its dependencies require. In a workspace,
// that can raise the version of another member's module.
func TestWorkspaceVersionThatNoMemberLists(t *testing.T) {
	const built = "example.org/lib v1.3.1 h1:x=\n"
	for name, tt := range map[string]struct{ goVersion, goSum, workSum, replace, observed string }{
		"in go.sum":                  {goVersion: "1.16", goSum: built, observed: "v1.3.1"},
		"in go.work.sum":             {goVersion: "1.16", workSum: built, observed: "v1.3.1"},
		"with the fix":               {goVersion: "1.16", goSum: "example.org/lib v1.3.2 h1:x=\n", observed: "v1.2.4"},
		"only its go.mod file":       {goVersion: "1.16", goSum: "example.org/lib v1.3.1/go.mod h1:x=\n", observed: "v1.2.4"},
		"replaced for all versions":  {goVersion: "1.16", goSum: built, replace: "replace example.org/lib => example.org/lib v1.2.5\n", observed: "v1.2.4"},
		"module that lists them all": {goVersion: "1.24.0", goSum: built, observed: "v1.2.4"},
	} {
		t.Run(name, func(t *testing.T) {
			gm := observedTestManager(map[string][]byte{
				goCheckFile: []byte("ok"), "/app/go.work": []byte("go 1.24.0\nuse (\n./a\n./b\n)\n" + tt.replace), "/app/go.work.sum": []byte(tt.workSum),
				"/app/a/go.mod": []byte("module example.org/a\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"),
				"/app/b/go.mod": []byte("module example.org/b\n\ngo " + tt.goVersion + "\n\nrequire example.org/dep v1.0.0\n"), "/app/b/go.sum": []byte(tt.goSum),
			})
			state := llb.Scratch()
			const advisory = "1.2.4, 1.3.2"
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, PkgPath: "app/a/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: advisory,
			}}}, true)
			require.NoError(t, err)
			require.Len(t, gm.LastTargetOutcomes(), 1)
			got := gm.LastTargetOutcomes()[0].ObservedVersion
			assert.Equal(t, tt.observed, got)
			assert.Equal(t, tt.observed != "v1.3.1", report.AdvisorySatisfied(utils.GoModules, advisory, got))
		})
	}
}

// A member can have a vendor directory for builds without the workspace.
func TestVendorDirectoryOfWorkspaceMemberIsUpdated(t *testing.T) {
	gm := observedTestManager(map[string][]byte{
		goCheckFile: []byte("ok"), "/app/go.work": []byte("go 1.24.0\nuse (\n./svc\n./other\n)\n"),
		"/app/svc/go.mod":             []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"),
		"/app/other/go.mod":           []byte("module example.org/other\n\ngo 1.24.0\n"),
		"/app/svc/vendor/modules.txt": []byte("# example.org/lib v1.2.4\n"), "/app/other/vendor/modules.txt": []byte("# example.org/x v1.0.0\n"),
	})
	image := llb.Image("app")
	state, _, err := gm.InstallUpdates(t.Context(), &image, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
		Name: "example.org/lib", Type: utils.GoModules, PkgPath: "app/svc/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
	}}}, false)
	require.NoError(t, err)
	definition, err := state.Marshal(t.Context())
	require.NoError(t, err)
	var vendored []string
	for _, encoded := range definition.Def {
		var op pb.Op
		require.NoError(t, op.UnmarshalVT(encoded))
		if exec := op.GetExec(); exec != nil && strings.Contains(strings.Join(exec.Meta.Args, " "), " vendor && ") {
			command, _, _ := strings.Cut(exec.Meta.Args[2], " && ")
			vendored = append(vendored, exec.Meta.Cwd+": "+command)
		}
	}
	assert.Equal(t, []string{"/app/svc: GOWORK=off go mod vendor"}, vendored)
}

// Files from the image must not replace the tools, whatever their path or a symlink says.
func TestGoStageKeepsImageFilesOutOfTheTooling(t *testing.T) {
	for _, dir := range []string{"/app", "/../../usr/local/go", "../../usr/local/go", "/app/../../../usr/local/go"} {
		assert.True(t, strings.HasPrefix(stagedGoPath(dir), "/src/"), stagedGoPath(dir))
	}

	const outside = "/../../usr/local/go"
	goMod := func(version string) []byte {
		return []byte("module example.org/m\n\ngo 1.24.0\n\nrequire example.org/lib " + version + "\nreplace example.org/x => " + outside + "\n")
	}
	gm := observedTestManager(map[string][]byte{
		"/app/go.mod": goMod("v1.2.3"), "/src/app/go.mod": goMod("v1.2.4"), "/usr/local/go/go.mod": []byte("module example.org/x\n"),
		"/app/vendor/modules.txt": []byte("# example.org/lib v1.2.3\n"),
	})
	image := llb.Image("app")
	state, _, err := gm.InstallUpdates(t.Context(), &image, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
		Name: "example.org/lib", Type: utils.GoModules, PkgPath: "app/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
	}}}, false)
	require.NoError(t, err)
	definition, err := state.Marshal(t.Context())
	require.NoError(t, err)
	ops := map[string]*pb.Op{}
	for _, encoded := range definition.Def {
		var op pb.Op
		require.NoError(t, op.UnmarshalVT(encoded))
		ops[digest.FromBytes(encoded).String()] = &op
	}
	commands := 0
	for _, op := range ops {
		exec := op.GetExec()
		if exec == nil || !strings.HasPrefix(exec.Meta.Cwd, goStagePath) {
			continue
		}
		commands++
		for _, mount := range exec.Mounts {
			if mount.Dest == "/" {
				assert.Contains(t, ops[op.Inputs[mount.Input].Digest].GetSource().GetIdentifier(), "golang", "every command gets the tools unchanged")
			}
		}
	}
	assert.Equal(t, 2, commands)
}

// A build can start in a workspace that is found only above a member of another one.
func TestWorkspaceAboveAMemberIsVerified(t *testing.T) {
	for name, tt := range map[string]struct {
		replace string
		want    unversioned.TargetOutcomeStatus
	}{
		"same version":  {"", unversioned.TargetStatusVerified},
		"older version": {"replace example.org/lib => example.org/lib v1.2.3\n", unversioned.TargetStatusFailed},
	} {
		t.Run(name, func(t *testing.T) {
			gm := observedTestManager(map[string][]byte{
				"/app/go.work": []byte("go 1.24.0\nuse ../svc\n"), "/svc/go.work": []byte("go 1.24.0\nuse .\n" + tt.replace),
				"/svc/go.mod": []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.3\n"), "/app/go.mod": []byte("module example.org/app\n\ngo 1.24.0\n"),
				"/src/svc/go.mod": []byte("module example.org/svc\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"),
				goModDetectFile:   []byte("/app\n"),
			})
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
				Name: "example.org/lib", Type: utils.GoModules, InstalledVersion: "v1.2.3", FixedVersion: "1.2.4",
			}}}, true)
			require.NoError(t, err)
			assert.Equal(t, tt.want, gm.LastTargetOutcomes()[0].Status)
		})
	}
}

// A fix that only the workspace has is missing in a build without the workspace.
func TestModuleNeedsTheFixWithoutItsWorkspace(t *testing.T) {
	target := goVerifyTarget{
		goModPath: "/app/go.mod", beforeGoModData: []byte("module example.org/app\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.3\n"),
		workReplaces: []*modfile.Replace{{Old: module.Version{Path: "example.org/lib"}, New: module.Version{Path: "example.org/lib", Version: "v1.2.4"}}},
		updates:      unversioned.LangUpdatePackages{{Name: "example.org/lib", FixedVersion: "1.2.4"}},
	}
	commands, err := goGetCommands([]goVerifyTarget{target})
	require.NoError(t, err)
	assert.Equal(t, []string{"go get example.org/lib@v1.2.4"}, commands)
	require.Error(t, target.verify(target.beforeGoModData, nil, target.updates))
	require.NoError(t, target.verify([]byte("module example.org/app\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n"), nil, target.updates))
}

// failingVendorClient fails every solve that has to update a vendor directory.
type failingVendorClient struct{ fakeGatewayClient }

func (c *failingVendorClient) Solve(ctx context.Context, req gwclient.SolveRequest) (*gwclient.Result, error) { //nolint:gocritic // interface signature
	for _, raw := range req.Definition.Def {
		var op pb.Op
		if err := op.UnmarshalVT(raw); err != nil {
			return nil, err
		}
		if exec := op.GetExec(); exec != nil && strings.Contains(strings.Join(exec.Meta.Args, " "), "go mod vendor") {
			return nil, errors.New("exit code 1")
		}
	}
	return c.fakeGatewayClient.Solve(ctx, req)
}

// The go.mod file can name the fixed version while the vendor directory has an older one.
func TestFailedVendorUpdateIsNotVerified(t *testing.T) {
	goMod := []byte("module example.org/m\n\ngo 1.24.0\n\nrequire example.org/lib v1.2.4\n")
	for _, inImage := range []bool{false, true} {
		t.Run(fmt.Sprintf("inImage=%t", inImage), func(t *testing.T) {
			files := map[string][]byte{
				"/srv/a/go.mod": goMod, "/src/srv/a/go.mod": goMod, "/srv/b/go.mod": goMod, "/src/srv/b/go.mod": goMod,
				"/srv/a/vendor/modules.txt": []byte("# example.org/lib v1.2.3\n"),
			}
			if inImage {
				files[goCheckFile] = []byte("ok")
			}
			reads := 0
			gm := &golangManager{config: &buildkit.Config{Client: &failingVendorClient{fakeGatewayClient{ref: &fakeGatewayReference{files: files, reads: &reads}}}}}
			update := func(dir string) unversioned.UpdatePackage {
				return unversioned.UpdatePackage{Name: "example.org/lib", Type: utils.GoModules, PkgPath: dir + "/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4"}
			}
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{update("srv/a"), update("srv/b")}}, true)
			require.NoError(t, err)
			got := map[string]unversioned.TargetOutcomeStatus{}
			for _, outcome := range gm.LastTargetOutcomes() {
				got[outcome.PkgPath] = outcome.Status
			}
			assert.Equal(t, map[string]unversioned.TargetOutcomeStatus{
				"srv/a/go.mod": unversioned.TargetStatusFailed, "srv/b/go.mod": unversioned.TargetStatusVerified,
			}, got)
		})
	}
}

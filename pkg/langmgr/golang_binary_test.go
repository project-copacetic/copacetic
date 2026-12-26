package langmgr

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/provenance"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRevision = "0123456789abcdef0123456789abcdef01234567"

// goBinaryRow is a report row about a binary.
func goBinaryRow(id, pkgPath, name, installed, fixed string) unversioned.UpdatePackage {
	return unversioned.UpdatePackage{
		Name: name, InstalledVersion: installed, FixedVersion: fixed, VulnerabilityID: id,
		Type: utils.GoBinary, Class: utils.LangPackages, PkgPath: pkgPath,
	}
}

func testTarget(path, goVersion, mainModule string, deps map[string]string) *goBinaryTarget {
	return &goBinaryTarget{
		path: path, modules: map[string]string{},
		info: &provenance.BinaryInfo{Path: path, GoVersion: goVersion, ModulePath: mainModule, Main: mainModule + "@(devel)", Dependencies: deps},
	}
}

func TestPlanGoBinaryFixes(t *testing.T) {
	const lib = "github.com/some/lib"
	tests := []struct {
		name        string
		level       string
		rows        unversioned.LangUpdatePackages
		wantModules map[string]map[string]string
		wantStdlib  map[string]string
		wantSkipped []string
	}{
		{
			name: "each binary gets the version its own findings ask for",
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("CVE-X", "usr/bin/a", lib, "v1.2.3", "1.2.4"),
				goBinaryRow("CVE-Y", "usr/bin/b", lib, "v1.2.1", "1.2.2"),
			},
			wantModules: map[string]map[string]string{"/usr/bin/a": {lib: "v1.2.4"}, "/usr/bin/b": {lib: "v1.2.2"}},
		},
		{
			name: "highest version wins within a binary in any order",
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("CVE-X", "usr/bin/b", lib, "v1.2.1", "1.2.9"),
				goBinaryRow("CVE-Y", "usr/bin/b", lib, "v1.2.1", "1.2.2"),
			},
			wantModules: map[string]map[string]string{"/usr/bin/b": {lib: "v1.2.9"}},
		},
		{
			name: "a pathless row is about the binaries with the reported version",
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("CVE-X", "", lib, "1.2.1", "1.2.2"),
			},
			wantModules: map[string]map[string]string{"/usr/bin/b": {lib: "v1.2.2"}},
		},
		{
			name: "versions are normalized for go.mod",
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("CVE-X", "usr/bin/a", "github.com/docker/docker", "v24.0.0+incompatible", "28.0.0"),
			},
			wantModules: map[string]map[string]string{"/usr/bin/a": {"github.com/docker/docker": "v28.0.0+incompatible"}},
		},
		{
			name: "rows that cannot be applied say why",
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("1", "usr/bin/a", "k8s.io/kubernetes", "v1.30.1", "1.30.2"),
				goBinaryRow("2", "usr/bin/a", "github.com/org/a", "v1.0.0", "1.0.1"),
				goBinaryRow("3", "usr/bin/a", "github.com/not/linked", "v1.0.0", "1.0.1"),
				goBinaryRow("4", "usr/bin/a", lib, "v1.2.0", "1.2.3"),
				goBinaryRow("5", "srv/missing", lib, "v1.2.0", "1.2.3"),
			},
			wantSkipped: []string{"careful version coordination", "main module", "does not contain", "already contains v1.2.3", "not found"},
		},
		{
			name:  "stdlib findings parse vendor and prerelease versions",
			level: utils.PatchTypeMinor,
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("1", "usr/bin/a", "stdlib", "v1.21.5", "1.21.9"),
				goBinaryRow("2", "usr/bin/b", "stdlib", "v1.22rc1", "1.22.2"),
			},
			wantStdlib: map[string]string{"/usr/bin/a": "go1.21.9", "/usr/bin/b": "go1.22.2"},
		},
		{
			name:  "patch does not leave the minor version",
			level: utils.PatchTypePatch,
			rows: unversioned.LangUpdatePackages{
				goBinaryRow("1", "usr/bin/a", "stdlib", "v1.21.5", "1.22.2"),
			},
			wantSkipped: []string{"--toolchain-patch-level=minor"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			targets := []*goBinaryTarget{
				testTarget("/usr/bin/a", "go1.21.5 X:boringcrypto", "github.com/org/a", map[string]string{
					lib: "v1.2.3", "k8s.io/kubernetes": "v1.30.1", "github.com/docker/docker": "v24.0.0+incompatible",
				}),
				testTarget("/usr/bin/b", "go1.22rc1", "github.com/org/b", map[string]string{lib: "v1.2.1"}),
			}
			fixes := planGoBinaryFixes(tt.rows, targets, tt.level)

			var skipped []string
			for _, f := range fixes {
				if f.skipped != "" {
					assert.Empty(t, f.targets)
					skipped = append(skipped, f.skipped)
				}
			}
			require.Len(t, skipped, len(tt.wantSkipped), "%v", skipped)
			for i, want := range tt.wantSkipped {
				assert.Contains(t, skipped[i], want)
			}
			for _, target := range targets {
				want := tt.wantModules[target.path]
				if want == nil {
					want = map[string]string{}
				}
				assert.Equal(t, want, target.modules, target.path)
				assert.Equal(t, tt.wantStdlib[target.path], target.stdlib, target.path)
			}
		})
	}
}

func TestGoSourceHints(t *testing.T) {
	binary := func(path, mainModule, version, revision string) *provenance.BinaryInfo {
		b := &provenance.BinaryInfo{Path: path, ModulePath: "command-line-arguments", VCS: map[string]string{}}
		if mainModule != "" {
			b.ModulePath, b.Main = mainModule, mainModule+"@"+version
		}
		if revision != "" {
			b.VCS["vcs.revision"] = revision
		}
		return b
	}
	server := binary("/app/server", "github.com/org/app", "(devel)", "")
	gosu := binary("/usr/bin/gosu", "github.com/tianon/gosu", "(devel)", testRevision)
	plainGosu := binary("/usr/bin/gosu", "github.com/tianon/gosu", "(devel)", "")
	vanity := binary("/app/vanity", "example.com/app", "(devel)", "")
	fork := binary("/app/fork", "github.com/upstream/app", "(devel)", "")
	unknown := binary("/app/unknown", "", "", "")
	unknown2 := binary("/app/unknown2", "", "", "")
	released := binary("/usr/bin/gosu", "github.com/tianon/gosu", "v1.14.0", "")

	const appURL = "https://github.com/org/app@v1.0.0"
	type binaries = []*provenance.BinaryInfo
	label := map[string]string{ociAnnotationSource: "https://github.com/Org/App.git", ociAnnotationRevision: testRevision}
	labeled := goSourceHints{labels: label, sourceLabel: label[ociAnnotationSource], imageRef: "app:1.0.0"}
	tests := []struct {
		name      string
		hints     goSourceHints
		declared  string // module path in the hinted repository
		binaries  []*provenance.BinaryInfo
		wantURL   bool // for the first binary
		wantImage bool
	}{
		{name: "url names the binary's repository", hints: goSourceHints{vcsURL: appURL}, binaries: binaries{server, gosu}, wantURL: true},
		{name: "url is about another binary", hints: goSourceHints{vcsURL: appURL}, declared: "github.com/org/app", binaries: binaries{gosu, server}},
		{name: "url is about another binary without a commit", hints: goSourceHints{vcsURL: appURL}, declared: "github.com/org/app", binaries: binaries{plainGosu}},
		{name: "vanity import path declared by the repository", hints: goSourceHints{vcsURL: appURL}, declared: "example.com/app", binaries: binaries{vanity, gosu}, wantURL: true},
		{name: "vanity import path not declared by the repository", hints: goSourceHints{vcsURL: appURL}, declared: "example.com/other", binaries: binaries{vanity}},
		{name: "fork keeps the upstream module path", hints: goSourceHints{vcsURL: appURL}, declared: "github.com/upstream/app", binaries: binaries{fork}, wantURL: true},
		{name: "only unidentified binary", hints: goSourceHints{vcsURL: appURL}, binaries: binaries{unknown, gosu}, wantURL: true},
		{name: "two unidentified binaries", hints: goSourceHints{vcsURL: appURL}, binaries: binaries{unknown, unknown2}},
		{name: "unidentified binary next to the url's own", hints: goSourceHints{vcsURL: appURL}, binaries: binaries{unknown, server}},

		{name: "label names the binary's repository", hints: labeled, binaries: binaries{server, gosu}, wantImage: true},
		{name: "label with a tag of another release", hints: goSourceHints{sourceLabel: "https://github.com/tianon/gosu", imageRef: "gosu:1.17.0"}, binaries: binaries{released}},
		{name: "label is about another binary", hints: labeled, binaries: binaries{plainGosu, server}},

		{name: "tag of an image with one program", hints: goSourceHints{imageRef: "docker.io/x/y:1.0.0"}, binaries: binaries{server}, wantImage: true},
		{name: "tag of an image named after the binary's repository", hints: goSourceHints{imageRef: "docker.io/x/app:1.0.0"}, binaries: binaries{server, gosu}, wantImage: true},
		{name: "tag of an image named after another binary", hints: goSourceHints{imageRef: "docker.io/x/app:1.0.0"}, binaries: binaries{plainGosu, server}},
		{name: "tag of an image named after nothing in it", hints: goSourceHints{imageRef: "docker.io/x/y:1.0.0"}, binaries: binaries{server, plainGosu}},
		{name: "binary records another release than the tag", hints: goSourceHints{imageRef: "docker.io/x/gosu:1.17.0"}, binaries: binaries{released}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &goSourceResolver{hints: tt.hints, binaries: tt.binaries, declaredModule: func(string, string) string { return tt.declared }}
			got := r.hintsFor(tt.binaries[0])
			assert.Equal(t, tt.wantURL, got.vcsURL != "")
			assert.Equal(t, tt.wantImage, got.imageRef != "")
			assert.Equal(t, tt.wantImage, got.sourceLabel == tt.hints.sourceLabel && got.imageRef != "")
		})
	}
}

// fakeGoBuildClient answers binary detection with detected and each rebuild with
// what `go version -m` says about the new binary, by binary name. A rebuild
// without an entry fails.
type fakeGoBuildClient struct {
	gwclient.Client
	detected string
	rebuilt  map[string]string
	builds   []string
	scanned  []string // paths that detection got from the report
}

func (c *fakeGoBuildClient) Solve(_ context.Context, req gwclient.SolveRequest) (*gwclient.Result, error) { //nolint:gocritic // interface signature
	files := map[string][]byte{"/copa-detect/binaries.txt": []byte(c.detected)}
	name, merges := "", false
	for _, raw := range req.Definition.Def {
		var op pb.Op
		if err := op.UnmarshalVT(raw); err != nil {
			return nil, err
		}
		merges = merges || op.GetMerge() != nil
		if exec := op.GetExec(); exec != nil {
			if i := slices.Index(exec.Meta.Args, "copa-detect"); i >= 0 {
				c.scanned = exec.Meta.Args[i+1:]
			}
			if i := slices.Index(exec.Meta.Args, "/tmp/copa_discover_build.sh"); i >= 0 {
				name = exec.Meta.Args[i+1]
			}
		}
	}
	// Merging the new binary into the image includes the build, which has already run.
	if name != "" && !merges {
		c.builds = append(c.builds, name)
		info, ok := c.rebuilt[name]
		if !ok {
			return nil, fmt.Errorf("exit code 1")
		}
		files[provenance.RebuiltInfoFile] = []byte("=== BINARY: /output/" + name + " ===\n" + info)
	}
	reads := 0
	result := gwclient.NewResult()
	result.SetRef(&fakeGatewayReference{files: files, reads: &reads})
	return result, nil
}

func detectedGoBinary(path, goVersion, mainModule, deps string) string {
	return "=== BINARY: " + path + " ===\n/target" + path + ": " + goBinaryInfo(goVersion, mainModule, deps) +
		"\tbuild\tCGO_ENABLED=0\n\tbuild\tvcs.revision=" + testRevision + "\n\n"
}

func goBinaryInfo(goVersion, mainModule, deps string) string {
	info := goVersion + "\n\tpath\t" + mainModule + "\n\tmod\t" + mainModule + "\t(devel)\n"
	for _, dep := range strings.Fields(deps) {
		name, version, _ := strings.Cut(dep, "@")
		info += "\tdep\t" + name + "\t" + version + "\th1:x=\n"
	}
	return info
}

func outcomesByID(updates unversioned.LangUpdatePackages, outcomes []unversioned.TargetOutcome) map[string]string {
	got := make(map[string]string)
	for _, u := range updates {
		for _, o := range outcomes {
			if o.Name == u.Name && o.PkgPath == u.PkgPath && o.InstalledVersion == u.InstalledVersion && o.Type == u.Type {
				got[u.VulnerabilityID] = string(o.Status)
				if o.ObservedVersion != "" {
					got[u.VulnerabilityID] += " " + o.ObservedVersion
				}
			}
		}
	}
	return got
}

func TestInstallGoBinaryUpdates(t *testing.T) {
	const lib = "github.com/some/lib"
	detected := detectedGoBinary("/usr/bin/a", "go1.21.5 X:boringcrypto", "github.com/org/a", lib+"@v1.2.3 k8s.io/kubernetes@v1.30.1") +
		detectedGoBinary("/usr/bin/b", "go1.21.5", "github.com/org/b", lib+"@v1.2.1") +
		detectedGoBinary("/usr/bin/clean", "go1.21.5", "github.com/org/clean", lib+"@v1.0.0")
	rows := unversioned.LangUpdatePackages{
		goBinaryRow("CVE-A", "usr/bin/a", lib, "v1.2.3", "1.2.4"),
		goBinaryRow("CVE-K8S", "usr/bin/a", "k8s.io/kubernetes", "v1.30.1", "1.30.2"),
		goBinaryRow("CVE-STD", "usr/bin/a", "stdlib", "v1.21.5", "1.21.9"),
		goBinaryRow("CVE-B", "usr/bin/b", lib, "v1.2.1", "1.2.2"),
	}
	goodA := ": " + goBinaryInfo("go1.21.13 X:boringcrypto", "github.com/org/a", lib+"@v1.2.4 k8s.io/kubernetes@v1.30.1")
	goodB := ": " + goBinaryInfo("go1.21.13", "github.com/org/b", lib+"@v1.2.2")

	tests := []struct {
		name          string
		level         string
		rebuilt       map[string]string
		want          map[string]string
		wantUnpatched []string
		wantBuilds    []string
		wantErr       string
	}{
		{
			name: "fixes per binary, skipped package is not claimed", level: utils.PatchTypePatch,
			rebuilt:       map[string]string{"a": goodA, "b": goodB},
			want:          map[string]string{"CVE-A": "verified v1.2.4", "CVE-K8S": "skipped", "CVE-STD": "verified 1.21.13", "CVE-B": "verified v1.2.2"},
			wantUnpatched: []string{"k8s.io/kubernetes"},
			wantBuilds:    []string{"a", "b"},
		},
		{
			name:          "stdlib needs the flag",
			rebuilt:       map[string]string{"a": goodA, "b": goodB},
			want:          map[string]string{"CVE-A": "verified v1.2.4", "CVE-K8S": "skipped", "CVE-STD": "skipped", "CVE-B": "verified v1.2.2"},
			wantUnpatched: []string{"stdlib", "k8s.io/kubernetes"},
			wantBuilds:    []string{"a", "b"},
		},
		{
			name: "failure of one binary leaves the fixes of the other", level: utils.PatchTypePatch,
			rebuilt:       map[string]string{"a": goodA},
			want:          map[string]string{"CVE-A": "verified v1.2.4", "CVE-K8S": "skipped", "CVE-STD": "verified 1.21.13", "CVE-B": "failed"},
			wantUnpatched: []string{"k8s.io/kubernetes", lib},
			wantBuilds:    []string{"a", "b"},
		},
		{
			name: "another program does not replace the binary", level: utils.PatchTypePatch,
			rebuilt:       map[string]string{"a": goodA, "b": ": " + goBinaryInfo("go1.21.13", "github.com/org/other", lib+"@v1.2.2")},
			want:          map[string]string{"CVE-A": "verified v1.2.4", "CVE-K8S": "skipped", "CVE-STD": "verified 1.21.13", "CVE-B": "failed"},
			wantUnpatched: []string{"k8s.io/kubernetes", lib},
			wantBuilds:    []string{"a", "b"},
		},
		{
			name: "a fix that did not land is not claimed", level: utils.PatchTypePatch,
			rebuilt: map[string]string{
				"a": ": " + goBinaryInfo("go1.21.5 X:boringcrypto", "github.com/org/a", lib+"@v1.2.4 k8s.io/kubernetes@v1.30.1"),
				"b": ": " + goBinaryInfo("go1.21.13", "github.com/org/b", lib+"@v1.2.1"),
			},
			want:          map[string]string{"CVE-A": "verified v1.2.4", "CVE-K8S": "skipped", "CVE-STD": "failed", "CVE-B": "failed"},
			wantUnpatched: []string{"k8s.io/kubernetes", "stdlib", lib},
			wantBuilds:    []string{"a", "b"},
		},
		{
			name: "nothing rebuilt", level: utils.PatchTypePatch,
			want:          map[string]string{"CVE-A": "failed", "CVE-K8S": "skipped", "CVE-STD": "failed", "CVE-B": "failed"},
			wantUnpatched: []string{lib, "k8s.io/kubernetes", "stdlib"},
			wantBuilds:    []string{"a", "b"},
			wantErr:       "no binaries were successfully rebuilt",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeGoBuildClient{detected: detected, rebuilt: tt.rebuilt}
			gm := &golangManager{config: &buildkit.Config{Client: client}, toolchainPatchLevel: tt.level}
			state := llb.Image("app")
			got, unpatched, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: rows}, false)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Same(t, &state, got)
			} else {
				require.NoError(t, err)
				assert.NotSame(t, &state, got)
			}
			assert.Equal(t, tt.want, outcomesByID(rows, gm.LastTargetOutcomes()))
			assert.ElementsMatch(t, tt.wantUnpatched, unpatched)
			assert.Equal(t, tt.wantBuilds, client.builds, "a binary without a finding is not rebuilt")
		})
	}
}

func TestGoBinaryFallsBackToReportOnlyForOneBinary(t *testing.T) {
	const lib = "github.com/some/lib"
	one := unversioned.LangUpdatePackages{
		goBinaryRow("CVE-A", "manager", lib, "v1.2.3", "1.2.4"),
		goBinaryRow("CVE-STD", "manager", "stdlib", "v1.21.5", "1.21.9"),
	}
	// The compiler's version is known also if its findings are not to be fixed.
	for _, applied := range []unversioned.LangUpdatePackages{one, one[:1]} {
		info := buildSyntheticBinaryInfo(applied, one, "https://github.com/org/a@v1.0.0")
		require.Len(t, info, 1)
		assert.Equal(t, "/manager", info[0].Path)
		assert.Equal(t, "1.21.5", info[0].GoVersion)
	}

	install := func(rows unversioned.LangUpdatePackages) map[string]string {
		client := &fakeGoBuildClient{rebuilt: map[string]string{
			"manager": ": " + goBinaryInfo("go1.21.5", "github.com/org/a", lib+"@v1.2.4"),
			"other":   ": " + goBinaryInfo("go1.21.5", "github.com/org/a", lib+"@v1.2.4"),
		}}
		gm := &golangManager{config: &buildkit.Config{Client: client}, goVCSURL: "https://github.com/org/a@v1.0.0"}
		state := llb.Image("app")
		_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: rows}, true)
		require.NoError(t, err)
		return outcomesByID(rows, gm.LastTargetOutcomes())
	}
	assert.Equal(t, map[string]string{"CVE-A": "verified v1.2.4", "CVE-STD": "skipped"}, install(one))
	two := append(slices.Clone(one), goBinaryRow("CVE-B", "other", lib, "v1.2.3", "1.2.4"))
	assert.Equal(t, map[string]string{"CVE-A": "failed", "CVE-B": "failed", "CVE-STD": "skipped"}, install(two),
		"the URL cannot be the source of both")
}

func TestInvalidGoUpdatesReachTheOutcome(t *testing.T) {
	rows := unversioned.LangUpdatePackages{
		goBinaryRow("1", "a", "github.com/some/lib", "v1.0.0", "not-a-version"),
		goBinaryRow("2", "a", "stdlib", "v1.21.5", "unknown"),
		goBinaryRow("3", "a", "github.com/some/new", "v2.0.0", "1.0.0"),
		{Name: "stdlib", InstalledVersion: "1.21.0", FixedVersion: "1.21.9", VulnerabilityID: "4", Type: utils.GoModules, PkgPath: "app/go.mod"},
	}
	gm := &golangManager{config: &buildkit.Config{}, toolchainPatchLevel: utils.PatchTypeMinor}
	state := llb.Scratch()
	_, unpatched, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: rows}, true)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"1": "failed", "2": "failed", "3": "skipped", "4": "skipped"}, outcomesByID(rows, gm.LastTargetOutcomes()))
	assert.ElementsMatch(t, []string{"github.com/some/lib", "stdlib", "github.com/some/new"}, unpatched)

	_, _, err = gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: rows}, false)
	require.Error(t, err)
}

// The proof for one module directory must not cover the same package in another.
func TestGoModuleProofIsPerDirectory(t *testing.T) {
	goMod := func(module, version string) []byte {
		return []byte("module example.com/" + module + "\n\ngo 1.22\n\nrequire golang.org/x/net " + version + "\n")
	}
	row := func(id, pkgPath, installed string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{
			Name: "golang.org/x/net", InstalledVersion: installed, FixedVersion: "v0.23.0",
			VulnerabilityID: id, Type: utils.GoModules, PkgPath: pkgPath,
		}
	}
	rows := unversioned.LangUpdatePackages{row("CVE-APP", "app/go.mod", "v0.10.0"), row("CVE-SRV", "srv/x/go.mod", "v0.11.0")}
	for _, inImage := range []bool{false, true} {
		t.Run(fmt.Sprintf("inImage=%t", inImage), func(t *testing.T) {
			files := map[string][]byte{
				goModDetectFile:     []byte("/app\n"), // the search does not find /srv/x
				"/app/go.mod":       goMod("app", "v0.23.0"),
				"/srv/x/go.mod":     goMod("x", "v0.11.0"),
				"/src/app/go.mod":   goMod("app", "v0.23.0"),
				"/src/srv/x/go.mod": goMod("x", "v0.23.0"),
			}
			if inImage {
				files[goCheckFile] = []byte("ok")
			}
			reads := 0
			gm := &golangManager{config: &buildkit.Config{Client: &fakeGatewayClient{ref: &fakeGatewayReference{files: files, reads: &reads}}}}
			state := llb.Scratch()
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: rows}, true)
			require.NoError(t, err)
			got := outcomesByID(rows, gm.LastTargetOutcomes())
			if inImage {
				assert.Equal(t, map[string]string{"CVE-APP": "verified v0.23.0", "CVE-SRV": "failed"}, got)
				return
			}
			// The fake tooling container serves one go.mod, so both directories verify,
			// which shows that the reported directory is updated too.
			assert.Equal(t, map[string]string{"CVE-APP": "verified v0.23.0", "CVE-SRV": "verified v0.23.0"}, got)
		})
	}
}

func TestGoGetCommands(t *testing.T) {
	target := func(goMod string, updates ...unversioned.UpdatePackage) goVerifyTarget {
		return goVerifyTarget{goModPath: "/app/go.mod", beforeGoModData: []byte("module a\n\ngo 1.22\n\n" + goMod), updates: updates}
	}
	update := func(name, fixed string) unversioned.UpdatePackage {
		return unversioned.UpdatePackage{Name: name, FixedVersion: fixed}
	}
	got, err := goGetCommands([]goVerifyTarget{
		target("require example.com/lib v1.2.1\n", update("example.com/lib", "1.2.4"), update("example.com/lib", "1.2.2")),
		target("require example.com/new v1.5.0\n", update("example.com/new", "1.2.2")),
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"go get example.com/lib@v1.2.4"}, got, "neither a second update nor a newer module may be lowered")
}

// A nested module is the main module's own code only if it is not linked separately.
func TestNestedModuleCanBeADependency(t *testing.T) {
	target := &goBinaryTarget{path: "/app", info: &provenance.BinaryInfo{
		Main: "example.com/service@(devel)", ModulePath: "example.com/service",
		Dependencies: map[string]string{"example.com/service/sdk": "v1.0.0"},
	}}
	for name, want := range map[string]bool{"example.com/service": false, "example.com/service/sdk": true, "example.com/service/other": false} {
		row := goBinaryRow("CVE-1", "app", name, "v1.0.0", "1.0.1")
		got, _ := target.accepts(&row, "")
		assert.Equal(t, want, got, name)
	}
}

// A finding without a path is fixed only if every binary that has it is.
func TestPathlessFindingInABinaryThatCannotBeFixed(t *testing.T) {
	const lib = "github.com/some/lib"
	target := func(path, goVersion, main string, deps map[string]string) *goBinaryTarget {
		result := testTarget(path, goVersion, "", deps)
		module, _, _ := strings.Cut(main, "@")
		result.info.ModulePath, result.info.Main = module, main
		return result
	}
	replaced := func(by string) *goBinaryTarget {
		result := target("/b", "go1.21.5", "github.com/org/b@v1.0.0", nil)
		result.info.Replaced = map[string]string{lib: by}
		return result
	}
	dependent := func() *goBinaryTarget {
		return target("/a", "go1.21.5", "github.com/org/a@v1.0.0", map[string]string{lib: "v1.2.3"})
	}
	module := goBinaryRow("CVE-1", "", lib, "v1.2.3", "1.2.4")
	stdlib := goBinaryRow("CVE-2", "", "stdlib", "", "1.21.9")
	// An advisory can have a fix for each release branch.
	anyVersion, branches := goBinaryRow("CVE-3", "", lib, "", "1.2.4"), stdlib
	anyVersion.AdvisoryFixedVersions, branches.AdvisoryFixedVersions = "1.2.4, 1.3.2", "1.21.9, 1.22.2"
	for name, tt := range map[string]struct {
		row   unversioned.UpdatePackage
		other *goBinaryTarget
		want  string // why the finding remains
	}{
		"main module":                        {module, target("/lib", "go1.21.5", lib+"@v1.2.3", nil), "main module"},
		"main module without a version":      {module, target("/lib", "go1.21.5", lib+"@(devel)", nil), "main module"},
		"main module with another version":   {module, target("/lib", "go1.21.5", lib+"@v1.1.0", nil), ""},
		"main module with the fix":           {module, target("/lib", "go1.21.5", lib+"@v1.2.4", nil), ""},
		"main module above the module":       {module, target("/some", "go1.21.5", "github.com/some@v1.2.3", nil), ""},
		"unrelated binary":                   {module, target("/b", "go1.21.5", "github.com/org/b@v1.0.0", nil), ""},
		"compiler outside the minor version": {stdlib, target("/b", "go1.20.1", "github.com/org/b@v1.0.0", nil), "outside the minor version"},
		"unknown compiler":                   {stdlib, target("/b", "devel", "github.com/org/b@v1.0.0", nil), "is unknown"},
		"local copy of the dependency":       {module, replaced("./lib"), "./lib in place of the module"},
		"fork of the dependency":             {module, replaced("github.com/fork/lib"), "github.com/fork/lib in place of the module"},
		"dependency on another branch":       {anyVersion, target("/b", "go1.21.5", "github.com/org/b@v1.0.0", map[string]string{lib: "v1.3.1"}), "already contains v1.3.1"},
		"dependency with the branch's fix":   {anyVersion, target("/b", "go1.21.5", "github.com/org/b@v1.0.0", map[string]string{lib: "v1.3.2"}), ""},
		"compiler on another branch":         {branches, target("/b", "go1.22.1", "github.com/org/b@v1.0.0", nil), "already built with go1.22.1"},
		"compiler with the fix":              {stdlib, target("/b", "go1.22.5", "github.com/org/b@v1.0.0", nil), ""},
	} {
		t.Run(name, func(t *testing.T) {
			fixes := planGoBinaryFixes(unversioned.LangUpdatePackages{tt.row}, []*goBinaryTarget{tt.other, dependent()}, utils.PatchTypePatch)
			require.Len(t, fixes, 1)
			require.Len(t, fixes[0].targets, 1, "the other binary is rebuilt anyway")
			fixes[0].targets[0].rebuilt = &provenance.BinaryInfo{GoVersion: "go1.21.9", Dependencies: map[string]string{lib: "v1.2.4"}}
			gm := &golangManager{}
			gm.recordGoBinaryFixes(fixes)
			outcome := gm.LastTargetOutcomes()[0]
			if tt.want == "" {
				assert.Equal(t, unversioned.TargetStatusVerified, outcome.Status, outcome.Reason)
				return
			}
			assert.Equal(t, unversioned.TargetStatusFailed, outcome.Status)
			assert.Contains(t, outcome.Reason, tt.want)
		})
	}
}

// An advisory can have a fix for each release branch, and a build can select a version
// between them.
func TestRebuiltBinaryMustSatisfyTheAdvisory(t *testing.T) {
	module := unversioned.UpdatePackage{
		Name: "example.org/lib", Type: utils.GoBinary, InstalledVersion: "v1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4, 1.3.2",
	}
	stdlib := unversioned.UpdatePackage{
		Name: goStdlibPackage, Type: utils.GoBinary, InstalledVersion: "v1.24.0", FixedVersion: "1.24.9", AdvisoryFixedVersions: "1.24.9, 1.25.3",
	}
	for _, tt := range []struct {
		lib, release string
		want         bool
	}{
		{"v1.3.1", "go1.25.2", false},
		{"v1.3.2", "go1.25.2", true},
		{"v1.3.1", "go1.25.3", true},
		{"v1.2.4", "go1.24.0", true},
	} {
		target := &goBinaryTarget{
			path: "/app", modules: map[string]string{},
			rebuilt: &provenance.BinaryInfo{GoVersion: tt.release, Dependencies: map[string]string{module.Name: tt.lib}},
		}
		target.request(&module)
		target.request(&stdlib)
		assert.Equal(t, tt.want, target.appliesAnyFix(), "%s with %s", tt.lib, tt.release)
	}
}

func TestGoModuleOutcomeNeedsTheAdvisorysFix(t *testing.T) {
	for selected, want := range map[string]unversioned.TargetOutcomeStatus{
		"v1.3.1": unversioned.TargetStatusFailed, "v1.3.2": unversioned.TargetStatusVerified,
	} {
		goMod := []byte("module example.org/m\n\ngo 1.24.0\n\nrequire example.org/lib " + selected + "\n")
		gm := observedTestManager(map[string][]byte{goCheckFile: []byte("ok"), "/srv/m/go.mod": goMod})
		state := llb.Scratch()
		_, unpatched, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: []unversioned.UpdatePackage{{
			Name: "example.org/lib", Type: utils.GoModules, PkgPath: "srv/m/go.mod", InstalledVersion: "v1.2.3", FixedVersion: "1.2.4", AdvisoryFixedVersions: "1.2.4, 1.3.2",
		}}}, true)
		require.NoError(t, err)
		assert.Equal(t, want, gm.LastTargetOutcomes()[0].Status, selected)
		assert.Equal(t, want == unversioned.TargetStatusFailed, slices.Contains(unpatched, "example.org/lib"))
	}
}

// A fork keeps the module path of its upstream, which does not have the fork's commits.
func TestForkIsRebuiltFromItsOwnRepository(t *testing.T) {
	const fork, commit = "https://github.com/fork/app", "0123456789abcdef0123456789abcdef01234567"
	target := &goBinaryTarget{info: &provenance.BinaryInfo{Path: "/app", ModulePath: "github.com/upstream/app", Main: "github.com/upstream/app@(devel)"}}
	labels := map[string]string{ociAnnotationRevision: commit}
	info := target.buildInfo(&goSourceHints{labels: labels, sourceLabel: fork})
	assert.Equal(t, fork, info.BuildArgs["_sourceRepo"])
	assert.Equal(t, commit, info.BuildArgs["_sourceCommit"])
	assert.Equal(t, "https://github.com/upstream/app", target.buildInfo(&goSourceHints{labels: labels}).BuildArgs["_sourceRepo"])
}

// Every reported binary can be the one that --go-vcs-url is about, also without an update.
func TestAllReportedGoBinaryPaths(t *testing.T) {
	gm := &golangManager{reported: unversioned.LangUpdatePackages{
		goBinaryRow("CVE-1", "usr/bin/app", "github.com/some/lib", "v1.2.3", "1.2.4"), goBinaryRow("CVE-2", "/usr/bin/app", "stdlib", "v1.21.5", "1.21.9"),
		goBinaryRow("CVE-3", "usr/bin/helper", "stdlib", "v1.21.5", ""),
		{Name: "github.com/some/lib", Type: utils.GoModules, PkgPath: "app/go.mod"},
	}}
	assert.Equal(t, []string{"/usr/bin/app", "/usr/bin/helper"}, gm.allReportedGoBinaryPaths())
}

// The main application can have only findings that are not applied. It still has to be
// known, or a helper that does not name its source gets the one of the application.
func TestSourceHintKnowsBinariesWithoutUpdates(t *testing.T) {
	const lib = "github.com/some/lib"
	anonymous := "=== BINARY: /srv/helper ===\n/target/srv/helper: go1.21.5\n\tpath\tcommand-line-arguments\n\tdep\t" + lib + "\tv1.2.3\th1:x=\n\n"
	for name, detected := range map[string]string{
		"inspected":     anonymous + detectedGoBinary("/srv/app", "go1.21.5", "github.com/org/app", ""),
		"not inspected": anonymous,
	} {
		t.Run(name, func(t *testing.T) {
			client := &fakeGoBuildClient{detected: detected}
			gm := &golangManager{config: &buildkit.Config{Client: client}, goVCSURL: "https://github.com/org/app@v1.0.0"}
			state := llb.Image("app")
			_, _, err := gm.InstallUpdates(t.Context(), &state, &unversioned.UpdateManifest{LangUpdates: unversioned.LangUpdatePackages{
				goBinaryRow("CVE-1", "srv/helper", lib, "v1.2.3", "1.2.4"), goBinaryRow("CVE-2", "srv/app", "stdlib", "v1.21.5", "1.21.9"),
			}}, true)
			require.NoError(t, err)
			assert.Equal(t, []string{"/srv/helper", "/srv/app"}, client.scanned)
			assert.Empty(t, client.builds, "the hint is about the application")
		})
	}
}

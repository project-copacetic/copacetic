package pkgmgr

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	"github.com/project-copacetic/copacetic/mocks"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"
)

func TestValidateRepoMirrors(t *testing.T) {
	require.NoError(t, ValidateRepoMirrors(nil))
	require.NoError(t, ValidateRepoMirrors([]string{"deb.debian.org:80=http://127.0.0.1:8080/deb-cache/"}))
	for _, rule := range []string{
		"", "deb.debian.org", "=https://mirror", "deb.debian.org=", "*.debian.org=https://mirror",
		"https://deb.debian.org=https://mirror", "deb.debian.org/debian=https://mirror",
		"deb.debian.org=file:///tmp", "deb.debian.org=https:///path", "deb.debian.org=https://mirror:65536",
		"deb.debian.org:0=https://mirror", "deb.debian.org:65536=http://mirror", "deb.debian.org=https://mirror:0",
		"deb.debian.org=https://mirror?q=1", "deb.debian.org=https://mirror#frag",
		"deb.debian.org=https://mirror/a b", "deb.debian.org=https://mirror/$(id)",
		"deb.debian.org=https://mirror\nother.example=https://elsewhere",
	} {
		assert.ErrorContains(t, ValidateRepoMirrors([]string{rule}), "--repo-mirror", rule)
	}
	assert.ErrorContains(t, ValidateRepoMirrors([]string{"deb.debian.org=https://one", "DEB.DEBIAN.ORG=https://two"}), "duplicate")
}

func TestRepoMirrorDoesNotWriteThroughLinks(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/yum.repos.d")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	const original = "baseurl=https://repo.example/os\n"
	source := filepath.Join(root, "original")
	require.NoError(t, os.WriteFile(source, []byte(original), 0o600))
	require.NoError(t, os.Link(source, filepath.Join(dir, "hard.repo")))
	require.NoError(t, os.Symlink(source, filepath.Join(dir, "sym.repo")))
	cmd := exec.CommandContext(t.Context(), shellPath, "-c", repoMirrorsScript, "copa-mirrors", root, "rpm", "repo.example=https://mirror.example", filepath.Join(root, "hosts"))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	const rewritten = "baseurl=https://mirror.example/os\n"
	for name, want := range map[string]string{
		filepath.Join(root, "hosts"):    "repo.example\n",
		source:                          original,
		filepath.Join(dir, "hard.repo"): rewritten,
		filepath.Join(dir, "sym.repo"):  rewritten,
	} {
		got, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	}
}

func TestAPTMirrorSources(t *testing.T) {
	const untouched = `# deb http://deb.debian.org/debian stable main
deb http://deb.debian.org.example/debian stable main
deb http://deb.debian.org:8080/debian stable main
deb http://other.example/deb.debian.org stable main
deb file:/mnt/debian stable main
`
	checkMirrorSources(t, "apt", []string{
		"DEB.DEBIAN.ORG=https://mirror.example/cache/", "security.debian.org=http://deb.debian.org:8080",
	}, map[string]mirrorFixture{
		"etc/apt/sources.list": {
			untouched + "  deb [arch=amd64 signed-by=/keys/archive.gpg] http://DEB.DEBIAN.ORG/debian stable main # http://deb.debian.org\n",
			untouched + "  deb [arch=amd64 signed-by=/keys/archive.gpg] https://mirror.example/cache/debian stable main # http://deb.debian.org\n",
		},
		"etc/apt/sources.list.d/security.list": {
			"deb-src https://security.debian.org/debian-security stable-security main\n",
			"deb-src http://deb.debian.org:8080/debian-security stable-security main\n",
		},
		"etc/apt/sources.list.d/debian.sources": {
			"Types: deb\nuRiS: http://deb.debian.org/debian  http://other.example/debian\n\thttps://deb.debian.org/debian-security\nSigned-By: /keys/deb.debian.org.gpg\n",
			"Types: deb\nuRiS: https://mirror.example/cache/debian  http://other.example/debian\n\thttps://mirror.example/cache/debian-security\nSigned-By: /keys/deb.debian.org.gpg\n",
		},
		"etc/apt/sources.list.d/backup.list.save": {"deb http://deb.debian.org/debian stable main", "deb http://deb.debian.org/debian stable main"},
	})
}

func TestRPMMirrorSources(t *testing.T) {
	const original = `[azurelinux]
baseurl=https://packages.microsoft.com/azurelinux/$releasever/prod/base/$basearch/
gpgkey=https://packages.microsoft.com/keys/microsoft.asc
gpgcheck=1
#baseurl=https://packages.microsoft.com/disabled
proxy=https://packages.microsoft.com
`
	checkMirrorSources(t, "rpm", []string{
		"packages.microsoft.com=https://proxy.example/azl",
		"cdn.redhat.com=https://proxy.example/rhel",
		"mirrors.example=http://mirror:9000",
	}, map[string]mirrorFixture{
		"etc/yum.repos.d/azurelinux.repo": {original, strings.Replace(original, "https://packages.microsoft.com", "https://proxy.example/azl", 1)},
		"etc/yum.repos.d/variables.repo": {
			`[vendor]
baseurl=https://other.example/os
    $vendor_mirror
    ${fallback}/$basearch?release=$releasever,https://mirrors.example/second
    https://mirrors.example/last
gpgkey=https://mirrors.example/key
`,
			`[vendor]
baseurl=https://other.example/os
    $vendor_mirror
    ${fallback}/$basearch?release=$releasever,http://mirror:9000/second
    http://mirror:9000/last
gpgkey=https://mirrors.example/key
`,
		},
		"etc/yum.repos.d/redhat.repo": {
			`[rhel]
baseurl = https://cdn.redhat.com/content/dist/$releasever/$basearch/os,https://mirrors.example/fallback
    file:///mnt/fallback
    ftp://mirrors.example/legacy
    https://mirrors.example/another
sslverify=1
`,
			`[rhel]
baseurl = https://proxy.example/rhel/content/dist/$releasever/$basearch/os,http://mirror:9000/fallback
    file:///mnt/fallback
    ftp://mirrors.example/legacy
    http://mirror:9000/another
sslverify=1
`,
		},
		"usr/share/dnf5/repos.d/fedora.repo": {
			"metalink=https://mirrors.example/metalink?repo=fedora-$releasever&arch=$basearch\n",
			"metalink=http://mirror:9000/metalink?repo=fedora-$releasever&arch=$basearch\n",
		},
		"etc/zypp/repos.d/oss.repo": {
			"mirrorlist=https://mirrors.example/oss\n", "mirrorlist=http://mirror:9000/oss\n",
		},
	})
}

func TestAPKAndPacmanMirrorSources(t *testing.T) {
	rules := []string{"repo.example=https://mirror.example"}
	checkMirrorSources(t, "apk", rules, map[string]mirrorFixture{
		"etc/apk/repositories":             {"@edge http://repo.example/edge/main\n", "@edge https://mirror.example/edge/main\n"},
		"etc/apk/repositories.d/main.list": {"v3 https://repo.example/v3/main\n", "v3 https://mirror.example/v3/main\n"},
		"lib/apk/repositories.d/distro.list": {
			"set distro_mirror=https://repo.example/alpine\n${distro_mirror}/edge/main\n",
			"set distro_mirror=https://mirror.example/alpine\n${distro_mirror}/edge/main\n",
		},
	})
	checkMirrorSources(t, "pacman", rules, map[string]mirrorFixture{
		"etc/pacman.d/mirrorlist": {"Server = https://repo.example/$repo/os/$arch\n", "Server = https://mirror.example/$repo/os/$arch\n"},
		"etc/pacman.conf":         {"CacheServer=http://repo.example/os\n", "CacheServer=https://mirror.example/os\n"},
	})
}

type mirrorFixture struct{ before, after string }

func checkMirrorSources(t *testing.T, format string, rules []string, files map[string]mirrorFixture) {
	t.Helper()
	root := t.TempDir()
	for name, data := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(data.before), 0o600))
	}
	parsed, err := parseRepoMirrors(append(rules, "unused.invalid=https://unused.example"))
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), shellPath, "-c", repoMirrorsScript, "copa-mirrors", root, format, parsed, filepath.Join(root, "hosts"), "printf", "%s", "package command ran")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Equal(t, "package command ran", string(out))
	hosts, err := os.ReadFile(filepath.Join(root, "hosts"))
	require.NoError(t, err)
	var matched []string
	for _, rule := range rules {
		host, _, _ := strings.Cut(rule, "=")
		matched = append(matched, strings.ToLower(host))
	}
	assert.ElementsMatch(t, matched, strings.Fields(string(hosts)))
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		assert.Equal(t, data.after, string(got), name)
	}
}

func TestRepoMirrorsOutsidePatchDiff(t *testing.T) {
	for _, tc := range []struct{ distro, format, refresh string }{
		{"debian", "apt", "apt-get"},
		{"ubuntu", "apt", "apt-get"},
		{"alpine", "apk", "apk update"},
		{"archlinux", "pacman", "pacman -Sy"},
		{"azurelinux", "rpm", "tdnf makecache"},
		{"redhat", "rpm", ""},
	} {
		t.Run(tc.distro, func(t *testing.T) {
			const rule = "repo.example=https://mirror.example"
			client, ref := &mocks.MockGWClient{}, &mocks.MockReference{}
			result := gwclient.NewResult()
			result.SetRef(ref)
			client.On("Solve", mock.Anything, mock.Anything).Return(result, nil)
			ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(nil), nil)
			cfg := &buildkit.Config{Client: client, ImageState: llb.Image("example.com/target:1")}
			manager, err := GetPackageManagerWithOptions(tc.distro, "", cfg, "", PackageManagerOptions{RepoMirrors: []string{rule}})
			require.NoError(t, err)
			updates := unversioned.UpdatePackages{{Name: "curl"}}
			var state *llb.State
			switch m := manager.(type) {
			case *dpkgManager:
				state, _, err = m.installUpdates(t.Context(), updates, false)
			case *apkManager:
				state, _, err = m.upgradePackages(t.Context(), updates, false)
			case *pacmanManager:
				state, _, err = m.upgradePackages(t.Context(), updates, false)
			case *rpmManager:
				m.rpmTools = rpmToolPaths{"microdnf": "/usr/bin/microdnf"}
				if tc.distro == "azurelinux" {
					m.rpmTools = rpmToolPaths{"tdnf": "/usr/bin/tdnf"}
					updates = nil // comprehensive patches refresh before upgrading
				}
				state, _, err = m.installUpdates(t.Context(), updates, false)
			}
			require.NoError(t, err)
			require.NotNil(t, state)
			def, err := state.Marshal(t.Context())
			require.NoError(t, err)
			// The export merges the original image with a diff starting AFTER the
			// mirror rewrite and index refresh, not with the working filesystem.
			ops := map[string]*pb.Op{}
			var diff, merge *pb.Op
			for _, raw := range def.Def {
				op := &pb.Op{}
				require.NoError(t, op.Unmarshal(raw))
				ops[digest.FromBytes(raw).String()] = op
				if op.GetDiff() != nil {
					diff = op
				}
				if op.GetMerge() != nil {
					merge = op
				}
			}
			require.NotNil(t, merge)
			assert.NotNil(t, ops[merge.Inputs[0].Digest].GetSource())
			require.NotNil(t, diff)
			lower := ops[diff.Inputs[diff.GetDiff().Lower.Input].Digest]
			if tc.refresh != "" {
				require.Contains(t, strings.Join(lower.GetExec().GetMeta().GetArgs(), " "), tc.refresh)
			}
			args := lower.GetExec().GetMeta().GetArgs()
			require.GreaterOrEqual(t, len(args), 8)
			assert.Equal(t, []string{"/", tc.format, rule}, args[4:7])
			assert.Equal(t, mirrorUsageDir+"/hosts", args[7])
			if tc.format == "apt" {
				assert.Contains(t, args, "--error-on=any")
			}
			require.Len(t, lower.GetExec().Mounts, 2)
			assert.Equal(t, mirrorUsageDir, lower.GetExec().Mounts[1].Dest)
			assert.NotNil(t, ops[lower.Inputs[0].Digest].GetSource())
		})
	}
}

func TestRepoMirrorWarnings(t *testing.T) {
	logger := log.StandardLogger()
	original := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(original) })
	hook := logtest.NewGlobal()
	mappings := []string{"TOOL.example=https://mirror", "target.example=https://mirror", "typo.example=http://mirror/private"}
	ctx, warn := WithRepoMirrorWarnings(t.Context(), mappings)
	rules, err := parseRepoMirrors(mappings)
	require.NoError(t, err)

	// The CLI and per-platform workers share the same invocation. A host
	// matched only by tooling, or by only one platform, is still used.
	for _, reports := range [][]string{{"tool.example\n", ""}, {"tool.example\n", "target.example\n"}} {
		worker, done := WithRepoMirrorWarnings(ctx, mappings)
		client := &mocks.MockGWClient{}
		m := repoMirrors{format: "apt", rules: rules}
		for _, report := range reports {
			ref := &mocks.MockReference{}
			result := gwclient.NewResult()
			result.SetRef(ref)
			client.On("Solve", mock.Anything, mock.Anything).Return(result, nil).Once()
			ref.On("StatFile", mock.Anything, gwclient.StatRequest{Path: "/hosts"}).Return(&fstypes.Stat{Size: int64(len(report))}, nil)
			ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(report), nil)
			base := llb.Scratch()
			m.run(&base, "/", []string{"true"})
		}
		installErr := types.ErrNoUpdatesFound
		m.collect(worker, &buildkit.Config{Client: client}, &installErr)
		done()
		client.AssertExpectations(t)
	}
	require.Empty(t, hook.AllEntries())
	warn()
	require.Len(t, hook.AllEntries(), 1)
	assert.Equal(t, log.WarnLevel, hook.LastEntry().Level)
	assert.Equal(t, "Repository mirror rule for typo.example did not match any configured repository", hook.LastEntry().Message)
}

func TestRepoMirrorMarkerFailures(t *testing.T) {
	failure := errors.New("mirror unavailable: could not fetch metadata; /tmp/updates_applied.txt not found")
	for _, tc := range []struct {
		name    string
		rules   string
		missing bool
		want    error
	}{
		{"mirrored refresh failed", "host=https://mirror", false, failure},
		{"mirror reachable but nothing to update", "host=https://mirror", true, types.ErrNoUpdatesFound},
		{"legacy behavior without rules", "", false, types.ErrNoUpdatesFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &mocks.MockGWClient{}
			if tc.missing {
				r := &mocks.MockReference{}
				r.On("ReadFile", mock.Anything, gwclient.ReadRequest{Filename: rpmUpdatesMarker}).Return([]byte(nil), errors.New(rpmUpdatesMarker+": no such file or directory"))
				result := gwclient.NewResult()
				result.SetRef(r)
				c.On("Solve", mock.Anything, mock.Anything).Return(result, nil)
			} else {
				c.On("Solve", mock.Anything, mock.Anything).Return((*gwclient.Result)(nil), failure)
			}
			rm := rpmManager{config: &buildkit.Config{Client: c, ImageState: llb.Scratch()}, mirrors: repoMirrors{rules: tc.rules}}
			run := llb.Scratch().Run(llb.Shlex("dnf upgrade"))
			_, _, err := rm.chrootResult(t.Context(), &run, true, "dnf")
			require.ErrorIs(t, err, tc.want)
		})
	}
}

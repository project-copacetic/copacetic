package pkgmgr

import (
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
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestValidateAPTMirrors(t *testing.T) {
	require.NoError(t, ValidateAPTMirrors(nil))
	require.NoError(t, ValidateAPTMirrors([]string{"deb.debian.org:80=http://127.0.0.1:8080/deb-cache/"}))
	for _, rule := range []string{
		"", "deb.debian.org", "=https://mirror", "deb.debian.org=", "*.debian.org=https://mirror",
		"https://deb.debian.org=https://mirror", "deb.debian.org/debian=https://mirror",
		"deb.debian.org=file:///tmp", "deb.debian.org=https:///path", "deb.debian.org=https://mirror:65536",
		"deb.debian.org=https://mirror?q=1", "deb.debian.org=https://mirror#frag",
		"deb.debian.org=https://mirror/a b", "deb.debian.org=https://mirror/$(id)",
		"deb.debian.org=https://mirror\nother.example=https://elsewhere",
	} {
		assert.ErrorContains(t, ValidateAPTMirrors([]string{rule}), "--apt-mirror", rule)
	}
	assert.ErrorContains(t, ValidateAPTMirrors([]string{"deb.debian.org=https://one", "DEB.DEBIAN.ORG=https://two"}), "duplicate")
}

func TestAPTMirrorSources(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "sources.list.d"), 0o755))
	const untouched = `# deb http://deb.debian.org/debian stable main
deb http://deb.debian.org.example/debian stable main
deb http://deb.debian.org:8080/debian stable main
deb http://other.example/deb.debian.org stable main
deb file:/mnt/debian stable main
`
	files := map[string]struct{ before, after string }{
		"sources.list": {
			untouched + "  deb [arch=amd64 signed-by=/keys/archive.gpg] http://DEB.DEBIAN.ORG/debian stable main # http://deb.debian.org\n",
			untouched + "  deb [arch=amd64 signed-by=/keys/archive.gpg] https://mirror.example/cache/debian stable main # http://deb.debian.org\n",
		},
		"sources.list.d/security.list": {
			"deb-src https://security.debian.org/debian-security stable-security main\n",
			"deb-src http://deb.debian.org:8080/debian-security stable-security main\n",
		},
		"sources.list.d/debian.sources": {
			"Types: deb\nuRiS: http://deb.debian.org/debian  http://other.example/debian\n\thttps://deb.debian.org/debian-security\nSigned-By: /keys/deb.debian.org.gpg\n",
			"Types: deb\nuRiS: https://mirror.example/cache/debian  http://other.example/debian\n\thttps://mirror.example/cache/debian-security\nSigned-By: /keys/deb.debian.org.gpg\n",
		},
		"sources.list.d/backup.list.save": {"deb http://deb.debian.org/debian stable main", "deb http://deb.debian.org/debian stable main"},
	}
	for name, data := range files {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(data.before), 0o600))
	}
	cmd := exec.CommandContext(t.Context(), shellPath, "-c", aptMirrorsScript)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "COPA_APT_MIRRORS=deb.debian.org=https://mirror.example/cache/\nsecurity.debian.org=http://deb.debian.org:8080")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	for name, data := range files {
		got, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		assert.Equal(t, data.after, string(got), name)
	}
}

func TestAPTMirrorsOutsidePatchDiff(t *testing.T) {
	const rule = "deb.debian.org=https://mirror.example"
	client, ref := &mocks.MockGWClient{}, &mocks.MockReference{}
	result := gwclient.NewResult()
	result.SetRef(ref)
	client.On("Solve", mock.Anything, mock.Anything).Return(result, nil)
	ref.On("ReadFile", mock.Anything, mock.Anything).Return([]byte(nil), nil)
	cfg := &buildkit.Config{Client: client, ImageState: llb.Image("debian:bookworm")}
	manager, err := GetPackageManagerWithOptions("debian", "12", cfg, "", PackageManagerOptions{APTMirrors: []string{rule}})
	require.NoError(t, err)
	dm, ok := manager.(*dpkgManager)
	require.True(t, ok)
	state, _, err := dm.installUpdates(t.Context(), unversioned.UpdatePackages{{Name: "curl"}}, false)
	require.NoError(t, err)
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
	refresh := ops[diff.Inputs[diff.GetDiff().Lower.Input].Digest]
	require.Contains(t, strings.Join(refresh.GetExec().GetMeta().GetArgs(), " "), "apt-get -o Acquire::Retries=3 update")
	mirrors := ops[refresh.Inputs[0].Digest].GetExec().GetMeta()
	require.Contains(t, mirrors.GetEnv(), "COPA_APT_MIRRORS="+rule)
	assert.Equal(t, "/etc/apt", mirrors.GetCwd())
}

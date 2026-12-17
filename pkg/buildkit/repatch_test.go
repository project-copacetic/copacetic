package buildkit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"testing"
	"time"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSquashRepatch(t *testing.T) {
	original, final := llb.Image("registry.example/app:original"), llb.Image("registry.example/app:final")

	first := SquashRepatch(&Config{ImageState: original}, &final)
	assert.Equal(t, final.Output(), first.Output(), "a first patch is returned unchanged")

	// An unchanged supplied image is not squashed, which would need a gateway.
	unchanged, err := SafeSquashRepatch(t.Context(), nil, &Config{ImageState: original, PatchedImageState: final, PatchedConfigData: []byte(`{"config":{}}`)}, &final)
	require.NoError(t, err)
	assert.Equal(t, final.Output(), unchanged.Output())

	repatched := SquashRepatch(&Config{ImageState: original, PatchedConfigData: []byte(`{"config":{}}`)}, &final)
	definition, err := repatched.Marshal(t.Context())
	require.NoError(t, err)
	ops := map[string]int{}
	for _, data := range definition.Def {
		var op pb.Op
		require.NoError(t, op.UnmarshalVT(data))
		switch {
		case op.GetMerge() != nil:
			ops["merge"]++
		case op.GetDiff() != nil:
			ops["diff"]++
		case op.GetFile() != nil:
			for _, action := range op.GetFile().Actions {
				if action.GetCopy() != nil {
					ops["copy"]++
				}
			}
		}
	}
	// The original, merged with one diff from it to a flat copy of final.
	assert.Equal(t, map[string]int{"merge": 1, "diff": 1, "copy": 1}, ops)
}

func TestDifferWouldMiss(t *testing.T) {
	const ns = int64(978307200123456789) // a time with a sub-second part
	const whole = int64(978307200e9)
	file := func(mutate func(*fstypes.Stat)) *fstypes.Stat {
		stat := &fstypes.Stat{Mode: 0o644, Uid: 1, Gid: 2, Size: 5, ModTime: ns}
		if mutate != nil {
			mutate(stat)
		}
		return stat
	}
	link := func(target string) *fstypes.Stat {
		return &fstypes.Stat{Mode: uint32(os.ModeSymlink | 0o777), Size: int64(len(target)), ModTime: ns, Linkname: target}
	}
	dir := func(mutate func(*fstypes.Stat)) *fstypes.Stat {
		stat := &fstypes.Stat{Mode: uint32(os.ModeDir | 0o755), ModTime: ns}
		if mutate != nil {
			mutate(stat)
		}
		return stat
	}
	xattr := func(s *fstypes.Stat) { s.Xattrs = map[string][]byte{"user.k": []byte("v")} }
	for _, tc := range []struct {
		name            string
		before, after   *fstypes.Stat
		missed, skipped bool
	}{
		{"same size and sub-second time: content is not read", file(nil), file(nil), false, true},
		{"whole-second times: content is read", file(func(s *fstypes.Stat) { s.ModTime = whole }), file(func(s *fstypes.Stat) { s.ModTime = whole }), false, false},
		{"another xattr changed", file(func(s *fstypes.Stat) { s.ModTime = whole }), file(func(s *fstypes.Stat) { s.ModTime = whole; xattr(s) }), true, false},
		{"another xattr changed, content unread", file(nil), file(xattr), true, true},
		{"size differs", file(nil), file(func(s *fstypes.Stat) { s.Size = 6 }), false, false},
		{"time differs", file(nil), file(func(s *fstypes.Stat) { s.ModTime = ns + 1 }), false, false},
		{"mode differs", file(nil), file(func(s *fstypes.Stat) { s.Mode = 0o755 }), false, false},
		{"owner differs", file(nil), file(func(s *fstypes.Stat) { s.Uid = 3 }), false, false},
		{"capability differs", file(nil), file(func(s *fstypes.Stat) { s.Xattrs = map[string][]byte{capabilityXattr: {1}} }), false, false},
		{"same symlink stats: the target is not read", link("a"), link("b"), false, true},
		{"whole-second symlink times: the target is read", link("a"), func() *fstypes.Stat { l := link("b"); l.ModTime = whole; return l }(), false, false},
		{"directory with new contents", dir(nil), dir(func(s *fstypes.Stat) { s.ModTime = ns + 1 }), false, false},
		{"directory with another xattr changed", dir(nil), dir(xattr), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missed, skipped := differWouldMiss(tc.before, tc.after)
			assert.Equal(t, tc.missed, missed, "missed")
			assert.Equal(t, tc.skipped, skipped, "skipped")
		})
	}
}

func TestPathNotFound(t *testing.T) {
	assert.True(t, pathNotFound(&os.PathError{Op: "readdir", Path: "/new", Err: fs.ErrNotExist}, "/new"))
	assert.True(t, pathNotFound(status.Error(codes.NotFound, "gone"), "/new"))
	assert.True(t, pathNotFound(errors.New("rpc error: lstat /var/lib/x/new: no such file or directory"), "/new"))
	assert.False(t, pathNotFound(errors.New("permission denied"), "/new"))
	assert.False(t, pathNotFound(errors.New("lstat /other: no such file or directory"), "/new"))
}

func TestSquashCheckBudget(t *testing.T) {
	assert.Equal(t, 2*time.Minute, squashCheckBudget(t.Context()))
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	assert.InDelta(t, float64(time.Minute), float64(squashCheckBudget(ctx)), float64(time.Second), "most of the deadline is left for the patch")
}

// treeReference serves a filesystem of stats and contents by path.
type treeReference struct {
	gwclient.Reference
	stats    map[string]*fstypes.Stat
	contents map[string]string
	readErr  error
}

func (r *treeReference) ReadDir(_ context.Context, req gwclient.ReadDirRequest) ([]*fstypes.Stat, error) {
	if r.readErr != nil {
		return nil, r.readErr
	}
	if _, ok := r.stats[req.Path]; !ok && req.Path != "/" {
		return nil, &os.PathError{Op: "readdir", Path: req.Path, Err: fs.ErrNotExist}
	}
	var entries []*fstypes.Stat
	for p, stat := range r.stats {
		if path.Dir(p) == req.Path && p != "/" {
			entries = append(entries, &fstypes.Stat{
				Path: path.Base(p), Mode: stat.Mode, Uid: stat.Uid, Gid: stat.Gid, Size: stat.Size,
				ModTime: stat.ModTime, Linkname: stat.Linkname, Xattrs: stat.Xattrs,
			})
		}
	}
	return entries, nil
}

func (r *treeReference) ReadFile(_ context.Context, req gwclient.ReadRequest) ([]byte, error) {
	data := r.contents[req.Filename]
	end := min(req.Range.Offset+req.Range.Length, len(data))
	return []byte(data[req.Range.Offset:end]), nil
}

func TestWalkSquash(t *testing.T) {
	const ns = int64(978307200123456789) // a time with a sub-second part
	const whole = int64(978307200e9)
	acl := map[string][]byte{"system.posix_acl_access": {2}}
	file := func(size, mtime int64, xattrs map[string][]byte) *fstypes.Stat {
		return &fstypes.Stat{Mode: 0o644, Size: size, ModTime: mtime, Xattrs: xattrs}
	}
	link := func(target string) *fstypes.Stat {
		return &fstypes.Stat{Mode: uint32(os.ModeSymlink | 0o777), Size: int64(len(target)), ModTime: ns, Linkname: target}
	}
	// tree serves files with their parent directories.
	tree := func(stats map[string]*fstypes.Stat, contents map[string]string) *treeReference {
		all := map[string]*fstypes.Stat{}
		for p, stat := range stats {
			all[p], all[path.Dir(p)] = stat, &fstypes.Stat{Mode: uint32(os.ModeDir | 0o755), ModTime: ns}
		}
		return &treeReference{stats: all, contents: contents}
	}
	plain := file(3, ns, nil)
	original := tree(map[string]*fstypes.Stat{"/etc/f": plain}, map[string]string{"/etc/f": "old"})
	// The previous patch added /opt/p.
	supplied := tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain}, map[string]string{"/etc/f": "old", "/opt/p": "one"})
	withACL := func(content string) *treeReference {
		return tree(map[string]*fstypes.Stat{"/etc/a": file(3, whole, acl)}, map[string]string{"/etc/a": content})
	}
	for _, tc := range []struct {
		name                      string
		original, supplied, after *treeReference
		want                      squashFinding
		squashSafe                bool
	}{
		{"unchanged", original, supplied, supplied, squashFinding{}, true},
		{
			"rewritten with the same stats", original, supplied,
			tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain}, map[string]string{"/etc/f": "new", "/opt/p": "one"}),
			squashFinding{squashLost: "/etc/f", fallbackLost: "/etc/f"},
			false,
		},
		{
			// The squash adds /opt/p, which the original does not have, with its
			// final content; only the unsquashed layer would miss the rewrite.
			"previous patch's file rewritten with the same stats", original, supplied,
			tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain}, map[string]string{"/etc/f": "old", "/opt/p": "two"}),
			squashFinding{fallbackLost: "/opt/p"},
			true,
		},
		{
			"new file with an ACL", original, supplied,
			tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain, "/opt/a": file(1, ns, acl)}, supplied.contents),
			squashFinding{unsquashable: "/opt/a"},
			false,
		},
		{
			"new file with a capability", original, supplied,
			tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain, "/opt/a": file(1, ns, map[string][]byte{capabilityXattr: {2}})}, supplied.contents),
			squashFinding{},
			true,
		},
		{
			"an xattr change does not hide a rewrite of the same file", original, supplied,
			tree(map[string]*fstypes.Stat{"/etc/f": file(3, ns, map[string][]byte{"user.k": []byte("v")}), "/opt/p": plain},
				map[string]string{"/etc/f": "new", "/opt/p": "one"}),
			squashFinding{unsquashable: "/etc/f", squashLost: "/etc/f", fallbackLost: "/etc/f"},
			false,
		},
		{
			// The previous patch changed /etc/f; the new one restores its
			// original stats with other content, which only the squash misses.
			"restored stats are lost only by the squash", original,
			tree(map[string]*fstypes.Stat{"/etc/f": file(4, ns+1, nil)}, map[string]string{"/etc/f": "prev"}),
			tree(map[string]*fstypes.Stat{"/etc/f": plain}, map[string]string{"/etc/f": "new"}),
			squashFinding{squashLost: "/etc/f"},
			false,
		},
		{
			"retargeted symlink with the same stats",
			tree(map[string]*fstypes.Stat{"/etc/l": link("a")}, nil),
			tree(map[string]*fstypes.Stat{"/etc/l": link("a")}, nil),
			tree(map[string]*fstypes.Stat{"/etc/l": link("b")}, nil),
			squashFinding{squashLost: "/etc/l", fallbackLost: "/etc/l"},
			false,
		},
		{
			// The differ reads a whole-second file and writes it again
			// without its ACL.
			"file with an ACL rewritten with the same stats", withACL("old"), withACL("old"), withACL("new"),
			squashFinding{unsquashable: "/etc/a"},
			false,
		},
		{"unchanged file with an ACL", withACL("old"), withACL("old"), withACL("old"), squashFinding{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := squashWalk{original: tc.original, supplied: tc.supplied, after: tc.after}
			w.walk(t.Context(), "/", true, true)
			assert.Equal(t, tc.want, w.finding)
			assert.Equal(t, tc.squashSafe, w.finding.squashSafe())
		})
	}

	// A failed read of one baseline leaves only its comparison incomplete.
	w := squashWalk{
		original: &treeReference{readErr: errors.New("unavailable")}, supplied: supplied,
		after: tree(map[string]*fstypes.Stat{"/etc/f": plain, "/opt/p": plain}, map[string]string{"/etc/f": "old", "/opt/p": "two"}),
	}
	w.walk(t.Context(), "/", true, true)
	require.ErrorContains(t, w.finding.originalErr, "read original /")
	assert.False(t, w.finding.squashSafe(), "an incomplete check leaves the squash unverified")
	assert.NoError(t, w.finding.suppliedErr)
	assert.Equal(t, "/opt/p", w.finding.fallbackLost, "the supplied comparison still runs")
}

func TestSquashFindingChoose(t *testing.T) {
	unavailable := errors.New("unavailable")
	for _, tc := range []struct {
		name    string
		finding squashFinding
		squash  bool
		err     bool
	}{
		{"nothing found", squashFinding{}, true, false},
		{"a clean fallback keeps a change the squash would lose", squashFinding{squashLost: "/f"}, false, false},
		{"neither keeps the change", squashFinding{squashLost: "/f", fallbackLost: "/f"}, false, true},
		{"the squash would lose it and the fallback is unchecked", squashFinding{squashLost: "/f", suppliedErr: unavailable}, false, true},
		{"a fallback loss fails an unsquashable result", squashFinding{unsquashable: "/a", fallbackLost: "/p"}, false, true},
		{"a fallback loss does not fail a safe squash", squashFinding{fallbackLost: "/p"}, true, false},
		{"an unchecked squash uses the fallback", squashFinding{originalErr: unavailable}, false, false},
		{"unchecked either way, as for a first patch", squashFinding{originalErr: unavailable, suppliedErr: unavailable}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			squash, err := tc.finding.choose()
			assert.Equal(t, tc.squash, squash)
			if tc.err {
				require.ErrorIs(t, err, ErrUnexportableChange)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

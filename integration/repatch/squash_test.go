package repatch

import (
	"archive/tar"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/moby/buildkit/client"
	_ "github.com/moby/buildkit/client/connhelper/dockercontainer"
	_ "github.com/moby/buildkit/client/connhelper/podmancontainer"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
)

var buildkitAddr string

func TestMain(m *testing.M) {
	flag.StringVar(&buildkitAddr, "addr", "", "BuildKit address")
	flag.Parse()
	os.Exit(m.Run())
}

// connect returns a client for the BuildKit at -addr, without which the test
// is skipped.
func connect(ctx context.Context, t *testing.T) *client.Client {
	t.Helper()
	if buildkitAddr == "" {
		t.Skip("set -addr to a BuildKit address")
	}
	c, err := buildkit.NewClient(ctx, buildkit.Opts{Addr: buildkitAddr})
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

// exported is an image BuildKit exported: its layer count, its flattened
// filesystem entries by path and the contents of its small regular files.
type exported struct {
	layers   int
	entries  map[string]*tar.Header
	contents map[string]string
}

// exportState exports state as it is.
func exportState(ctx context.Context, t *testing.T, c *client.Client, state *llb.State) exported {
	t.Helper()
	return export(ctx, t, c, func(context.Context, gwclient.Client) llb.State { return *state })
}

// export exports the state build returns, with the gateway it runs on, for
// linux/amd64.
func export(ctx context.Context, t *testing.T, c *client.Client, build func(context.Context, gwclient.Client) llb.State) exported {
	t.Helper()
	reader, writer := io.Pipe()
	dir := t.TempDir()
	extracted := make(chan error, 1)
	go func() { extracted <- untar(reader, dir) }()
	_, err := c.Build(ctx, client.SolveOpt{Exports: []client.ExportEntry{{
		Type:   client.ExporterOCI,
		Attrs:  map[string]string{"oci-mediatypes": "true"},
		Output: func(map[string]string) (io.WriteCloser, error) { return writer, nil },
	}}}, "", func(ctx context.Context, gw gwclient.Client) (*gwclient.Result, error) {
		state := build(ctx, gw)
		definition, err := state.Marshal(ctx, llb.LinuxAmd64)
		if err != nil {
			return nil, err
		}
		return gw.Solve(ctx, gwclient.SolveRequest{Definition: definition.ToPB(), Evaluate: true})
	}, nil)
	require.NoError(t, err)
	require.NoError(t, <-extracted)

	path, err := layout.FromPath(dir)
	require.NoError(t, err)
	index, err := path.ImageIndex()
	require.NoError(t, err)
	manifest, err := index.IndexManifest()
	require.NoError(t, err)
	require.Len(t, manifest.Manifests, 1)
	image, err := path.Image(manifest.Manifests[0].Digest)
	require.NoError(t, err)
	layers, err := image.Layers()
	require.NoError(t, err)

	result := exported{layers: len(layers), entries: map[string]*tar.Header{}, contents: map[string]string{}}
	flat := tar.NewReader(mutate.Extract(image))
	for {
		header, err := flat.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		name := strings.TrimPrefix(header.Name, "./")
		result.entries[name] = header
		if header.Typeflag == tar.TypeReg && header.Size <= 1024 {
			data, err := io.ReadAll(flat)
			require.NoError(t, err)
			result.contents[name] = string(data)
		}
	}
	return result
}

func untar(reader io.Reader, dir string) error {
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.Clean("/"+header.Name))
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			file, err := os.Create(target)
			if err != nil {
				return err
			}
			// BuildKit's own export of a small test image; bound it anyway.
			if _, err := io.Copy(file, io.LimitReader(archive, 1<<30)); err != nil {
				file.Close()
				return err
			}
			if err := file.Close(); err != nil {
				return err
			}
		}
	}
}

// A re-patch is squashed into one layer above the original. The layer must
// keep the files earlier patches deleted deleted, and keep ownership, modes,
// extended attributes, file capabilities and hard links.
func TestSquashRepatchKeepsDeletionsAndMetadata(t *testing.T) {
	ctx := context.Background()
	c := connect(ctx, t)
	sh := func(state llb.State, script string) llb.State {
		return state.Run(llb.Args([]string{"/bin/sh", "-ec", script})).Root()
	}
	original := sh(llb.Image("docker.io/library/alpine:3.20"), `apk add --no-cache attr libcap >/dev/null
mkdir -p /t; echo keep >/t/keep; echo del >/t/del; echo a >/t/hl1; ln /t/hl1 /t/hl2
chown 1234:5678 /t/keep; chmod 4755 /t/keep`)
	// The previous patch deletes /t/del and adds a file with a capability.
	supplied := sh(original, `rm /t/del; echo v1 >/t/new1; ln /t/new1 /t/new1hl
cp /bin/busybox /t/capnew; setcap cap_net_raw+ep /t/capnew`)
	// The new patch, applied to the supplied image, deletes /t/keep and adds a
	// file with an owner, a setgid mode and an extended attribute.
	final := sh(supplied, `echo v2 >/t/new2; chown 4321:8765 /t/new2; chmod 2750 /t/new2
setfattr -n user.n -v w /t/new2; rm /t/keep`)

	originalLayers := exportState(ctx, t, c, &original).layers
	plain := exportState(ctx, t, c, &final)
	squashedState := buildkit.SquashRepatch(&buildkit.Config{
		ImageState: original, PatchedImageState: supplied, PatchedConfigData: []byte(`{"config":{}}`),
	}, &final)
	result := exportState(ctx, t, c, &squashedState)
	unsquashed, squashed := plain.entries, result.entries

	assert.Equal(t, originalLayers+2, plain.layers, "without squashing, each patch adds a layer")
	assert.Equal(t, originalLayers+1, result.layers, "squashed, the original's layers and one patch layer")
	assert.NotContains(t, squashed, "t/del", "a file the previous patch deleted stays deleted")
	assert.NotContains(t, squashed, "t/keep", "a file the new patch deleted is deleted")
	require.Contains(t, squashed, "t/new2")
	assert.Equal(t, 4321, squashed["t/new2"].Uid)
	assert.Equal(t, 8765, squashed["t/new2"].Gid)
	assert.Equal(t, int64(0o2750), squashed["t/new2"].Mode&0o7777)
	require.Contains(t, squashed, "t/capnew")
	assert.NotEmpty(t, squashed["t/capnew"].PAXRecords["SCHILY.xattr.security.capability"], "file capabilities are kept")

	// The squashed image has exactly the filesystem of the unsquashed one.
	links := func(entries map[string]*tar.Header) map[string]string {
		groups := map[string]string{}
		for name, header := range entries {
			if header.Typeflag == tar.TypeLink {
				target := strings.TrimPrefix(header.Linkname, "./")
				groups[name], groups[target] = target, target
			}
		}
		return groups
	}
	assert.Equal(t, links(unsquashed), links(squashed), "hard links are kept")
	require.Len(t, squashed, len(unsquashed))
	for name, want := range unsquashed {
		got, ok := squashed[name]
		require.True(t, ok, "missing %s", name)
		assert.Equal(t, want.Uid, got.Uid, name)
		assert.Equal(t, want.Gid, got.Gid, name)
		assert.Equal(t, want.Mode, got.Mode, name)
		assert.Equal(t, want.Size, got.Size, name)
		assert.Equal(t, want.Linkname != "" && want.Typeflag == tar.TypeSymlink, got.Linkname != "" && got.Typeflag == tar.TypeSymlink, name)
		assert.Equal(t, want.PAXRecords, got.PAXRecords, name)
	}
}

// The squash compares the original with the result the way the containerd
// differ does, which takes a file with the same mode, owner, size and
// sub-second modification time as unchanged without reading it. BuildKit
// applies the same rule to each layer it exports, so such a change cannot be
// exported at all, and the re-patch fails rather than keep the old content.
func TestSafeSquashRepatchRefusesChangesTheDifferMisses(t *testing.T) {
	ctx := context.Background()
	c := connect(ctx, t)
	sh := func(state llb.State, script string) llb.State {
		return state.Run(llb.Args([]string{"/bin/sh", "-ec", script})).Root()
	}
	// /t/ref has a sub-second modification time, which /t/same copies.
	original := sh(llb.Image("docker.io/library/alpine:3.20"), `apk add --no-cache attr >/dev/null
mkdir -p /t; touch /t/ref; echo old >/t/same; touch -r /t/ref /t/same`)
	supplied := sh(original, `echo v1 >/t/new1`)
	config := &buildkit.Config{ImageState: original, PatchedImageState: supplied, PatchedConfigData: []byte(`{"config":{}}`)}
	// safeSquash builds the safely squashed re-patch final, which must succeed.
	safeSquash := func(config *buildkit.Config, final llb.State) func(context.Context, gwclient.Client) llb.State {
		return func(ctx context.Context, gw gwclient.Client) llb.State {
			squashed, err := buildkit.SafeSquashRepatch(ctx, gw, config, &final)
			require.NoError(t, err)
			return squashed
		}
	}

	rewritten := sh(supplied, `echo new >/t/same; touch -r /t/ref /t/same`)
	plainSquash := buildkit.SquashRepatch(config, &rewritten)
	plain := exportState(ctx, t, c, &plainSquash)
	t.Logf("plain squash keeps /t/same as %q", plain.contents["t/same"])
	var squashErr error
	_, err := c.Build(ctx, client.SolveOpt{}, "", func(ctx context.Context, gw gwclient.Client) (*gwclient.Result, error) {
		_, squashErr = buildkit.SafeSquashRepatch(ctx, gw, config, &rewritten)
		return gwclient.NewResult(), nil
	}, nil)
	require.NoError(t, err)
	require.ErrorIs(t, squashErr, buildkit.ErrUnexportableChange)

	originalLayers := exportState(ctx, t, c, &original).layers

	// A new file with an extended attribute the squash would not write keeps
	// the result unsquashed.
	labeled := sh(supplied, `echo l >/t/labeled; setfattr -n user.k -v v /t/labeled`)
	result := export(ctx, t, c, safeSquash(config, labeled))
	assert.Greater(t, result.layers, originalLayers+1, "the squash is not used")

	// Otherwise the squash is used.
	clean := sh(supplied, `echo changed >/t/same`)
	result = export(ctx, t, c, safeSquash(config, clean))
	assert.Equal(t, originalLayers+1, result.layers)
	assert.Equal(t, "changed\n", result.contents["t/same"])
	assert.Equal(t, "v1\n", result.contents["t/new1"])

	// The previous patch changed /t/same. Restoring its original stats with
	// other content is lost only by the squash, so the re-patch, built as the
	// package managers build it, is kept unsquashed and keeps the change.
	previous := sh(original, `echo previous >/t/same`)
	restored := sh(previous, `echo new >/t/same; touch -r /t/ref /t/same`)
	repatched := llb.Merge([]llb.State{original, llb.Diff(original, previous), llb.Diff(previous, restored)})
	restoreConfig := &buildkit.Config{ImageState: original, PatchedImageState: previous, PatchedConfigData: []byte(`{"config":{}}`)}
	result = export(ctx, t, c, safeSquash(restoreConfig, repatched))
	assert.Greater(t, result.layers, originalLayers+1, "the squash is not used")
	assert.Equal(t, "new\n", result.contents["t/same"])
}

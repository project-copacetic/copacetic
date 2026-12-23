package generate

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/buildkit/client"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"
)

func testPatchLayer(files []byte) *patchLayer {
	return &patchLayer{platform: ispec.Platform{OS: "linux", Architecture: "amd64"}, files: files}
}

// treeRef is a file tree given as path to mode.
type treeRef struct {
	gwclient.Reference
	entries map[string]fs.FileMode
}

func (r treeRef) ReadDir(_ context.Context, request gwclient.ReadDirRequest) ([]*fstypes.Stat, error) {
	var stats []*fstypes.Stat
	for name, mode := range r.entries {
		if path.Dir(name) == request.Path {
			stats = append(stats, &fstypes.Stat{Path: path.Base(name), Mode: uint32(mode)})
		}
	}
	return stats, nil
}

func (r treeRef) StatFile(_ context.Context, request gwclient.StatRequest) (*fstypes.Stat, error) {
	mode, ok := r.entries[request.Path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return &fstypes.Stat{Path: path.Base(request.Path), Mode: uint32(mode)}, nil
}

func TestFindRemovedPaths(t *testing.T) {
	const dir, file, link = fs.ModeDir | 0o755, fs.FileMode(0o644), fs.ModeSymlink | 0o777
	base := treeRef{entries: map[string]fs.FileMode{
		"/usr":                          dir,
		"/usr/old-1.dist-info":          dir,
		"/usr/old-1.dist-info/METADATA": file,
		"/usr/kept":                     dir,
		"/usr/kept/stale":               file,
		"/usr/kept/same":                file,
		"/usr/replaced":                 dir, // removed and created again
		"/usr/replaced/a":               file,
		"/lib":                          dir, // becomes a link
		"/lib/x":                        file,
		"/data":                         link, // becomes a directory
		"/link":                         file, // becomes a link, which COPY replaces
	}}
	patched := treeRef{entries: map[string]fs.FileMode{
		"/usr":                 dir,
		"/usr/old-2.dist-info": dir,
		"/usr/kept":            dir,
		"/usr/kept/same":       file,
		"/usr/replaced":        dir,
		"/usr/replaced/b":      file,
		"/lib":                 link,
		"/data":                dir,
		"/link":                link,
	}}
	removed, err := findRemovedPaths(t.Context(), base, patched)
	require.NoError(t, err)
	assert.Equal(t, []string{"/usr/kept/stale", "/usr/old-1.dist-info", "/usr/replaced/a"}, removed.gone)
	assert.Equal(t, []string{"/data", "/lib"}, removed.retyped)

	removed, err = findRemovedPaths(t.Context(), base, base)
	require.NoError(t, err)
	assert.Equal(t, &removedPaths{}, removed)
}

func TestCheckEntryName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/b", "a\x00", "\xff"} {
		assert.Error(t, checkEntryName(&fstypes.Stat{Path: name}), "%q", name)
	}
	assert.NoError(t, checkEntryName(&fstypes.Stat{Path: "a b\n\"$(x)"}))
}

// decodeRun returns the words of the RUN instructions in a Dockerfile.
func decodeRun(t *testing.T, dockerfile string) [][]string {
	t.Helper()
	var commands [][]string
	for _, instruction := range strings.Split(strings.ReplaceAll(dockerfile, "\\\n", ""), "\n") {
		if arguments, ok := strings.CutPrefix(instruction, "RUN "); ok {
			var words []string
			_, list, found := strings.Cut(arguments, "[")
			require.True(t, found, arguments)
			require.NoError(t, json.Unmarshal([]byte("["+list), &words))
			commands = append(commands, words)
		}
	}
	return commands
}

func TestPatchLayerDockerfile(t *testing.T) {
	awkward := []string{"/a b", "/new\nline", `/"quoted" \`, "/$HOME", "/<<EOF", "/# comment", "/-rf"}
	layer := testPatchLayer(nil)
	layer.removed = &removedPaths{gone: awkward, retyped: []string{"/lib"}}
	layer.remove = removeCommand{argv: []string{"/bin/rm"}}

	dockerfile, err := layer.dockerfile("example.com/app:1")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(dockerfile, "FROM --platform=linux/amd64 example.com/app:1\nRUN "), dockerfile)
	assert.NotContains(t, dockerfile, "USER")
	assert.Equal(t, [][]string{
		{"/bin/rm", "-rf", "--", "/lib"},
		append([]string{"/bin/rm", "-rf", "--"}, awkward...),
	}, decodeRun(t, dockerfile))
	assert.Less(t, strings.Index(dockerfile, `"/lib"`), strings.Index(dockerfile, "COPY patch/ /"))
	assert.Less(t, strings.Index(dockerfile, "COPY patch/ /"), strings.Index(dockerfile, `"/a b"`))

	// Another user is left and restored.
	layer.removed, layer.imageUser = &removedPaths{gone: []string{"/x"}}, "node:node"
	dockerfile, err = layer.dockerfile("example.com/app:1")
	require.NoError(t, err)
	assert.Regexp(t, `(?s)COPY patch/ /\nUSER 0:0\nRUN .*\nUSER node:node\nLABEL `, dockerfile)

	layer.imageUser = "a\nRUN evil"
	_, err = layer.dockerfile("example.com/app:1")
	require.ErrorContains(t, err, "cannot restore the image's user")

	// A tool from another image has the platform of the patched image.
	layer.imageUser = ""
	layer.platform = ispec.Platform{OS: "linux", Architecture: "arm64"}
	layer.remove = findRemoveCommand(t.Context(), treeRef{}, treeRef{})
	dockerfile, err = layer.dockerfile("example.com/app:1")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(dockerfile, "FROM --platform=linux/arm64 "+removeToolImage+" AS copa-rm\nFROM --platform=linux/arm64 example.com/app:1\n"), dockerfile)
	dockerfile, err = layer.dockerfile(removeToolStage)
	require.NoError(t, err)
	assert.Contains(t, dockerfile, "\nFROM --platform=linux/arm64 copa-rm:latest\n", "the image must not be taken for the stage")
	layer.platform.Architecture = "amd64"

	// Nothing removed leaves the Dockerfile without a RUN.
	layer.removed = &removedPaths{}
	dockerfile, err = layer.dockerfile("example.com/app:1")
	require.NoError(t, err)
	assert.Regexp(t, `^FROM --platform=linux/amd64 example.com/app:1\nCOPY patch/ /\nLABEL sh.copa.image.patched="[^"]+"\n$`, dockerfile)
}

func TestRemoveInstructionsSplitLongLists(t *testing.T) {
	paths := make([]string, 0, 3000)
	for range cap(paths) {
		paths = append(paths, "/"+strings.Repeat("x", 400))
	}
	instructions, err := removeCommand{argv: []string{"/bin/rm"}}.instructions(paths)
	require.NoError(t, err)
	commands := decodeRun(t, instructions)
	require.Len(t, commands, 3)
	var got []string
	for _, command := range commands {
		got = append(got, command[3:]...)
	}
	assert.True(t, slices.Equal(paths, got))
}

func TestFindRemoveCommand(t *testing.T) {
	with := treeRef{entries: map[string]fs.FileMode{"/usr/bin/rm": 0o755}}
	without := treeRef{}
	assert.Equal(t, removeCommand{argv: []string{"/usr/bin/rm"}}, findRemoveCommand(t.Context(), with, with))
	for _, refs := range [][2]treeRef{{without, without}, {with, without}, {without, with}} {
		command := findRemoveCommand(t.Context(), refs[0], refs[1])
		assert.Contains(t, command.options, "from="+removeToolStage+",")
		assert.Equal(t, removeToolImage, command.image)
		assert.Equal(t, []string{removeToolMount + "/busybox", "rm"}, command.argv)
	}
}

func TestGenerateValidatesRequest(t *testing.T) {
	originalBkNewClient := bkNewClient
	t.Cleanup(func() { bkNewClient = originalBkNewClient })
	bkNewClient = func(context.Context, buildkit.Opts) (*client.Client, error) { return nil, assert.AnError }

	report := filepath.Join(t.TempDir(), "report.json")
	require.NoError(t, os.WriteFile(report, []byte(`{
		"apiVersion": "v1alpha2",
		"metadata": {"os": {"type": "alpine", "version": "3.20"}, "config": {"arch": "arm64"}},
		"osupdates": [], "langupdates": []}`), 0o600))

	tests := []struct {
		name      string
		opts      types.Options
		wantError string
	}{
		{"several platforms", types.Options{Platforms: []string{"linux/amd64", "linux/arm64"}}, "only one platform is supported"},
		{"unknown platform", types.Options{Platforms: []string{"linux/mips"}}, "unsupported platform"},
		{"report for another platform", types.Options{Platforms: []string{"linux/amd64"}, Report: report}, "does not match target platform linux/amd64"},
		{"report for the platform", types.Options{Platforms: []string{"linux/arm64"}, Report: report}, assert.AnError.Error()},
		{"library without a report", types.Options{PkgTypes: utils.PkgTypeLibrary}, "require a scanner report"},
		{"misspelled package type", types.Options{PkgTypes: "Library", Report: report}, "invalid package type 'Library'"},
		{"default package types", types.Options{}, assert.AnError.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			opts.Image, opts.Scanner = "alpine:3.20", "native"
			require.ErrorContains(t, generateWithContext(t.Context(), make(chan error, 1), &opts), tt.wantError)
		})
	}
}

func TestCheckImagePlatform(t *testing.T) {
	arm64 := &ispec.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	assert.NoError(t, checkImagePlatform("app", &ispec.Platform{OS: "linux", Architecture: "arm64"}, arm64))
	assert.NoError(t, checkImagePlatform("app", &ispec.Platform{}, arm64))
	assert.ErrorContains(t, checkImagePlatform("app", &ispec.Platform{OS: "linux", Architecture: "amd64"}, arm64), "is for linux/amd64, not linux/arm64")
}

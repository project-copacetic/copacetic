package discovery

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGoDetectorStripped(t *testing.T) {
	if testing.Short() {
		t.Skip("builds stripped Go executables")
	}
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "local"), 0o700))
	for name, data := range map[string]string{
		"go.mod":       "module example.com/app\ngo 1.22\nrequire example.com/lib v1.2.3\nreplace example.com/lib => ./local\n",
		"main.go":      "package main\nimport _ \"example.com/lib\"\nfunc main() {}\n",
		"local/go.mod": "module example.com/lib\ngo 1.22\n",
		"local/lib.go": "package lib\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
	}
	for _, platform := range []string{"linux", "windows", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-ldflags=-s -w", "-o", "renamed", ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "CGO_ENABLED=0", "GOARCH=amd64", "GOOS="+platform)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)
			file := filepath.Join(dir, "renamed")
			require.NoError(t, os.Chmod(file, 0o600))
			data, err := os.ReadFile(file)
			require.NoError(t, err)
			info, err := buildinfo.Read(bytes.NewReader(data))
			require.NoError(t, err)
			got, err := (GoDetector{}).Detect(t.Context(), bytes.NewReader(data), int64(len(data)))
			require.NoError(t, err)
			require.Len(t, got, 3)
			require.Equal(t, "runtime", got[0].Type)
			require.Equal(t, "go", got[0].Name)
			require.Equal(t, info.GoVersion, got[0].Version)
			require.Equal(t, "example.com/app", got[1].Name)
			require.Equal(t, "example.com/lib", got[2].Name)
			for _, c := range got[1:] {
				require.True(t, c.Private)
				require.Empty(t, c.Version)
				require.Equal(t, "pkg:golang/"+c.Name, c.PURL)
				require.Empty(t, c.Paths)
				require.NotEmpty(t, c.Evidence)
			}
			i := bytes.LastIndex(data, []byte("\xff Go buildinf:"))
			require.NotEqual(t, -1, i)
			// The linker magic survives but the version length is corrupt.
			for j := range 10 {
				data[i+32+j] = 0xff
			}
			got, err = (GoDetector{}).Detect(t.Context(), bytes.NewReader(data), int64(len(data)))
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

func TestGoDetectorModules(t *testing.T) {
	info := &debug.BuildInfo{
		GoVersion: "go1.25.3-vendor",
		Main:      debug.Module{Path: "github.com/org/app/v2", Version: "v2.1.0"},
		Deps: []*debug.Module{
			{Path: "example.com/original", Version: "v1.1.0", Replace: &debug.Module{Path: "github.com/fork/mod", Version: "v1.2.3"}},
			{Path: "example.com/replaced", Version: "v1.0.0", Replace: &debug.Module{Path: "/home/user/project", Version: "(devel)"}},
			{Path: "example.com/modified", Version: "v1.2.3+dirty"},
		},
	}
	got, err := goComponents(t.Context(), info)
	require.NoError(t, err)
	require.Len(t, got, 5)
	require.Equal(t, info.GoVersion, got[0].Version)
	require.Equal(t, "pkg:golang/github.com/org/app/v2@v2.1.0", got[1].PURL)
	require.Equal(t, "github.com/fork/mod", got[2].Name)
	require.Equal(t, "pkg:golang/github.com/fork/mod@v1.2.3", got[2].PURL)
	require.Equal(t, "example.com/replaced", got[3].Name)
	for i, c := range got[1:] {
		require.Equal(t, "library", c.Type)
		require.Equal(t, "golang", c.Ecosystem)
		require.Equal(t, i >= 2, c.Private)
		require.Equal(t, i >= 2, c.Version == "")
	}
}

func TestGoDetectorObjectLimits(t *testing.T) {
	// Check the guard itself: no reason to ask debug/elf to decompress a
	// name table just to decide whether it is safe to probe the binary.
	header := elf.Header64{Shoff: 64, Shnum: 2, Shentsize: 64, Shstrndx: 1}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	data := make([]byte, 192)
	_, err := binary.Encode(data, binary.LittleEndian, header)
	require.NoError(t, err)
	for _, tc := range []struct {
		names   elf.Section64
		allowed bool
	}{
		{elf.Section64{Size: 50}, true},
		{elf.Section64{Size: 1 << 30}, false},
		{elf.Section64{Size: 50, Flags: uint64(elf.SHF_COMPRESSED)}, false},
	} {
		_, err := binary.Encode(data[128:], binary.LittleEndian, tc.names)
		require.NoError(t, err)
		require.Equal(t, tc.allowed, boundedObject(bytes.NewReader(data)))
	}
}

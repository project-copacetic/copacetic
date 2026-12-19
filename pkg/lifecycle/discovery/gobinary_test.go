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

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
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
			require.Equal(t, lifecycle.Runtime, got[0].Type)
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
		require.Equal(t, lifecycle.Library, c.Type)
		require.Equal(t, "golang", c.Ecosystem)
		require.Equal(t, i >= 2, c.Private)
		require.Equal(t, i >= 2, c.Version == "")
	}
}

func TestGoDetectorObjectLimits(t *testing.T) {
	// A minimal ELF with pointer-based (pre-Go 1.18) linker metadata. A
	// valid name table must expose the runtime; unsafe ones must not.
	data := make([]byte, 512)
	put := func(off int, v any) {
		t.Helper()
		_, err := binary.Encode(data[off:], binary.LittleEndian, v)
		require.NoError(t, err)
	}
	header := elf.Header64{Version: 1, Shoff: 64, Shnum: 3, Shentsize: 64, Shstrndx: 1, Phoff: 256, Phnum: 1, Phentsize: 56}
	copy(header.Ident[:], elf.ELFMAG)
	header.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	header.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	header.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	put(0, header)
	put(192, elf.Section64{Name: 1, Type: uint32(elf.SHT_PROGBITS), Off: 384, Addr: 384, Size: 32})
	put(256, elf.Prog64{Type: uint32(elf.PT_LOAD), Filesz: 512, Memsz: 512})
	copy(data[320:], "\x00.go.buildinfo\x00")
	copy(data[384:], "\xff Go buildinf:\x08\x00")
	put(400, uint64(416))
	put(416, [2]uint64{432, 8})
	copy(data[432:], "go1.17.8")
	for _, tc := range []struct {
		names   elf.Section64
		allowed bool
	}{
		{elf.Section64{Size: 50}, true},
		{elf.Section64{Size: 1 << 30}, false},
		{elf.Section64{Size: 50, Flags: uint64(elf.SHF_COMPRESSED)}, false},
	} {
		tc.names.Type, tc.names.Off = uint32(elf.SHT_STRTAB), 320
		put(128, tc.names)
		var readNames bool
		file := bytes.NewReader(data)
		got, err := (GoDetector{}).Detect(t.Context(), probeReadAt(func(b []byte, off int64) (int, error) {
			readNames = readNames || off == 320
			return file.ReadAt(b, off)
		}), int64(len(data)))
		require.NoError(t, err)
		require.Equal(t, tc.allowed, readNames, "unsafe tables must not be read or decompressed")
		if tc.allowed {
			require.Equal(t, []Component{{Type: lifecycle.Runtime, Name: "go", Version: "go1.17.8", Evidence: "Go build info"}}, got)
		} else {
			require.Empty(t, got)
		}
	}
}

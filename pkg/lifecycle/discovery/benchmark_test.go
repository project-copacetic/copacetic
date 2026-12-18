package discovery

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Build outside the timed region. The stripped, renamed fixture must be found
// by its contents; padding changes its size, not its Go build information.
func goFixture(t testing.TB) []byte {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main; func main(){}"), 0o600))
	cmd := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-ldflags=-s -w", "-o", "tool", "main.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	data, err := os.ReadFile(filepath.Join(dir, "tool"))
	require.NoError(t, err)
	return data
}

func BenchmarkLifecycleDiscovery(b *testing.B) {
	tool := goFixture(b)
	for _, tc := range []struct {
		name         string
		size, copies int
	}{
		{"GoSmall", len(tool), 1}, {"Go8MiB", 8 << 20, 1}, {"Go8MiBPlusOne", 8<<20 + 1, 1}, {"GoCopies", len(tool), 12},
	} {
		b.Run(tc.name, func(b *testing.B) {
			root := b.TempDir()
			for i := range tc.copies {
				name := filepath.Join(root, fmt.Sprint(i))
				require.NoError(b, os.WriteFile(name, tool, 0o600))
				require.NoError(b, os.Truncate(name, int64(tc.size)))
			}
			b.ReportAllocs()
			for b.Loop() {
				inv, err := ScanRoot(b.Context(), root)
				if err != nil || len(inv.Gaps) != 0 || len(inv.Components) != tc.copies {
					b.Fatalf("unexpected scan result: %v %v", inv, err)
				}
			}
		})
	}
	b.Run("SmallFiles", func(b *testing.B) {
		root := b.TempDir()
		for i := range 1200 {
			require.NoError(b, os.WriteFile(filepath.Join(root, fmt.Sprint(i)), []byte("plain text"), 0o600))
		}
		b.ReportAllocs()
		for b.Loop() {
			inv, err := ScanRoot(b.Context(), root)
			if err != nil || len(inv.Gaps)+len(inv.Components) != 0 {
				b.Fatalf("unexpected scan result: %v %v", inv, err)
			}
		}
	})
}

func BenchmarkInterpreterHints(b *testing.B) {
	for _, tc := range []struct{ name, tail, want string }{
		{"UnrelatedPythonText", "python script\x00Python development\x00", ""},
		{"PythonInterpreter", "Py_BytesMain\x00libpython3.12.so\x00", "3.12"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data := append(make([]byte, 1<<20), tc.tail...)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				var hints interpreterHints
				hints.observe(data)
				if hints.python != tc.want {
					b.Fatalf("got %q, want %q", hints.python, tc.want)
				}
			}
		})
	}
}

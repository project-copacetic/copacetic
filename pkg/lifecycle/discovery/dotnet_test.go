package discovery

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

const (
	includedConfig   = `{"runtimeOptions":{"tfm":"net8.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.11"},{"name":"Microsoft.AspNetCore.App","version":"8.0.10"}]}}`
	referencedConfig = `{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}`
	packageDeps      = `{"libraries":{"Demo/1.0.0":{"type":"project"},"Foo.Bar/1.2.3-beta+1":{"type":"package"}}}`
)

func TestDotnetManifest(t *testing.T) {
	config := "/opt/app/bin/My.App.runtimeconfig.json"
	deps := "/opt/app/bin/My.App.deps.json"
	got, err := dotnetManifest(config, []byte("\xef\xbb\xbf"+includedConfig))
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "dotnet", got[0].Name)
	require.Equal(t, lifecycle.Runtime, got[0].Type)
	require.Equal(t, "8.0.11", got[0].Version)
	require.Empty(t, got[0].Paths)
	require.NotEmpty(t, got[0].Evidence)

	got, err = dotnetManifest(deps, []byte(packageDeps))
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, lifecycle.Library, got[0].Type)
	require.Equal(t, "nuget", got[0].Ecosystem)
	require.Equal(t, "Foo.Bar", got[0].Name)
	require.Equal(t, "1.2.3-beta+1", got[0].Version)
	require.Equal(t, "pkg:nuget/Foo.Bar@1.2.3-beta%2B1", got[0].PURL)
	require.Empty(t, got[0].Paths)
	require.NotEmpty(t, got[0].Evidence)

	got, err = dotnetManifest(deps, []byte(`{"libraries":{
		"runtimepack.Microsoft.NETCore.App.Runtime.linux-musl-x64/8.0.12":{"type":"runtimepack"},
		"runtimepack.Microsoft.AspNetCore.App.Runtime.linux-musl-x64/8.0.10":{"type":"runtimepack"},
		"Microsoft.NETCore.App/8.0.0":{"type":"reference"}}}`))
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "dotnet", got[0].Name)
	require.Equal(t, "8.0.12", got[0].Version)

	for _, data := range []string{referencedConfig, `{"runtimeOptions":{"frameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"}]}}`, `{"runtimeOptions":{"tfm":"net9.0"}}`} {
		got, err = dotnetManifest(config, []byte(data))
		require.NoError(t, err)
		require.Empty(t, got)
	}
}

func TestDotnetManifestOrderAndLimit(t *testing.T) {
	const pack = "Microsoft.NETCore.App.Runtime.linux-x64"
	data := `{"libraries":{"Z/1":{"type":"package"},"` + pack + `/9.0.1":{"type":"Package"},"A/3":{"type":"package"}}}`
	got, err := dotnetManifest(dotnetDeps, []byte(data))
	require.NoError(t, err)
	require.Len(t, got, 4)
	require.Equal(t, []string{"Z", "dotnet", pack, "A"}, []string{got[0].Name, got[1].Name, got[2].Name, got[3].Name})
	require.Equal(t, "deps.json runtime pack", got[1].Evidence)

	// The bound counts every entry, even those that don't produce evidence.
	var deps bytes.Buffer
	deps.WriteString(`{"libraries":{`)
	for i := range 65536 {
		fmt.Fprintf(&deps, `"%d/1":{"type":"project"},`, i)
	}
	deps.WriteString(`"extra/1":{"type":"package"}}}`)
	got, err = dotnetManifest(dotnetDeps, deps.Bytes())
	require.Error(t, err)
	require.Empty(t, got)
}

func TestDotnetManifestMalformed(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"x.deps.json", `{`},
		{"x.deps.json", `{"libraries":null}`},
		{"x.deps.json", `{"libraries":{"A/1":{"type":"package"},"A/1":{"type":"project"}}}`},
		{"x.deps.json", `{"libraries":{"NoVersion":{"type":"package"}}}`},
		{"x.deps.json", `{"libraries":{"Foo/1.2.3":{"type":"package"},"Bar/invalid":{"type":"package"}}}`},
		{"x.runtimeconfig.json", `null`},
		{"x.runtimeconfig.json", `{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App"}]}}`},
	} {
		got, err := dotnetManifest(tc.name, []byte(tc.data))
		require.Error(t, err, tc.data)
		require.Empty(t, got)
	}
}

// Write the SDK's binary wire layout independently of the reader. Start the
// signature across a read boundary; use a two-byte length for the DLL name.
func dotnetFixture(t *testing.T, major uint32, config string) ([]byte, int) {
	t.Helper()
	b := bytes.NewBuffer(make([]byte, (1<<20)-16))
	copy(b.Bytes(), "MZ")
	marker := b.Len()
	b.WriteString("\x8b\x12\x02\xb9\x6a\x61\x20\x38\x72\x7b\x93\x02\x14\xd7\xa0\x32\x13\xf5\xb9\xe6\xef\xae\x33\x18\xee\x3b\x2d\xce\x24\xb3\x6a\xae")
	dll := int64(b.Len())
	b.WriteString("DLL")
	deps := int64(b.Len())
	b.WriteString(packageDeps)
	cfg := int64(b.Len())
	b.WriteString(config)
	header := b.Len()
	_, err := binary.Encode(b.Bytes()[marker-8:], binary.LittleEndian, int64(header))
	require.NoError(t, err)
	write := func(v any) { require.NoError(t, binary.Write(b, binary.LittleEndian, v)) }
	write([]uint32{major, 0, 3})
	b.WriteString("\x03abc")
	if major >= 2 {
		write([]int64{deps, int64(len(packageDeps)), cfg, int64(len(config)), 0})
	}
	entry := func(off, size, compressed int64, kind byte, name string) {
		write([]int64{off, size})
		if major >= 6 {
			write(compressed)
		}
		if major == 1 {
			kind = 0
		}
		write(kind)
		b.Write(binary.AppendUvarint(nil, uint64(len(name))))
		b.WriteString(name)
	}
	if major == 6 {
		entry(dll, 1<<20, 3, 1, strings.Repeat("x", 128)+".dll")
	} else {
		entry(dll, 3, 0, 1, "app.dll")
	}
	entry(deps, int64(len(packageDeps)), 0, 3, "app.deps.json")
	entry(cfg, int64(len(config)), 0, 4, "app.runtimeconfig.json")
	return b.Bytes(), header
}

func TestDotnetDetector(t *testing.T) {
	for _, tc := range []struct {
		major  uint32
		config string
		want   int
	}{
		{1, referencedConfig, 1},
		{2, includedConfig, 2},
		{6, includedConfig, 2},
		{6, referencedConfig, 1},
	} {
		data, _ := dotnetFixture(t, tc.major, tc.config)
		got, err := (DotnetDetector{}).Detect(t.Context(), bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		require.Len(t, got, tc.want)
		if tc.want == 2 {
			require.Equal(t, "dotnet", got[0].Name)
			require.Equal(t, "8.0.11", got[0].Version)
		}
		require.Equal(t, "Foo.Bar", got[tc.want-1].Name)
		for _, c := range got {
			require.Contains(t, c.Evidence, "single-file")
			require.Empty(t, c.Paths)
		}
	}
}

func TestDotnetDetectorMalformed(t *testing.T) {
	data, header := dotnetFixture(t, 6, includedConfig)
	marker := bytes.Index(data, bundleSignature)
	dll := header + 16 + 40
	deps := dll + 24 + 1 + 2 + 132
	for _, tc := range []struct {
		name  string
		off   int
		value int64
	}{
		{"header outside file", marker - 8, -1},
		{"unsupported version", header, 7},
		{"too many entries", header + 8, math.MaxInt32},
		{"inconsistent location", header + 16, 1},
		{"overflowing file offset", dll, math.MaxInt64},
		{"negative size", dll + 8, -1},
		{"compressed range overlaps header", dll + 16, math.MaxInt64},
		{"malformed file name", dll + 25, -1},
		{"compressed deps", deps + 16, 1},
		{"overlapping files", deps, int64(marker + 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(data)
			_, err := binary.Encode(bad[tc.off:], binary.LittleEndian, tc.value)
			require.NoError(t, err)
			got, err := (DotnetDetector{}).Detect(t.Context(), bytes.NewReader(bad), int64(len(bad)))
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
	got, err := (DotnetDetector{}).Detect(t.Context(), bytes.NewReader(data), int64(len(data))-1)
	require.Error(t, err)
	require.Empty(t, got)
	// Zero is the non-bundle apphost placeholder, not a corrupt offset.
	clear(data[marker-8 : marker])
	got, err = (DotnetDetector{}).Detect(t.Context(), bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Empty(t, got)
}

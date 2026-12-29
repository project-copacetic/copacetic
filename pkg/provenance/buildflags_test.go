package provenance

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const goVersionOutput = `=== BINARY: /usr/bin/app ===
=== FILEMODE: 755 ===
=== FILEOWNER: 0:0 ===
/target/usr/bin/app: go1.21.5 X:boringcrypto
	path	github.com/org/app/cmd/app
	mod	github.com/org/app	v1.2.3	h1:x=
	dep	github.com/a/plain	v1.0.0	h1:x=
	dep	github.com/a/forked	v1.0.0
	=>	github.com/b/fork	v1.1.0	h1:x=
	dep	github.com/a/local	v1.0.0
	=>	./local	(devel)	
	build	-buildmode=pie
	build	-compiler=gc
	build	-gcflags="all=-N -l"
	build	-ldflags="-s -w -X 'main.name=a b' -extldflags \"-static\""
	build	-tags=netgo,osusergo
	build	CGO_ENABLED=0
	build	GOARCH=arm
	build	GOARM=7
	build	GOEXPERIMENT=boringcrypto
	build	GOOS=linux
`

func TestBuildSettingsAreCarriedOver(t *testing.T) {
	binaries := NewDetector().parseGoVersionOutput(goVersionOutput)
	require.Len(t, binaries, 1)
	assert.Equal(t, map[string]string{"github.com/a/plain": "v1.0.0", "github.com/b/fork": "v1.1.0"}, binaries[0].Dependencies,
		"a replaced module is what replaces it, and a local replacement proves nothing")
	assert.Equal(t, map[string]string{"github.com/a/forked": "github.com/b/fork", "github.com/a/local": "./local"}, binaries[0].Replaced)

	info := NewDetector().ConvertBinaryInfoToBuildInfo(binaries[0])
	command, err := NewRebuilder().constructBuildCommand(info, "go", "/output/app")
	require.NoError(t, err)
	for _, want := range []string{
		"GOARM=7", "GOEXPERIMENT=boringcrypto", "-tags=netgo,osusergo", "-buildmode=pie", "'-gcflags=all=-N -l'",
		`'-ldflags=-s -w -X '"'"'main.name=a b'"'"' -extldflags "-static"'`,
	} {
		assert.Contains(t, command, want)
	}
}

func TestUntrustedBuildSettings(t *testing.T) {
	convert := func(key, value string) (string, error) {
		info := NewDetector().ConvertBinaryInfoToBuildInfo(&BinaryInfo{
			Path: "/app", GoVersion: "go1.21.5", ModulePath: "github.com/org/app",
			BuildSettings: map[string]string{key: value},
		})
		return NewRebuilder().constructBuildCommand(info, "go", "/output/app")
	}
	for _, tt := range [][2]string{
		{"-tags", "a b"},
		{"-tags", "netgo -toolexec=/build/evil"},
		{"-tags", "$(id)"},
		{"GOARM", "7 -toolexec=/build/evil"},
		{"GOARM", "7;id"},
		{"GOEXPERIMENT", "x`id`"},
		{"-buildmode", "exe -toolexec=x"},
		{"-ldflags", "-extld=/build/evil"},
		{"-ldflags", "-s -extld /build/evil"},
		{"-ldflags", "'-extld=/build/evil'"},
		{"-ldflags", "--extld=/build/evil"},
		{"-ldflags", "all=-extld=/build/evil"},
		{"-ldflags", "-extldflags=-Wl,-plugin=/build/evil.so"},
		{"-ldflags", "-extldflags=-Wl,-z,now,-plugin,/build/evil.so"},
		{"-ldflags", "-extldflags '-static -B/build/evil'"},
		{"-ldflags", "-extldflags=-fuse-ld=/build/evil"},
		{"-ldflags", "-X @/build/response"},
		{"-ldflags", "-o /etc/passwd"},
		{"-ldflags", "-X"},
		{"-ldflags", "-s 'unterminated"},
	} {
		_, err := convert(tt[0], tt[1])
		assert.Error(t, err, "%s=%s", tt[0], tt[1])
	}
	for _, ldflags := range []string{
		"-s -w", "-w -s -X=main.v=1", "-X main.v=1 -X main.date=2024-01-01T00:00:00Z -linkmode external -extldflags -static",
		"-extldflags '-static -lm -Wl,-z,relro,-z,now'", "-checklinkname=0 -buildid=",
	} {
		_, err := convert("-ldflags", ldflags)
		assert.NoError(t, err, ldflags)
	}

	// Compiler flags only affect debugging, so unknown ones are dropped with a warning.
	command, err := convert("-gcflags", "-N -toolexec=/build/evil")
	require.NoError(t, err)
	assert.NotContains(t, command, "gcflags")
}

func TestVerifyReplacement(t *testing.T) {
	original := &BinaryInfo{
		ModulePath: "github.com/tianon/gosu", Main: "github.com/tianon/gosu@(devel)",
		Dependencies: map[string]string{"golang.org/x/sys": "v0.13.0", "gone.example/x": "v1.0.0"},
	}
	rebuilt := func(change func(*BinaryInfo)) *BinaryInfo {
		b := &BinaryInfo{ModulePath: original.ModulePath, Main: "github.com/tianon/gosu@v1.17.0", Dependencies: map[string]string{"golang.org/x/sys": "v0.15.0"}}
		change(b)
		return b
	}
	assert.NoError(t, VerifyReplacement(original, rebuilt(func(*BinaryInfo) {})))
	assert.ErrorContains(t, VerifyReplacement(original, rebuilt(func(b *BinaryInfo) { b.Main, b.ModulePath = "github.com/org/app@(devel)", "github.com/org/app" })), "module")
	assert.ErrorContains(t, VerifyReplacement(original, rebuilt(func(b *BinaryInfo) { b.ModulePath += "/cmd/other" })), "package")
	assert.ErrorContains(t, VerifyReplacement(original, rebuilt(func(b *BinaryInfo) { b.Dependencies["golang.org/x/sys"] = "v0.12.0" })), "older")
	assert.ErrorContains(t, VerifyReplacement(original, rebuilt(func(b *BinaryInfo) {
		b.Replaced = map[string]string{"gone.example/x": "./x"}
	})), "./x in place of gone.example/x v1.0.0")
	assert.ErrorContains(t, VerifyReplacement(original, rebuilt(func(b *BinaryInfo) { b.Dependencies["gone.example/x"] = "(devel)" })), "without a version")

	// "go build main.go" records neither module nor package.
	anonymous := &BinaryInfo{ModulePath: commandLinePackage}
	assert.Empty(t, anonymous.MainModule())
	assert.NoError(t, VerifyReplacement(anonymous, rebuilt(func(*BinaryInfo) {})))
}

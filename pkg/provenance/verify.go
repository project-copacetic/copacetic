package provenance

import (
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

// RebuiltInfoFile holds the `go version -m` output of a rebuilt binary, in
// RebuildResult.BuildState.
const RebuiltInfoFile = "/copa-rebuilt/binary.txt"

// commandLinePackage is the import path of a program built from file arguments,
// as in "go build main.go". It says nothing about where the source came from.
const commandLinePackage = "command-line-arguments"

// ParseRebuiltInfo parses the contents of RebuiltInfoFile.
func ParseRebuiltInfo(data []byte) (*BinaryInfo, error) {
	binaries := NewDetector().parseGoVersionOutput(string(data))
	if len(binaries) != 1 {
		return nil, fmt.Errorf("cannot read the build information of the rebuilt binary")
	}
	return binaries[0], nil
}

// MainModule returns the path of the module that the binary's main package belongs
// to, or "" if the binary does not say.
func (bi *BinaryInfo) MainModule() string {
	if modPath, _, _ := strings.Cut(bi.Main, "@"); modPath != "" {
		return modPath
	}
	if bi.ModulePath == commandLinePackage {
		return ""
	}
	return bi.ModulePath
}

// NamesMainPackage reports whether the binary records the import path of its main package.
func (bi *BinaryInfo) NamesMainPackage() bool {
	return bi.ModulePath != "" && bi.ModulePath != commandLinePackage
}

// SourceRepo returns the repository that hosts the main module according to its
// path, or "" if the path does not tell.
func (bi *BinaryInfo) SourceRepo() string {
	repoURL, _ := deriveRepoFromModulePath(bi.MainModule())
	return repoURL
}

// VerifyReplacement checks that rebuilt is the same program as original and has no
// module at a lower version, so that it can take the original's place.
func VerifyReplacement(original, rebuilt *BinaryInfo) error {
	// Without a "mod" line, MainModule is only the package path.
	if original.Main != "" && original.MainModule() != rebuilt.MainModule() {
		return fmt.Errorf("rebuilt binary is from module %q, the original from %q", rebuilt.MainModule(), original.MainModule())
	}
	if original.NamesMainPackage() && original.ModulePath != rebuilt.ModulePath {
		return fmt.Errorf("rebuilt binary is package %q, the original is %q", rebuilt.ModulePath, original.ModulePath)
	}
	for _, name := range sortedKeys(original.Dependencies) {
		before, after := original.Dependencies[name], rebuilt.Dependencies[name]
		// The version of a replacement does not compare with that of the module.
		if other, replaced := rebuilt.Replaced[name]; replaced && after == "" {
			return fmt.Errorf("rebuilt binary has %s in place of %s %s in the original", other, name, before)
		}
		if semver.IsValid(before) && after != "" && !semver.IsValid(after) {
			// A workspace member takes the place of the module, with the version "(devel)".
			return fmt.Errorf("rebuilt binary has %s without a version in place of %s in the original", name, before)
		}
		if semver.IsValid(before) && semver.IsValid(after) && semver.Compare(after, before) < 0 {
			return fmt.Errorf("rebuilt binary has %s %s, older than %s in the original", name, after, before)
		}
	}
	return nil
}

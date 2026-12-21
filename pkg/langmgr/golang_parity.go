package langmgr

import (
	"fmt"
	"sort"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/provenance"
	"github.com/project-copacetic/copacetic/pkg/utils"
	log "github.com/sirupsen/logrus"
	"golang.org/x/mod/semver"
)

// CriticalGoBuildSettings lists the `go version -m` build settings that must
// match between the original and rebuilt Go binary to prevent subtle ABI/flag
// regressions (CGO, build tags, buildmode, ldflags, GOEXPERIMENT, GOFIPS140, architecture micro-level).
var CriticalGoBuildSettings = []string{
	"GOOS",
	"GOARCH",
	"CGO_ENABLED",
	// Compare recorded native flags at readback instead of replaying arbitrary
	// compiler and linker arguments from the original binary.
	"CGO_CFLAGS",
	"CGO_CPPFLAGS",
	"CGO_CXXFLAGS",
	"CGO_LDFLAGS",
	"-tags",
	"-buildmode",
	"-ldflags",
	"GOEXPERIMENT",
	"GOFIPS140",
	"GO386",
	"GOAMD64",
	"GOARM",
	"GOARM64",
	"GOPPC64",
	"GORISCV64",
}

// BuildSettingDrift describes a mismatch in a critical Go build setting
// between the original and rebuilt binary.
type BuildSettingDrift struct {
	Key      string
	Original string
	Rebuilt  string
}

func (d BuildSettingDrift) String() string {
	return fmt.Sprintf("%s: original=%q rebuilt=%q", d.Key, d.Original, d.Rebuilt)
}

// DiffGoBuildSettings compares critical `go version -m` build settings between
// original and rebuilt binary metadata maps, returning any drifts.
//
// Special cases:
//   - `-ldflags`: when the original binary had no `-ldflags` recorded, Copa's
//     rebuilder may inject `-X <pkg>.<var>=<val>` version flags from OCI labels
//     (see provenance/rebuilder.go `inject_version_ldflags`). Pure `-X` ldflags
//     injected when original had none are allowed; any change when the original
//     binary declared `-ldflags` (or any non-`-X` flag) is reported as drift.
//   - `GOFIPS140` and the `fips140` runtime default must both match. An
//     omitted value is equivalent to `off`.
//   - For other `DefaultGODEBUG` settings, new keys in the rebuilt binary are
//     allowed (newer toolchains add keys to preserve old behavior for the
//     unchanged go line), whereas any key that existed in the original binary
//     and is missing or changed in the rebuilt binary is reported as a drift.
func DiffGoBuildSettings(original, rebuilt map[string]string) []BuildSettingDrift {
	var drifts []BuildSettingDrift
	for _, key := range CriticalGoBuildSettings {
		origVal, origOK := original[key]
		rebuiltVal, rebuiltOK := rebuilt[key]
		if !origOK && !rebuiltOK {
			continue
		}
		if key == "-ldflags" && strings.TrimSpace(origVal) == "" && isInjectedVersionXFlagsOnly(rebuiltVal) {
			continue
		}
		if normalizeGoBuildSetting(key, origVal) == normalizeGoBuildSetting(key, rebuiltVal) {
			continue
		}
		if origVal != rebuiltVal {
			drifts = append(drifts, BuildSettingDrift{
				Key:      key,
				Original: origVal,
				Rebuilt:  rebuiltVal,
			})
		}
	}

	origGodebug := parseGodebugMap(original["DefaultGODEBUG"])
	rebuiltGodebug := parseGodebugMap(rebuilt["DefaultGODEBUG"])
	for k, origVal := range origGodebug {
		if rebuiltVal, ok := rebuiltGodebug[k]; !ok || rebuiltVal != origVal {
			drifts = append(drifts, BuildSettingDrift{
				Key:      "DefaultGODEBUG:" + k,
				Original: origVal,
				Rebuilt:  rebuiltVal,
			})
		}
	}

	sort.Slice(drifts, func(i, j int) bool {
		return drifts[i].Key < drifts[j].Key
	})
	return drifts
}

// normalizeGoBuildSetting maps omitted settings and legacy architecture
// shorthands to Go's canonical defaults (GOFIPS140 -> "off", GO386 -> "sse2",
// GOAMD64 -> "v1", GOARM64 -> "v8.0", and GOARM "5"/"6"/"7" ->
// "5,softfloat"/"6,hardfloat"/"7,hardfloat" per Go 1.22+ internal/buildcfg)
// while preserving real differences such as "7,softfloat" vs "7,hardfloat".
func normalizeGoBuildSetting(key, val string) string {
	v := strings.TrimSpace(val)
	switch key {
	case "GOFIPS140":
		if v == "" {
			return "off"
		}
		return v
	case "GO386":
		if v == "" {
			return "sse2"
		}
		return v
	case "GOARM64":
		if v == "" {
			return "v8.0"
		}
		return v
	case "GOAMD64":
		if v == "" {
			return "v1"
		}
		return v
	case "GOPPC64":
		if v == "" {
			return "power8"
		}
		return v
	case "GORISCV64":
		if v == "" {
			return "rva20u64"
		}
		return v
	case "GOARM":
		switch v {
		case "5":
			return "5,softfloat"
		case "6":
			return "6,hardfloat"
		case "7":
			return "7,hardfloat"
		default:
			return v
		}
	default:
		return v
	}
}

// isInjectedVersionXFlagsOnly returns true when raw ldflags consists solely of
// `-X <symbol>=<value>` pairs injected from OCI labels by Copa's rebuilder.
func isInjectedVersionXFlagsOnly(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields)%2 != 0 {
		return false
	}
	for i := 0; i < len(fields); i += 2 {
		if fields[i] != "-X" || !strings.Contains(fields[i+1], "=") {
			return false
		}
	}
	return true
}

func parseGodebugMap(raw string) map[string]string {
	// Unlike other defaults, introducing a FIPS mode is also a policy change.
	out := map[string]string{"fips140": "off"}
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// FormatGoBuildSettingDrifts formats build-setting drifts into a concise error,
// or returns nil when there is no drift.
func FormatGoBuildSettingDrifts(binaryPath string, drifts []BuildSettingDrift) error {
	if len(drifts) == 0 {
		return nil
	}
	parts := make([]string, len(drifts))
	for i, d := range drifts {
		parts[i] = d.String()
	}
	return fmt.Errorf("rebuilt Go binary %s drifted in critical build settings: %s", binaryPath, strings.Join(parts, "; "))
}

// Use only numeric release lines from validated Go versions as image tags.
// A patch-level request must never build with the floating golang:1 compiler.
func goCompilerImage(original, level string) (string, error) {
	if level == "" {
		return "", nil
	}
	v := "v" + strings.TrimPrefix(strings.TrimPrefix(original, "go"), "v")
	if !semver.IsValid(v) {
		return "", fmt.Errorf("cannot determine Go release line from %q", original)
	}
	switch level {
	case utils.PatchTypePatch:
		return "golang:" + strings.TrimPrefix(semver.MajorMinor(v), "v"), nil
	case utils.PatchTypeMinor, utils.PatchTypeMajor:
		return "golang:" + strings.TrimPrefix(semver.Major(v), "v"), nil
	default:
		return "", fmt.Errorf("invalid toolchain patch level %q", level)
	}
}

func verifyGoBuildParity(original, rebuilt *provenance.BinaryInfo, level string) error {
	if level != "" {
		expected, err := goCompilerImage(original.GoVersion, level)
		if err != nil {
			return err
		}
		actual, err := goCompilerImage(rebuilt.GoVersion, level)
		if err != nil {
			return err
		}
		if (expected != actual && level != utils.PatchTypeMajor) || isLessThanGoVersion(strings.TrimPrefix(rebuilt.GoVersion, "go"), strings.TrimPrefix(original.GoVersion, "go")) {
			return fmt.Errorf("toolchain change %s -> %s violates toolchain patch level %s", original.GoVersion, rebuilt.GoVersion, level)
		}
	}
	if original.Synthetic {
		return nil
	}
	if len(rebuilt.BuildSettings) == 0 {
		return fmt.Errorf("missing build settings in rebuilt Go binary %s", original.Path)
	}
	var hard []BuildSettingDrift
	for _, drift := range DiffGoBuildSettings(original.BuildSettings, rebuilt.BuildSettings) {
		if strings.HasPrefix(drift.Key, "DefaultGODEBUG:") && drift.Key != "DefaultGODEBUG:fips140" {
			log.Warnf("Go behavior change in %s: %s", original.Path, drift)
		} else {
			hard = append(hard, drift)
		}
	}
	return FormatGoBuildSettingDrifts(original.Path, hard)
}

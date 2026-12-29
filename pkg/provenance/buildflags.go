package provenance

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
)

// The build settings recorded in a binary come from the image, so they are not
// trusted. Only settings listed here reach the rebuild, and only with values that
// cannot name a program to run (as -toolexec, -extld or -Wl,-plugin would).

// carriedEnvSettings are the recorded environment settings, besides GOOS, GOARCH
// and CGO_ENABLED, that select what the compiler generates.
var carriedEnvSettings = []string{
	"GO386", "GOAMD64", "GOARM", "GOARM64", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64",
	"GOEXPERIMENT", "GOFIPS140",
}

// silentlyDroppedSettings are recorded by every build or have no effect on it.
var silentlyDroppedSettings = []string{"-compiler", "DefaultGODEBUG", "GOOS", "GOARCH", "CGO_ENABLED", "-ldflags", "-trimpath"}

var (
	envSettingPattern   = regexp.MustCompile(`^[A-Za-z0-9_.,-]+$`)
	buildTagsPattern    = regexp.MustCompile(`^[\pL\pN_.]+(,[\pL\pN_.]+)*$`)
	plainFlagPattern    = regexp.MustCompile(`^[A-Za-z0-9_./:=,@%+-]+$`)
	flagScopePattern    = regexp.MustCompile(`^[^-\s'"=][^\s'"=]*=`)
	compilerFlagPattern = regexp.MustCompile(`^--?(N|B|e|l|l=[0-4]|c=\d+|dwarf=(true|false)|dwarflocationlists=(true|false))$`)
	linkerBoolPattern   = regexp.MustCompile(`^--?(s|w|c|d|g|n|bindnow|linkshared|race|compressdwarf|checklinkname)(=(true|false|0|1))?$`)
	linkerValuePattern  = regexp.MustCompile(`^--?(X|B|H|I|R|T|buildid|buildmode|linkmode|extldflags)(?:=(.*))?$`)
	// extLinkerFlagPattern leaves out everything that makes the C linker load or run
	// something else: -B, -fuse-ld, -specs, @file, -Wl,-plugin, -Wl,-T and so on.
	extLinkerFlagPattern = regexp.MustCompile(`^(-static|-static-pie|-static-libgcc|-static-libstdc\+\+|-pie|-no-pie|-s|-g|-O[0-3s]|` +
		`-l[A-Za-z0-9_.+-]+|-z|relro|now|noexecstack|muldefs|` +
		`-Wl(,(-z,(relro|now|noexecstack|muldefs)|-s|-S|-O[0-3]|-E|--export-dynamic|--as-needed|--no-as-needed|--gc-sections|` +
		`--allow-multiple-definition|--build-id(=(none|sha1|0x[0-9a-f]+))?|--hash-style=[a-z]+|-static|-Bstatic|-Bdynamic|--start-group|--end-group))+)$`)
)

// carrySettings adds the recorded build settings that a rebuild has to repeat to
// buildInfo. -ldflags and -trimpath are handled by the caller.
func carrySettings(buildInfo *BuildInfo, path string, settings map[string]string) {
	for _, key := range carriedEnvSettings {
		if v := settings[key]; v != "" {
			buildInfo.BuildArgs[key] = stripOuterQuotes(v)
		}
	}
	if tags := stripOuterQuotes(settings["-tags"]); tags != "" {
		buildInfo.BuildFlags = append(buildInfo.BuildFlags, "-tags="+tags)
	}
	if mode := settings["-buildmode"]; mode != "" && mode != "exe" {
		buildInfo.BuildFlags = append(buildInfo.BuildFlags, "-buildmode="+mode)
	}
	carried := append(slices.Clone(carriedEnvSettings), silentlyDroppedSettings...)
	carried = append(carried, "-tags", "-buildmode")
	if gcflags := stripOuterQuotes(settings["-gcflags"]); gcflags != "" {
		flag := "-gcflags=" + gcflags
		if err := validateBuildFlag(flag); err == nil {
			buildInfo.BuildFlags = append(buildInfo.BuildFlags, flag)
			carried = append(carried, "-gcflags")
		}
	}
	for _, key := range sortedKeys(settings) {
		if settings[key] != "" && !slices.Contains(carried, key) {
			log.Warnf("Binary %s was built with %s=%s, which the rebuild does not repeat", path, key, settings[key])
		}
	}
}

// validateBuildFlag rejects a go build flag unless it is known to be harmless.
func validateBuildFlag(flag string) error {
	name, value, _ := strings.Cut(flag, "=")
	ok := false
	switch name {
	case "-trimpath":
		ok = value == "" || value == "true"
	case "-buildvcs":
		ok = value == "false"
	case "-buildmode":
		ok = slices.Contains([]string{"exe", "pie", "c-shared", "plugin"}, value)
	case "-tags":
		ok = buildTagsPattern.MatchString(value)
	case "-gcflags":
		fields, err := splitToolFlags(value)
		if err != nil {
			return err
		}
		ok = !slices.ContainsFunc(fields, func(f string) bool { return !compilerFlagPattern.MatchString(f) })
	case "-ldflags":
		return validateLinkerFlags(value)
	}
	if !ok {
		return fmt.Errorf("build flag %q recorded in the binary is not allowed in a rebuild", flag)
	}
	return nil
}

// validateLinkerFlags checks every option of a -ldflags value.
func validateLinkerFlags(value string) error {
	fields, err := splitToolFlags(value)
	if err != nil {
		return err
	}
	// The Go tools read further options from the file named by an @ argument.
	for _, f := range fields {
		if strings.HasPrefix(f, "@") {
			return fmt.Errorf("linker flags recorded in the binary name a response file %q", f)
		}
	}
	for i := 0; i < len(fields); i++ {
		if linkerBoolPattern.MatchString(fields[i]) {
			continue
		}
		m := linkerValuePattern.FindStringSubmatch(fields[i])
		if m == nil {
			return fmt.Errorf("linker flag %q recorded in the binary is not allowed in a rebuild", fields[i])
		}
		operand := m[2]
		if !strings.Contains(fields[i], "=") {
			if i++; i == len(fields) {
				return fmt.Errorf("linker flag %q recorded in the binary has no value", fields[i-1])
			}
			operand = fields[i]
		}
		if m[1] != "extldflags" {
			continue
		}
		extFields, err := splitFlagFields(operand)
		if err != nil {
			return err
		}
		for _, f := range extFields {
			if !extLinkerFlagPattern.MatchString(f) {
				return fmt.Errorf("external linker flag %q recorded in the binary is not allowed in a rebuild", f)
			}
		}
	}
	return nil
}

// splitToolFlags splits a -gcflags or -ldflags value into the options passed to
// the tool, without the optional leading "<package pattern>=".
func splitToolFlags(value string) ([]string, error) {
	return splitFlagFields(strings.TrimPrefix(value, flagScopePattern.FindString(value)))
}

// splitFlagFields splits s the way the go command does: at white space, except
// inside a field that starts with a quote.
func splitFlagFields(s string) ([]string, error) {
	var fields []string
	for s = strings.TrimLeft(s, " \t\r\n"); s != ""; s = strings.TrimLeft(s, " \t\r\n") {
		if s[0] == '"' || s[0] == '\'' {
			end := strings.IndexByte(s[1:], s[0])
			if end < 0 {
				return nil, fmt.Errorf("unterminated %c in build flags recorded in the binary", s[0])
			}
			fields = append(fields, s[1:end+1])
			s = s[end+2:]
			continue
		}
		end := strings.IndexAny(s, " \t\r\n")
		if end < 0 {
			end = len(s)
		}
		fields = append(fields, s[:end])
		s = s[end:]
	}
	return fields, nil
}

package langmgr

import (
	"bufio"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"golang.org/x/mod/modfile"
)

// InventoryViolationKind classifies an unexpected package inventory change
// detected between the before and after snapshots of an ecosystem environment.
type InventoryViolationKind string

const (
	ViolationUnexpectedAdd    InventoryViolationKind = "unexpected_add"
	ViolationUnexpectedRemove InventoryViolationKind = "unexpected_remove"
	ViolationUnexpectedChange InventoryViolationKind = "unexpected_change"
	ViolationDowngrade        InventoryViolationKind = "downgrade"
)

// InventoryViolation describes a single unauthorized package change observed
// when diffing native ecosystem metadata before and after patching.
type InventoryViolation struct {
	Name          string
	Kind          InventoryViolationKind
	BeforeVersion string
	AfterVersion  string
}

func (v InventoryViolation) String() string {
	switch v.Kind {
	case ViolationUnexpectedAdd:
		return fmt.Sprintf("unexpectedly added %s@%s", v.Name, v.AfterVersion)
	case ViolationUnexpectedRemove:
		return fmt.Sprintf("unexpectedly removed %s@%s", v.Name, v.BeforeVersion)
	case ViolationDowngrade:
		return fmt.Sprintf("downgraded %s from %s to %s", v.Name, v.BeforeVersion, v.AfterVersion)
	default:
		return fmt.Sprintf("unexpectedly changed %s from %s to %s", v.Name, v.BeforeVersion, v.AfterVersion)
	}
}

// DiffPackageInventory compares before and after native package inventories
// (name -> version) against the allowed planned package names (case-normalized
// via normalizeName when non-nil).
//
// Invariants enforced:
//  1. Every package whose version changed, was added, or was removed MUST be in
//     allowedNames.
//  2. No package (even if in allowedNames) may be downgraded according to cmp.
//
// Returns a deterministically sorted slice of violations (empty when clean).
func DiffPackageInventory(
	before, after map[string]string,
	allowedNames map[string]bool,
	cmp VersionComparer,
	normalizeName func(string) string,
) []InventoryViolation {
	norm := func(s string) string {
		if normalizeName != nil {
			return normalizeName(s)
		}
		return s
	}

	normBefore := make(map[string]string, len(before))
	for k, v := range before {
		normBefore[norm(k)] = v
	}
	normAfter := make(map[string]string, len(after))
	for k, v := range after {
		normAfter[norm(k)] = v
	}
	normAllowed := make(map[string]bool, len(allowedNames))
	for k, ok := range allowedNames {
		if ok {
			normAllowed[norm(k)] = true
		}
	}

	var violations []InventoryViolation

	for name, beforeVer := range normBefore {
		afterVer, exists := normAfter[name]
		if !exists {
			if !normAllowed[name] {
				violations = append(violations, InventoryViolation{
					Name:          name,
					Kind:          ViolationUnexpectedRemove,
					BeforeVersion: beforeVer,
				})
			}
			continue
		}
		if beforeVer == afterVer {
			continue
		}
		if cmp.IsValid != nil && cmp.LessThan != nil &&
			cmp.IsValid(beforeVer) && cmp.IsValid(afterVer) &&
			cmp.LessThan(afterVer, beforeVer) {
			violations = append(violations, InventoryViolation{
				Name:          name,
				Kind:          ViolationDowngrade,
				BeforeVersion: beforeVer,
				AfterVersion:  afterVer,
			})
			continue
		}
		if !normAllowed[name] {
			violations = append(violations, InventoryViolation{
				Name:          name,
				Kind:          ViolationUnexpectedChange,
				BeforeVersion: beforeVer,
				AfterVersion:  afterVer,
			})
		}
	}

	for name, afterVer := range normAfter {
		if _, existed := normBefore[name]; !existed && !normAllowed[name] {
			violations = append(violations, InventoryViolation{
				Name:         name,
				Kind:         ViolationUnexpectedAdd,
				AfterVersion: afterVer,
			})
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Name != violations[j].Name {
			return violations[i].Name < violations[j].Name
		}
		return violations[i].Kind < violations[j].Kind
	})
	return violations
}

// FormatInventoryViolations formats a non-empty slice of violations into a
// concise error, or returns nil if there are no violations.
func FormatInventoryViolations(ecosystem string, violations []InventoryViolation) error {
	if len(violations) == 0 {
		return nil
	}
	parts := make([]string, len(violations))
	for i, v := range violations {
		parts[i] = v.String()
	}
	return fmt.Errorf("%s inventory diff detected unauthorized changes: %s", ecosystem, strings.Join(parts, "; "))
}

// ParsePipFreezeInventory parses `pip freeze --all` or synthesized dist-info
// "Name==Version" lines into a normalized package->version map.
func ParsePipFreezeInventory(data []byte) map[string]string {
	inv, _ := ParsePipFreezeInventoryStrict(data)
	return inv
}

// ParsePipFreezeInventoryStrict parses `pip freeze --all` or dist-info
// "Name==Version" lines into a normalized package->version map, returning an
// error on scanner failures or malformed lines (lines containing "==" with an
// empty name or version).
func ParsePipFreezeInventoryStrict(data []byte) (map[string]string, error) {
	inv := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if parts := strings.SplitN(line, "==", 2); len(parts) == 2 {
			name := normalizePythonPackageName(strings.TrimSpace(parts[0]))
			ver := strings.TrimSpace(parts[1])
			if name == "" || ver == "" {
				return nil, fmt.Errorf("malformed Python inventory entry %q", line)
			}
			inv[name] = ver
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed scanning Python inventory: %w", err)
	}
	return inv, nil
}

// normalizePythonPackageName applies PEP 503 normalization (lowercase, runs of
// [-_.] collapsed to '-').
func normalizePythonPackageName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	inSep := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !inSep {
				b.WriteByte('-')
				inSep = true
			}
			continue
		}
		inSep = false
		b.WriteRune(r)
	}
	return b.String()
}

// ParseGoModInventory parses a go.mod file into a modulePath -> version map.
func ParseGoModInventory(data []byte) (map[string]string, error) {
	f, err := modfile.ParseLax("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	inv := make(map[string]string, len(f.Require))
	for _, r := range f.Require {
		if r != nil && r.Mod.Path != "" {
			inv[r.Mod.Path] = r.Mod.Version
		}
	}
	return inv, nil
}

// ParseDotnetDepsInventory parses a .NET *.deps.json file's active runtime
// target into a packageName -> version map.
func ParseDotnetDepsInventory(data []byte) (map[string]string, error) {
	var deps struct {
		RuntimeTarget struct {
			Name string `json:"name"`
		} `json:"runtimeTarget"`
		Targets map[string]map[string]json.RawMessage `json:"targets"`
	}
	if err := json.Unmarshal(data, &deps); err != nil {
		return nil, err
	}
	targetKey := deps.RuntimeTarget.Name
	if targetKey == "" {
		keys := make([]string, 0, len(deps.Targets))
		for k := range deps.Targets {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			targetKey = keys[0]
		}
	}
	entries := deps.Targets[targetKey]
	inv := make(map[string]string, len(entries))
	for key := range entries {
		name, ver, ok := strings.Cut(key, "/")
		if ok && name != "" && ver != "" {
			inv[name] = ver
		}
	}
	return inv, nil
}

// allowedNamesFromUpdates builds an allowlist map from planned updates.
func allowedNamesFromUpdates(updates unversioned.LangUpdatePackages) map[string]bool {
	allowed := make(map[string]bool, len(updates))
	for _, u := range updates {
		if u.Name != "" && u.FixedVersion != "" {
			allowed[u.Name] = true
		}
	}
	return allowed
}

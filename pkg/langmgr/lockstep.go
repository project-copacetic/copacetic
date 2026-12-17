package langmgr

import (
	"fmt"
	"sort"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

// lockstepFamily defines a curated set of packages known to require lockstep
// version alignment at runtime even when package metadata declares loose bounds
// (e.g., Microsoft.IdentityModel.* / System.IdentityModel.Tokens.Jwt where
// mixing 7.1.2 and 7.4.0 triggers IDX10500 at runtime).
type lockstepFamily struct {
	id       string
	pkgType  string
	prefixes []string
	exact    []string
	exclude  []string
}

var curatedLockstepFamilies = []lockstepFamily{
	{
		id:      "dotnet-identitymodel",
		pkgType: utils.DotNetPackages,
		prefixes: []string{
			"Microsoft.IdentityModel.",
		},
		exact: []string{
			"System.IdentityModel.Tokens.Jwt",
		},
		exclude: []string{
			// ADAL (Microsoft.IdentityModel.Clients.ActiveDirectory) is independently
			// versioned (final release 5.3.0) and must never be lockstep-coupled with
			// Microsoft.IdentityModel.Tokens / System.IdentityModel.Tokens.Jwt even
			// when both happen to be on major 5.
			"Microsoft.IdentityModel.Clients.ActiveDirectory",
		},
	},
}

func (f *lockstepFamily) matches(pkgType, name string) bool {
	if f.pkgType != pkgType {
		return false
	}
	for _, ex := range f.exclude {
		if strings.EqualFold(name, ex) {
			return false
		}
	}
	for _, e := range f.exact {
		if strings.EqualFold(name, e) {
			return true
		}
	}
	for _, p := range f.prefixes {
		if strings.HasPrefix(strings.ToLower(name), strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// LockstepPlanResult captures the expanded updates and any family alignment
// conflicts detected before patching.
type LockstepPlanResult struct {
	// ExpandedUpdates contains the original planned updates plus any lockstep
	// siblings that must move together to the same target version.
	ExpandedUpdates unversioned.LangUpdatePackages
	// AddedSiblings lists the extra package names added for lockstep alignment.
	AddedSiblings []string
}

// Compare NuGet release identities without changing the pins written to the
// project. A zero revision is optional, build metadata is not part of identity,
// and prerelease labels are case-insensitive but still distinguish releases.
func lockstepVersionKey(v string) string {
	if !isValidDotnetVersion(v) {
		return v
	}
	release, _, _ := strings.Cut(v, "+")
	core, pre, _ := strings.Cut(release, "-")
	parts := strings.Split(core, ".")
	for i, part := range parts {
		parts[i] = strings.TrimLeft(part, "0")
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	if len(parts) == 4 && parts[3] == "0" {
		parts = parts[:3]
	}
	key := strings.Join(parts, ".")
	if pre != "" {
		key += "-" + strings.ToLower(pre)
	}
	return key
}

// versionMajorLine extracts the leading major version token (e.g., "7" from
// "7.1.3" or "v7.1.3-preview.1") so curated lockstep expansion only aligns
// siblings on the same major version line (preventing unrelated packages under
// the same prefix like Microsoft.IdentityModel.Clients.ActiveDirectory 5.2.9
// from being pulled to 7.1.3).
func versionMajorLine(v string) string {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if v == "" {
		return ""
	}
	major, _, _ := strings.Cut(lockstepVersionKey(v), ".")
	return major
}

// ExpandLockstepFamilies inspects planned updates against the installed
// inventory to keep curated lockstep families aligned on the same version.
//
// Rules:
//   - Only curated loose-metadata families (such as Microsoft.IdentityModel.*)
//     trigger expansion—never blind prefix matching.
//   - If two updates in the same family and major line request different target
//     versions, return an error rather than creating a mixed-version runtime crash.
//   - If a sibling installed in the environment shares the same major version
//     line as the planned update and is missing from the update list (and not
//     explicitly excluded via excludedNames or FixedVersion == ""), add it to
//     ExpandedUpdates at the family's target version so the family moves together.
//   - If a sibling is already at a higher version than the planned target,
//     refuse with a clear error instead of downgrading it.
func ExpandLockstepFamilies(
	pkgType string,
	updates unversioned.LangUpdatePackages,
	installed map[string]string,
	excludedNames map[string]bool,
	cmp VersionComparer,
	patchLevel string,
) (*LockstepPlanResult, error) {
	if len(updates) == 0 {
		return &LockstepPlanResult{}, nil
	}

	plannedByName := make(map[string]bool, len(updates))
	skippedNames := make(map[string]bool, len(excludedNames))
	for name, excluded := range excludedNames {
		if excluded {
			skippedNames[strings.ToLower(name)] = true
		}
	}
	expanded := make(unversioned.LangUpdatePackages, 0, len(updates))
	for i := range updates {
		u := &updates[i]
		expanded = append(expanded, *u)
		if u.FixedVersion != "" {
			plannedByName[strings.ToLower(u.Name)] = true
		} else {
			skippedNames[strings.ToLower(u.Name)] = true
		}
	}

	var addedSiblings []string

	// Curated loose-metadata lockstep families (tracked per major line so
	// unrelated major lines in the same prefix family do not conflict).
	for i := range curatedLockstepFamilies {
		fam := &curatedLockstepFamilies[i]
		if fam.pkgType != pkgType {
			continue
		}
		type majorTarget struct {
			version string
			source  unversioned.UpdatePackage
		}
		targetsByMajor := make(map[string]majorTarget)
		var majorLines []string
		for j := range updates {
			u := &updates[j]
			if u.FixedVersion == "" || !fam.matches(pkgType, u.Name) {
				continue
			}
			majorLine := versionMajorLine(u.FixedVersion)
			if existing, ok := targetsByMajor[majorLine]; !ok {
				targetsByMajor[majorLine] = majorTarget{version: u.FixedVersion, source: *u}
				majorLines = append(majorLines, majorLine)
			} else if lockstepVersionKey(existing.version) != lockstepVersionKey(u.FixedVersion) {
				return nil, fmt.Errorf("lockstep family %s (major %s) has conflicting target versions: %s wants %s, %s wants %s",
					fam.id, majorLine, existing.source.Name, existing.version, u.Name, u.FixedVersion)
			}
		}
		if len(majorLines) == 0 {
			continue
		}
		sort.Strings(majorLines)

		// Find all installed siblings in this family on the same major version
		// line and align them.
		instNames := make([]string, 0, len(installed))
		for name := range installed {
			instNames = append(instNames, name)
		}
		sort.Strings(instNames)

		for _, targetMajor := range majorLines {
			mt := targetsByMajor[targetMajor]
			familyTarget := mt.version
			familySource := mt.source

			for _, sibName := range instNames {
				if !fam.matches(pkgType, sibName) {
					continue
				}
				if plannedByName[strings.ToLower(sibName)] {
					continue
				}
				if skippedNames[strings.ToLower(sibName)] {
					// Respect explicit exclusions / patch-level skips: never re-add
					// a sibling that was intentionally excluded from patching.
					continue
				}
				sibInstalled := installed[sibName]
				if lockstepVersionKey(sibInstalled) == lockstepVersionKey(familyTarget) {
					continue
				}
				if targetMajor != "" && versionMajorLine(sibInstalled) != targetMajor {
					// Sibling is on a different major version line (e.g.
					// Microsoft.IdentityModel.Clients.ActiveDirectory 5.2.9 vs
					// Microsoft.IdentityModel.Tokens 7.1.3): do not pull it across
					// major versions.
					continue
				}
				if cmp.IsValid != nil && cmp.LessThan != nil &&
					cmp.IsValid(sibInstalled) && cmp.IsValid(familyTarget) &&
					cmp.LessThan(familyTarget, sibInstalled) {
					return nil, fmt.Errorf("lockstep family %s: refusing to downgrade sibling %s from %s to %s",
						fam.id, sibName, sibInstalled, familyTarget)
				}
				if report.SelectOptimalVersionForAdvisories(sibInstalled, []string{familyTarget}, patchLevel) == "" {
					return nil, fmt.Errorf("lockstep family %s: %s %s -> %s exceeds the library patch level", fam.id, sibName, sibInstalled, familyTarget)
				}
				sibUpdate := unversioned.UpdatePackage{
					Name:             sibName,
					InstalledVersion: sibInstalled,
					FixedVersion:     familyTarget,
					Type:             pkgType,
					Class:            utils.LangPackages,
					PkgPath:          familySource.PkgPath,
				}
				expanded = append(expanded, sibUpdate)
				plannedByName[strings.ToLower(sibName)] = true
				addedSiblings = append(addedSiblings, sibName)
			}
		}
	}

	sort.Strings(addedSiblings)
	return &LockstepPlanResult{
		ExpandedUpdates: expanded,
		AddedSiblings:   addedSiblings,
	}, nil
}

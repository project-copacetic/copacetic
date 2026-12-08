package langmgr

import (
	"fmt"
	"sort"
	"strings"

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
	},
	{
		id:      "python-aws-boto",
		pkgType: utils.PythonPackages,
		exact: []string{
			"boto3",
			"botocore",
		},
	},
}

func (f *lockstepFamily) matches(pkgType, name string) bool {
	if f.pkgType != pkgType {
		return false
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
	major, _, _ := strings.Cut(v, ".")
	return major
}

// ExpandLockstepFamilies inspects planned updates against the installed
// inventory (and optional declared exact-pin edges: pkg -> []exactSibling) to
// identify lockstep families.
//
// Rules:
//   - Only curated loose-metadata families (such as Microsoft.IdentityModel.*)
//     and explicitly declared exact-pin sibling edges trigger expansion—never
//     blind prefix matching.
//   - If two updates in the same family request different target versions,
//     return an error rather than creating a mixed-version runtime crash.
//   - If a sibling installed in the environment shares the same major version
//     line as the planned update and is missing from the update list (and not
//     explicitly skipped with FixedVersion == ""), add it to ExpandedUpdates at
//     the family's target version so the family moves together.
//   - If a sibling is already at a higher version than the planned target,
//     refuse with a clear error instead of downgrading it.
func ExpandLockstepFamilies(
	pkgType string,
	updates unversioned.LangUpdatePackages,
	installed map[string]string,
	exactEdges map[string][]string,
	cmp VersionComparer,
) (*LockstepPlanResult, error) {
	if len(updates) == 0 {
		return &LockstepPlanResult{}, nil
	}

	plannedByName := make(map[string]unversioned.UpdatePackage, len(updates))
	skippedNames := make(map[string]bool)
	expanded := make(unversioned.LangUpdatePackages, 0, len(updates))
	for i := range updates {
		u := &updates[i]
		expanded = append(expanded, *u)
		if u.FixedVersion != "" {
			plannedByName[u.Name] = *u
		} else {
			skippedNames[strings.ToLower(u.Name)] = true
		}
	}

	var addedSiblings []string
	addedSet := make(map[string]bool)

	// 1. Curated loose-metadata lockstep families (tracked per major line so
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
			} else if existing.version != u.FixedVersion {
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
				if _, alreadyPlanned := plannedByName[sibName]; alreadyPlanned {
					continue
				}
				if skippedNames[strings.ToLower(sibName)] {
					// Respect explicit exclusions / patch-level skips: never re-add
					// a sibling that was intentionally excluded from patching.
					continue
				}
				sibInstalled := installed[sibName]
				if sibInstalled == familyTarget {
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
				sibUpdate := unversioned.UpdatePackage{
					Name:             sibName,
					InstalledVersion: sibInstalled,
					FixedVersion:     familyTarget,
					Type:             pkgType,
					Class:            utils.LangPackages,
					PkgPath:          familySource.PkgPath,
				}
				expanded = append(expanded, sibUpdate)
				plannedByName[sibName] = sibUpdate
				if !addedSet[sibName] {
					addedSet[sibName] = true
					addedSiblings = append(addedSiblings, sibName)
				}
			}
		}
	}

	// 2. Metadata-declared exact-pin edges (e.g. A declares exact pin to B).
	for i := range updates {
		u := &updates[i]
		if u.FixedVersion == "" {
			continue
		}
		siblings := exactEdges[u.Name]
		for _, sibName := range siblings {
			if _, alreadyPlanned := plannedByName[sibName]; alreadyPlanned {
				continue
			}
			if skippedNames[strings.ToLower(sibName)] {
				continue
			}
			sibInstalled, ok := installed[sibName]
			if !ok || sibInstalled == u.FixedVersion {
				continue
			}
			if cmp.IsValid != nil && cmp.LessThan != nil &&
				cmp.IsValid(sibInstalled) && cmp.IsValid(u.FixedVersion) &&
				cmp.LessThan(u.FixedVersion, sibInstalled) {
				return nil, fmt.Errorf("lockstep exact-pin edge %s -> %s: refusing to downgrade sibling from %s to %s",
					u.Name, sibName, sibInstalled, u.FixedVersion)
			}
			sibUpdate := unversioned.UpdatePackage{
				Name:             sibName,
				InstalledVersion: sibInstalled,
				FixedVersion:     u.FixedVersion,
				Type:             pkgType,
				Class:            utils.LangPackages,
				PkgPath:          u.PkgPath,
			}
			expanded = append(expanded, sibUpdate)
			plannedByName[sibName] = sibUpdate
			if !addedSet[sibName] {
				addedSet[sibName] = true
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

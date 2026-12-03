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

func (f lockstepFamily) matches(pkgType, name string) bool {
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
//   - If a sibling installed in the environment shares the same version line as
//     the planned update and is missing from the update list, add it to
//     ExpandedUpdates at the family's target version so the family moves
//     together.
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
	expanded := make(unversioned.LangUpdatePackages, 0, len(updates))
	for _, u := range updates {
		expanded = append(expanded, u)
		if u.FixedVersion != "" {
			plannedByName[u.Name] = u
		}
	}

	var addedSiblings []string
	addedSet := make(map[string]bool)

	// 1. Curated loose-metadata lockstep families.
	for _, fam := range curatedLockstepFamilies {
		if fam.pkgType != pkgType {
			continue
		}
		var familyTarget string
		var familySource unversioned.UpdatePackage
		for _, u := range updates {
			if u.FixedVersion == "" || !fam.matches(pkgType, u.Name) {
				continue
			}
			if familyTarget == "" {
				familyTarget = u.FixedVersion
				familySource = u
			} else if familyTarget != u.FixedVersion {
				return nil, fmt.Errorf("lockstep family %s has conflicting target versions: %s wants %s, %s wants %s",
					fam.id, familySource.Name, familyTarget, u.Name, u.FixedVersion)
			}
		}
		if familyTarget == "" {
			continue
		}

		// Find all installed siblings in this family and align them.
		instNames := make([]string, 0, len(installed))
		for name := range installed {
			instNames = append(instNames, name)
		}
		sort.Strings(instNames)

		for _, sibName := range instNames {
			if !fam.matches(pkgType, sibName) {
				continue
			}
			if _, alreadyPlanned := plannedByName[sibName]; alreadyPlanned {
				continue
			}
			sibInstalled := installed[sibName]
			if sibInstalled == familyTarget {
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

	// 2. Metadata-declared exact-pin edges (e.g. A declares exact pin to B).
	for _, u := range updates {
		if u.FixedVersion == "" {
			continue
		}
		siblings := exactEdges[u.Name]
		for _, sibName := range siblings {
			if _, alreadyPlanned := plannedByName[sibName]; alreadyPlanned {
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

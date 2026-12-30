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
	// Reuse this manifest's exclusions when validating the actual restore.
	excludedNames map[string]bool
}

// versionMajorLine returns the normalized NuGet major, including for prereleases.
func versionMajorLine(v string) string {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if v == "" {
		return ""
	}
	major, _, _ := strings.Cut(nugetVersionKey(v), ".")
	return major
}

// ExpandLockstepFamilies inspects planned updates against the installed
// inventory to keep curated lockstep families aligned on the same version.
//
// Rules:
//   - Only curated loose-metadata families (such as Microsoft.IdentityModel.*)
//     trigger expansion—never blind prefix matching.
//   - Updates starting or ending on the same major line must agree on a target.
//   - Align siblings on both the installed and destination majors, respecting
//     explicit exclusions and the patch-level limit on each sibling.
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
		installedMajors := make(map[string]string)
		var siblings []string
		for name, version := range installed {
			if fam.matches(pkgType, name) {
				installedMajors[strings.ToLower(name)] = versionMajorLine(version)
				siblings = append(siblings, name)
			}
		}

		// A 7 -> 8 update must take its 7.x siblings with it. Also reject
		// conflicting pins from different lines converging on the same major.
		byInstalled := make(map[string]*unversioned.UpdatePackage)
		byTarget := make(map[string]*unversioned.UpdatePackage)
		for j := range updates {
			u := &updates[j]
			if u.FixedVersion == "" || !fam.matches(pkgType, u.Name) {
				continue
			}
			from := installedMajors[strings.ToLower(u.Name)]
			if from == "" {
				from = versionMajorLine(u.InstalledVersion)
			}
			to := versionMajorLine(u.FixedVersion)
			for _, prior := range []*unversioned.UpdatePackage{byInstalled[from], byTarget[to]} {
				if prior != nil && nugetVersionKey(prior.FixedVersion) != nugetVersionKey(u.FixedVersion) {
					return nil, fmt.Errorf("lockstep family %s has conflicting target versions: %s wants %s, %s wants %s",
						fam.id, prior.Name, prior.FixedVersion, u.Name, u.FixedVersion)
				}
			}
			byTarget[to] = u
			if from != "" {
				byInstalled[from] = u
			}
		}

		sort.Strings(siblings)
		for _, sibName := range siblings {
			key := strings.ToLower(sibName)
			major := installedMajors[key]
			source := byInstalled[major]
			if source == nil {
				// Siblings already on the destination line must match the arriving
				// packages too, unless their own line is explicitly moving away.
				source = byTarget[major]
			}
			if source == nil || plannedByName[key] || skippedNames[key] {
				continue
			}
			sibInstalled, familyTarget := installed[sibName], source.FixedVersion
			if nugetVersionKey(sibInstalled) == nugetVersionKey(familyTarget) {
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
			expanded = append(expanded, unversioned.UpdatePackage{
				Name:             sibName,
				InstalledVersion: sibInstalled,
				FixedVersion:     familyTarget,
				Type:             pkgType,
				Class:            utils.LangPackages,
				PkgPath:          source.PkgPath,
			})
			plannedByName[key] = true
			addedSiblings = append(addedSiblings, sibName)
		}
	}

	sort.Strings(addedSiblings)
	return &LockstepPlanResult{
		ExpandedUpdates: expanded,
		AddedSiblings:   addedSiblings,
		excludedNames:   skippedNames,
	}, nil
}

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/ocilayout"
)

// Resolve aliases before any worker starts. A lifecycle report is published
// by rename, whereas the VEX writer can follow final symlinks and hard links.
func lifecycleDestination(name, report string, protected ...string) (string, error) {
	if name == "" {
		return "", nil
	}
	target, err := ocilayout.ResolveWritePath(name)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(target)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if info != nil && !info.Mode().IsRegular() {
		return "", fmt.Errorf("lifecycle output %q must be a regular file", name)
	}
	if _, err := os.Stat(filepath.Dir(target)); err != nil {
		return "", err
	}
	if report != "" {
		protected = append(protected, report)
		// The report loader reads each non-directory entry, following any
		// symlink to a scanner artifact outside the report directory.
		if dir, err := os.Stat(report); err == nil && dir.IsDir() {
			entries, err := os.ReadDir(report)
			if err != nil {
				return "", err
			}
			for _, entry := range entries {
				if !entry.IsDir() {
					protected = append(protected, report+string(filepath.Separator)+entry.Name())
				}
			}
		}
	}
	for _, other := range protected {
		if other == "" {
			continue
		}
		dest, err := ocilayout.ResolveWritePath(other)
		if err != nil {
			return "", err
		}
		existing, _ := os.Stat(dest)
		if target == dest || strings.HasPrefix(target, dest+string(filepath.Separator)) || strings.HasPrefix(dest, target+string(filepath.Separator)) ||
			(info != nil && existing != nil && os.SameFile(info, existing)) {
			return "", fmt.Errorf("--lifecycle-output must not overlap an input report, configuration file, VEX output or OCI layout: %q and %q", name, other)
		}
	}
	return target, nil
}

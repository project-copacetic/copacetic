package cmd

import (
	"fmt"
	"os"

	"github.com/project-copacetic/copacetic/pkg/ocilayout"
)

// Resolve aliases before any worker starts. A lifecycle report is published
// by rename, whereas the VEX writer can follow final symlinks and hard links.
func lifecycleDestination(name, report string, protected ...string) (string, error) {
	if name == "" {
		return "", nil
	}
	target, err := ocilayout.ReportFile(name, "lifecycle")
	if err != nil {
		return "", err
	}
	protected = append(protected, report)
	// Directory entries may be symlinks to reports outside the directory.
	if dir, err := os.Stat(report); err == nil && dir.IsDir() {
		entries, err := os.ReadDir(report)
		if err != nil {
			return "", err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				protected = append(protected, report+string(os.PathSeparator)+entry.Name())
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
		if ocilayout.PathsOverlap(target, dest) {
			return "", fmt.Errorf("--lifecycle-output must not overlap an input report, configuration file, working folder, VEX output or OCI layout: %q and %q", name, other)
		}
	}
	return target, nil
}

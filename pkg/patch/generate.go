package patch

import (
	"fmt"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/report"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
)

// PrepareSinglePlatform applies Patch's checks to a request that covers one
// platform, as for a generated build context. It returns the platform to patch
// and the updates to install, which are nil without a report. The platform is
// the requested one, or else the report's, or else the host's.
func PrepareSinglePlatform(opts *types.Options) (*types.PatchPlatform, *unversioned.UpdateManifest, error) {
	pkgTypes, err := parsePkgTypes(opts.PkgTypes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid package types: %w", err)
	}
	if err := validateLibraryPkgTypesRequireReport(pkgTypes, opts.Report != ""); err != nil {
		return nil, nil, err
	}
	if len(opts.Platforms) > 1 {
		return nil, nil, fmt.Errorf("only one platform is supported; got %d: %s", len(opts.Platforms), strings.Join(opts.Platforms, ", "))
	}
	var updates *unversioned.UpdateManifest
	if opts.Report != "" {
		updates, err = report.TryParseScanReport(opts.Report, opts.Scanner, opts.PkgTypes, opts.LibraryPatchLevel)
		if err != nil {
			return nil, nil, err
		}
	}
	platform, err := resolveSingleReportPlatformWithUpdates(opts.Platforms, updates)
	if err != nil {
		return nil, nil, err
	}
	updates, err = preparePatchUpdates(opts, &platform, updates)
	if err != nil {
		return nil, nil, err
	}
	if common.ReportExaminedNothing(updates, opts.PkgTypes) {
		return nil, nil, fmt.Errorf("%w: %s", errNothingExamined, common.NoOSResults)
	}
	return &platform, updates, nil
}

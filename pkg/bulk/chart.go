package bulk

import (
	"context"
	"fmt"
	"strings"

	"github.com/project-copacetic/copacetic/pkg/types"
)

// PatchChart patches all images of a single Helm chart and publishes a wrapper
// chart that uses them. It is a bulk run of one chart without other images:
// patched images stay in their original repositories, and ChartRegistry is only
// the destination of the wrapper chart.
func PatchChart(ctx context.Context, opts *types.Options) error {
	if err := validateChartOpts(opts); err != nil {
		return err
	}
	return runConfig(ctx, &PatchConfig{
		ChiselRelease: opts.ChiselRelease,
		Charts: []ChartSpec{{
			Name:       opts.ChartName,
			Version:    opts.ChartVersion,
			Repository: opts.ChartRepo,
		}},
		ChartTarget:    &ChartTargetSpec{Registry: opts.ChartRegistry},
		chartPlatforms: opts.Platforms,
	}, opts)
}

// validateChartOpts validates the options required for single chart patching.
func validateChartOpts(opts *types.Options) error {
	if opts.ChartName == "" {
		return fmt.Errorf("chart name is required")
	}
	if opts.ChartVersion == "" {
		return fmt.Errorf("chart version is required")
	}
	if opts.ChartRepo == "" {
		return fmt.Errorf("chart repository is required")
	}
	if opts.ChartRegistry == "" {
		return fmt.Errorf("chart registry is required (--chart-registry)")
	}
	if !strings.HasPrefix(opts.ChartRegistry, "oci://") {
		return fmt.Errorf("chart registry must start with 'oci://' (got %q)", opts.ChartRegistry)
	}
	if !opts.Push {
		return fmt.Errorf("chart patching requires --push so wrapper charts only reference published images")
	}
	return nil
}

package bulk

import (
	"testing"

	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestValidateChartOpts(t *testing.T) {
	tests := []struct {
		name string
		opts *types.Options
		want string
	}{
		{"valid", &types.Options{ChartName: "app", ChartVersion: "1", ChartRepo: "oci://example.com/charts", ChartRegistry: "oci://example.com/patched", Push: true}, ""},
		{"name", &types.Options{}, "chart name is required"},
		{"version", &types.Options{ChartName: "app"}, "chart version is required"},
		{"repo", &types.Options{ChartName: "app", ChartVersion: "1"}, "chart repository is required"},
		{"registry", &types.Options{ChartName: "app", ChartVersion: "1", ChartRepo: "oci://x"}, "chart registry is required"},
		{"oci", &types.Options{ChartName: "app", ChartVersion: "1", ChartRepo: "oci://x", ChartRegistry: "https://x", Push: true}, "oci://"},
		{"push", &types.Options{ChartName: "app", ChartVersion: "1", ChartRepo: "oci://x", ChartRegistry: "oci://x"}, "requires --push"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateChartOpts(tt.opts)
			if tt.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.want)
			}
		})
	}
}

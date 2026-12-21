package lifecycle

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestLifecycleReportPreservesSourcesAndCountsInstallations(t *testing.T) {
	var output bytes.Buffer
	prev := log.StandardLogger().Out
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(prev) })
	r := NewResult("sample\nimage", "linux/amd64\x1b[0m")
	r.Inspection = "complete"
	r.Components = []Component{
		{ID: "c1", Type: OS, Name: "ubuntu", Version: "22.04"},
		{ID: "c2", Type: Runtime, Name: "python", Version: "3.10", Paths: []string{"/usr/bin/python"}, Owner: DistributionOwner},
		{ID: "c3", Type: Runtime, Name: "python", Version: "3.10", Paths: []string{"/opt/venv/bin/python"}},
		{ID: "c4", Type: OSPackage, Name: "nginx", Version: "1.0"},
	}
	r.Findings = []Finding{
		{ID: "c1", Status: Supported, Source: "mirror", Scope: DistributionScope},
		{ID: "c2", Status: EOL, Source: "mirror", Scope: Upstream},
		{ID: "c3", Status: EOL, Source: "mirror", Scope: Upstream},
		{ID: "c3", Status: EOL, Source: "another", Scope: Upstream},
		{ID: "c3", Status: Supported, Source: "vendor", Scope: Vendor},
		{ID: "c4", Status: EOL, Source: "mirror", Scope: Upstream},
		{ID: "c4", Status: Deprecated, Source: "vendor", Scope: Vendor},
	}
	run := new(Run)
	run.Record(r)
	require.Contains(t, output.String(), "Lifecycle for sample image (linux/amd64 [0m, input image)")
	require.Equal(t, "sample\nimage", r.Image)
	require.Equal(t, "linux/amd64\x1b[0m", r.Platform)
	require.Contains(t, output.String(), "1 EOL, 1 deprecated")
	require.Contains(t, output.String(), "informational: distribution-owned")
	require.Contains(t, output.String(), "another, mirror")
	require.Contains(t, output.String(), "supported")
	require.Equal(t, Supported, r.OSStatus(), "runtime and package EOL must not block the OS policy")
	require.Len(t, r.Findings, 7)
}

func TestLifecycleReportStableAcrossConcurrentJobs(t *testing.T) {
	name := filepath.Join(t.TempDir(), "results.json")
	var prev []byte
	for n := range 2 {
		run := new(Run)
		var wg sync.WaitGroup
		for _, img := range []string{"z", "a"} {
			for _, platform := range []string{"linux/arm64", "linux/amd64"} {
				wg.Go(func() {
					r := NewResult(img, platform)
					r.Inspection = "disabled"
					run.Record(r)
				})
			}
		}
		wg.Wait()
		require.NoError(t, run.Write(name))
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		if n > 0 {
			require.Equal(t, prev, data)
		}
		var report struct {
			APIVersion string
			Results    []Result
		}
		require.NoError(t, json.Unmarshal(data, &report))
		require.Equal(t, APIVersion, report.APIVersion)
		require.Len(t, report.Results, 4)
		require.Equal(t, "a", report.Results[0].Image)
		require.Equal(t, "linux/amd64", report.Results[0].Platform)
		require.Equal(t, "input", report.Results[0].State)
		require.NotNil(t, report.Results[0].Errors)
		prev = data
	}
}

func TestLifecycleCanonicalDistributionRetainsMirrorAlias(t *testing.T) {
	for _, tt := range []struct{ alias, canonical string }{{"rhel", "redhat"}, {"alma", "almalinux"}} {
		r := NewResult("sample", "linux/amd64")
		r.Assess(t.Context(), new(Run), []Component{{Type: OS, Name: tt.alias, Version: "9.3"}})
		require.Equal(t, tt.canonical, r.Components[0].Name)
		require.Equal(t, eolRoute{tt.alias, "9"}, eolRoutes(&r.Components[0], true)[0])
	}
}

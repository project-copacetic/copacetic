package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLifecycleTrivyInventorySurvivesEmptyFilteredReport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "trivy.json")
	require.NoError(t, os.WriteFile(file, []byte(`{
  "SchemaVersion":2,"Metadata":{"ImageID":"sha256:abcd","ImageConfig":{"os":"linux","architecture":"amd64"}},
  "Results":[{"Target":"app/lib.jar","Class":"lang-pkgs","Type":"jar","Packages":[
   {"Name":"org.demo:lib","Version":"1.2","Identifier":{"PURL":"pkg:maven/org.demo/lib@1.2"}}
  ]}]
 }`), 0o600))
	manifest, err := TryParseScanReport(file, "trivy", "os", "")
	require.NoError(t, err)
	require.Empty(t, manifest.Packages)
	manifest, err = ParseScanReport(file, "trivy", "os", "", true)
	require.NoError(t, err)
	require.Empty(t, manifest.OSUpdates)
	require.Empty(t, manifest.LangUpdates)
	require.Equal(t, "sha256:abcd", manifest.ImageID)
	require.Len(t, manifest.Packages, 1)
	require.Equal(t, "pkg:maven/org.demo/lib@1.2", manifest.Packages[0].PURL.ToString())
	require.Equal(t, "app/lib.jar", manifest.Packages[0].Path)
	encoded, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "org.demo")
	require.NotContains(t, string(encoded), "sha256:abcd")
}

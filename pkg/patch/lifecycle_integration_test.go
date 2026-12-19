package patch

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

// TestLifecycleCLI runs a real CLI and BuildKit against a tiny shell-free OCI
// input. The policy must stop enforced invocations without publishing any output.
func TestLifecycleCLI(t *testing.T) {
	cli := os.Getenv("COPA_LIFECYCLE_TEST_CLI")
	if cli == "" {
		t.Skip("set COPA_LIFECYCLE_TEST_CLI to a built Copa binary to exercise BuildKit")
	}
	dir := t.TempDir()
	root := t.TempDir()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	add := func(name string, body []byte) {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o644}))
		_, err := w.Write(body)
		require.NoError(t, err)
	}
	add("etc/os-release", []byte("ID=ubuntu\nVERSION_ID=20.04\n"))
	require.NoError(t, w.Close())
	blob := writeSolveTestBlob(t, root, ispec.MediaTypeImageLayer, layer.Bytes())
	cfg := writeSolveTestBlob(t, root, ispec.MediaTypeImageConfig, []byte(fmt.Sprintf(`{"os":"linux","architecture":"amd64","config":{},"rootfs":{"type":"layers","diff_ids":["%s"]}}`, blob.Digest)))
	body, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ispec.MediaTypeImageManifest, "config": cfg, "layers": []ispec.Descriptor{blob}})
	require.NoError(t, err)
	desc := writeSolveTestBlob(t, root, ispec.MediaTypeImageManifest, body)
	writeRepatchLayout(t, root, &desc)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/ubuntu/releases/20.04" {
			t.Errorf("unexpected lookup %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer server.Close()
	for _, mode := range []string{"plain-report", "no-report", "empty-report", "fixable-report"} {
		t.Run(mode, func(t *testing.T) {
			requests.Store(0)
			out := t.TempDir()
			layout := filepath.Join(out, "layout")
			vex := filepath.Join(out, "vex.json")
			args := []string{"patch", "-w", filepath.Join(out, "work"), "--input-oci-layout", root, "--oci-dir", layout, "--tag", "example.org/sample:patched", "--eol-api-url", server.URL, "-o", vex}
			if addr := os.Getenv("COPA_BUILDKIT_ADDR"); addr != "" {
				args = append(args, "--addr", addr)
			}
			if mode != "no-report" {
				report := filepath.Join(dir, mode+".json")
				results := "[]"
				if mode == "fixable-report" {
					results = `[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[{"PkgName":"libc6","InstalledVersion":"1","FixedVersion":"2","VulnerabilityID":"CVE-2099-1"}]}]`
				}
				// Deliberately disagree with the supplied filesystem.
				reportBody := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":"%s",
"OS":{"Family":"ubuntu","Name":"24.04"},"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":%s}`, cfg.Digest, results)
				require.NoError(t, os.WriteFile(report, []byte(reportBody), 0o600))
				args = append(args, "-r", report)
			}
			if mode != "plain-report" {
				args = append(args, "--exit-on-eol", "--ignore-errors")
			}
			start := time.Now()
			text, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
			t.Logf("%s in %s: %s", mode, time.Since(start), text)
			if mode == "plain-report" {
				require.NoError(t, err)
				require.Zero(t, requests.Load())
				return
			}
			require.Error(t, err)
			require.Contains(t, string(text), "EOL operating system: ubuntu 20.04")
			require.EqualValues(t, 1, requests.Load())
			require.NoDirExists(t, layout)
			require.NoFileExists(t, vex)
		})
	}
}

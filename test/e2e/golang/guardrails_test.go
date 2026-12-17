package golang

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openvex/go-vex/pkg/vex"
	"github.com/stretchr/testify/require"
)

// TestGoBinaryMixedRollback runs on the Docker-backed BuildKit worker in the
// Go E2E job. Both copies are rebuilt, but only the symlinked one should ship.
func TestGoBinaryMixedRollback(t *testing.T) {
	if buildkitAddr != "" && !strings.HasPrefix(buildkitAddr, "docker://") {
		t.Skip("fixture requires the Docker daemon's local image store")
	}
	// gojq v0.12.16 links timefmt-go v0.1.6. Pin the source used by Copa to the
	// same revision. Use the Go image at runtime to inspect the exported binaries.
	const source = "https://github.com/itchyny/gojq@0607aa5af33a4f980e3e769a1820db80e3cc7b23"
	const dockerfile = `FROM golang:1 AS build
RUN CGO_ENABLED=0 GOBIN=/out go install -trimpath -buildvcs=false -tags=netgo github.com/itchyny/gojq/cmd/gojq@v0.12.16
FROM golang:1
COPY --from=build /out/gojq /opt/gojq
RUN mkdir -p /app && ln -s /opt/gojq /app/accepted && cp /opt/gojq /app/rollback
`
	repo := fmt.Sprintf("registry.invalid/copa-e2e/go-proof-%d", time.Now().UnixNano())
	base, patched := repo+":base", repo+":patched"
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", patched, base).Run() })
	build := exec.Command("docker", "build", "--provenance=false", "-t", base, "-")
	build.Stdin = strings.NewReader(dockerfile)
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	// Exercise a real timefmt-backed operation via the absolute link and the
	// second executable. Return the latter's checksum for a byte-for-byte check.
	const inspect = `set -eu
 test "$(readlink /app/accepted)" = /opt/gojq
 for exe in /app/accepted /app/rollback; do
   test "$("$exe" -n -r '0 | strftime("%Y-%m-%d")')" = 1970-01-01
   go version -m "$exe" > /tmp/buildinfo
   grep -Fq -- '-tags=netgo' /tmp/buildinfo
   version=$(awk '$1 == "dep" && $2 == "github.com/itchyny/timefmt-go" {print $3}' /tmp/buildinfo)
   expected=v0.1.6
   if [ "$exe" = /app/accepted ]; then expected="$1"; fi
   test "$version" = "$expected" || { cat /tmp/buildinfo >&2; exit 1; }
 done
 sha256sum /app/rollback`
	check := func(image, version string) string {
		t.Helper()
		cmd := exec.Command("docker", "run", "--pull=never", "--rm", "--network=none", image, "sh", "-c", inspect, "inspect", version)
		result, err := cmd.CombinedOutput()
		require.NoError(t, err, "checking %s:\n%s", image, result)
		return strings.TrimSpace(string(result))
	}
	original := check(base, "v0.1.6")
	// The second target also requests a module gojq does not import. The build
	// succeeds but readback must reject the whole candidate, including timefmt.
	const report = `{"apiVersion":"v1alpha2","metadata":{"config":{"arch":%q}},"langupdates":[
 {"type":"gobinary","name":"github.com/itchyny/timefmt-go","pkgPath":"app/accepted","installedVersion":"v0.1.6","fixedVersion":"v0.1.7","vulnerabilityID":"TEST-ACCEPTED"},
 {"type":"gobinary","name":"github.com/itchyny/timefmt-go","pkgPath":"app/rollback","installedVersion":"v0.1.6","fixedVersion":"v0.1.7","vulnerabilityID":"TEST-ROLLBACK"},
 {"type":"gobinary","name":"github.com/stretchr/testify","pkgPath":"app/rollback","installedVersion":"v1.8.3","fixedVersion":"v1.8.4","vulnerabilityID":"TEST-ABSENT"}
 ]}`
	dir := t.TempDir()
	reportFile, vexFile := filepath.Join(dir, "report.json"), filepath.Join(dir, "vex.json")
	require.NoError(t, os.WriteFile(reportFile, []byte(fmt.Sprintf(report, runtime.GOARCH)), 0o600))
	log, err := tryPatchImage(t, base, "patched", reportFile, "patch", "--scanner=native", "--go-vcs-url="+source, "--ignore-errors", "--output="+vexFile, "--format=openvex")
	require.NoError(t, err, log)
	require.Contains(t, log, "could not verify github.com/stretchr/testify", log)
	require.Equal(t, original, check(patched, "v0.1.7"))
	data, err := os.ReadFile(vexFile)
	require.NoError(t, err, log)
	var doc vex.VEX
	require.NoError(t, json.Unmarshal(data, &doc))
	require.Len(t, doc.Statements, 1)
	require.Equal(t, "TEST-ACCEPTED", doc.Statements[0].Vulnerability.ID)
	require.Equal(t, vex.StatusFixed, doc.Statements[0].Status)
}

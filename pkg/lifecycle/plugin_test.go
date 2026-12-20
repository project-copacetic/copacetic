package lifecycle

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func lifecyclePlugin(t *testing.T, name, script string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses a POSIX shell")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "copa-lifecycle-"+name)
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script+"\n"), 0o700)) // #nosec G306 -- executable fixture in a private test directory.
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestPluginProtocol(t *testing.T) {
	input := filepath.Join(t.TempDir(), "requests")
	t.Setenv("PLUGIN_INPUT", input)
	lifecyclePlugin(t, "policy", `test "$#" = 0
cat >> "$PLUGIN_INPUT"
echo diagnostic >&2
cat <<'JSON'
{"apiVersion":"v1alpha1","findings":[
  {"id":"c1","status":"supported","scope":"vendor","source":"endoflife","reason":"ok\nother source"},
  {"id":"c2","scope":"upstream","status":"eol","eolDate":false},
  {"id":"unrequested","scope":"vendor","status":"eol"}
],"errors":[{"id":"c3","source":"depsdev","reason":"not known"}]}
JSON`)
	var logs bytes.Buffer
	old := log.StandardLogger().Out
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	p, err := NewRun([]string{"policy,policy"}, "", false)
	require.NoError(t, err)
	batch := Batch{
		Platform: "linux/amd64", Distribution: &Distribution{ID: "os", Version: "2"},
		Components: []Component{
			{
				ID: "c1", Type: Library, Name: "x", Version: "1", Ecosystem: "npm", PURL: "pkg:npm/x@1?download_url=file:///secret#file",
				Owner: DistributionOwner, Paths: []string{"/secret"}, Evidence: "local file", Private: true,
			},
			{ID: "c2", Type: Library, Name: "y", Version: "2"},
			{ID: "c3", Type: Runtime, Name: "z", Version: "3"},
		},
	}
	r := p.Lookup(t.Context(), batch)
	require.Equal(t, r, p.Lookup(t.Context(), batch))
	got, err := os.ReadFile(input)
	require.NoError(t, err)
	requests := strings.Split(strings.TrimSpace(string(got)), "\n")
	require.Len(t, requests, 2)
	require.JSONEq(t, `{"apiVersion":"v1alpha1","platform":"linux/amd64","distribution":{"id":"os","version":"2"},"components":[
		{"id":"c1","type":"library","name":"x","version":"1","ecosystem":"npm","purl":"pkg:npm/x@1","owner":"distribution"},
		{"id":"c2","type":"library","name":"y","version":"2"},
		{"id":"c3","type":"runtime","name":"z","version":"3"}
	]}`, requests[0])
	// Retry only failed IDs. A valid cached answer is not queried again.
	require.JSONEq(t, `{"apiVersion":"v1alpha1","platform":"linux/amd64","distribution":{"id":"os","version":"2"},"components":[
 {"id":"c2","type":"library","name":"y","version":"2"},
 {"id":"c3","type":"runtime","name":"z","version":"3"}
 ]}`, requests[1])
	require.Contains(t, logs.String(), "diagnostic")
	require.Contains(t, logs.String(), "unrequested")
	require.Len(t, r.Findings, 3)
	require.Equal(t, Finding{ID: "c1", Status: Supported, Scope: Vendor, Source: "policy", Reason: "ok other source"}, r.Findings[0])
	require.Equal(t, Unknown, r.Findings[1].Status)
	require.Equal(t, Unknown, r.Findings[2].Status)
	require.Len(t, r.Errors, 2)
	require.Equal(t, "policy", r.Errors[0].Source)
	require.Equal(t, "c2", r.Errors[0].ID)
	require.Equal(t, ComponentError{ID: "c3", Source: "policy", Reason: "not known"}, r.Errors[1])
}

func TestPluginBatchFailureIsolation(t *testing.T) {
	const valid = `echo '{"apiVersion":"v1alpha1","findings":[{"id":"c1","status":"supported","scope":"vendor"},{"id":"c2","status":"eol","scope":"vendor"}]}'`
	lifecyclePlugin(t, "valid", "cat >/dev/null\n"+valid)
	for _, tc := range []struct{ name, script, reason string }{
		{"nonzero", valid + "; exit 1", "exit status"},
		{"missingVersion", `echo '{"findings":[]}'`, "apiVersion"},
		{"unsupportedVersion", `echo '{"apiVersion":"v2"}'`, "apiVersion"},
		{"malformed", `echo '{'`, "JSON"},
		{"invalidArray", `echo '{"apiVersion":"v1alpha1","findings":{}}'`, "JSON"},
		{"trailing", valid + "; echo '{}'", "JSON"},
		{"oversize", `head -c 5000000 /dev/zero`, "size limit"},
		{"timeout", valid + "; sleep 30; echo done", "deadline exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lifecyclePlugin(t, "broken", "cat >/dev/null\n"+tc.script)
			p, err := NewRun([]string{"broken,valid"}, "", false)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			r := p.Lookup(ctx, Batch{Components: []Component{{ID: "c1", Name: "x"}, {ID: "c2", Name: "y"}}})
			require.Len(t, r.Findings, 4)
			require.Len(t, r.Errors, 2)
			for i, id := range []string{"c1", "c2"} {
				require.Equal(t, Unknown, r.Findings[i].Status)
				require.Equal(t, "broken", r.Errors[i].Source)
				require.Equal(t, id, r.Errors[i].ID)
				require.Contains(t, r.Errors[i].Reason, tc.reason)
				require.Equal(t, "valid", r.Findings[i+2].Source)
			}
			require.Equal(t, Supported, r.Findings[2].Status)
			require.Equal(t, EOL, r.Findings[3].Status)
		})
	}
}

func TestPluginKeepsCompletedDecisionWithInheritedPipes(t *testing.T) {
	lifecyclePlugin(t, "vendor", `cat >/dev/null
sleep 5 &
echo '{"apiVersion":"v1alpha1","findings":[{"id":"c1","scope":"vendor","status":"eol"}]}'`)
	run, err := NewRun([]string{"vendor"}, "", true)
	require.NoError(t, err)
	r := NewResult("example", "linux/amd64")
	r.Assess(t.Context(), run, []Component{{Type: OS, Name: "ubuntu", Version: "20.04"}})
	require.Empty(t, r.Errors)
	require.Equal(t, EOL, r.OSStatus())
}

func TestPluginStopsHelpers(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "leaked")
	t.Setenv("HELPER_MARKER", marker)
	// A child with redirected streams does not delay the parent's successful exit.
	lifecyclePlugin(t, "redirected", `cat >/dev/null
(sleep 1; echo running >> "$HELPER_MARKER") </dev/null >/dev/null 2>&1 &
echo '{"apiVersion":"v1alpha1"}'`)
	out, err := plugin("redirected").Lookup(t.Context(), Batch{})
	require.NoError(t, err)
	require.Equal(t, APIVersion, out.APIVersion)
	for _, status := range []string{"0", "1"} {
		lifecyclePlugin(t, "orphan", `cat >/dev/null
(sleep 1; echo running >> "$HELPER_MARKER") &
exit `+status)
		_, err := plugin("orphan").Lookup(t.Context(), Batch{})
		require.Error(t, err)
	}
	require.Never(t, func() bool { _, err := os.Stat(marker); return err == nil }, time.Second, 20*time.Millisecond)
}

func TestPluginBufferDrainsPastLimit(t *testing.T) {
	out := &pluginBuffer{limit: 8 << 10}
	data := bytes.Repeat([]byte("x"), 2*out.limit)
	for range 2 {
		n, err := out.Write(data)
		require.NoError(t, err)
		require.Equal(t, len(data), n)
		require.Equal(t, data[:out.limit], out.data)
	}
}

func TestPluginStderrIsBounded(t *testing.T) {
	lifecyclePlugin(t, "noisy", `cat >/dev/null
head -c 262144 /dev/zero | tr '\000' x >&2
echo discarded >&2
echo '{"apiVersion":"v1alpha1","findings":null}'`)
	var logs bytes.Buffer
	old := log.StandardLogger().Out
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	out, err := plugin("noisy").Lookup(t.Context(), Batch{})
	require.NoError(t, err)
	require.Equal(t, APIVersion, out.APIVersion)
	require.Contains(t, logs.String(), strings.Repeat("x", 8<<10))
	require.NotContains(t, logs.String(), strings.Repeat("x", 8<<10+1))
	require.NotContains(t, logs.String(), "discarded")
}

func TestPluginStdoutLimit(t *testing.T) {
	// A complete JSON object followed by whitespace must still respect the limit.
	lifecyclePlugin(t, "exact", `cat >/dev/null
printf '%-4194304s' '{"apiVersion":"v1alpha1"}'`)
	_, err := plugin("exact").Lookup(t.Context(), Batch{})
	require.NoError(t, err)
	lifecyclePlugin(t, "extra", "copa-lifecycle-exact; printf ' '")
	_, err = plugin("extra").Lookup(t.Context(), Batch{})
	require.ErrorContains(t, err, "size limit")
}

func TestPluginRecordIsolationAndLimits(t *testing.T) {
	r, err := decodePluginOutput([]byte(`{"apiVersion":"v1alpha1","errors":[
		{"id":"bad","reason":false}, {"id":"good","reason":"a\nb` + strings.Repeat("x", 1024) + `"}]}`))
	require.NoError(t, err)
	require.Equal(t, []ComponentError{
		{ID: "bad", Reason: "invalid lifecycle component error"},
		{ID: "good", Reason: "a b" + strings.Repeat("x", 1021) + "…"},
	}, r.Errors)
	for _, field := range []string{"findings", "errors"} {
		_, err := decodePluginOutput([]byte(`{"apiVersion":"v1alpha1","` + field + `":[` + strings.Repeat("0,", 100_000) + `0]}`))
		require.ErrorContains(t, err, "too many")
	}
}

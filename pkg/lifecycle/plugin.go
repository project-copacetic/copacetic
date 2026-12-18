package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

const (
	pluginTimeout     = 15 * time.Second
	pluginOutputLimit = 4 << 20
	pluginStderrLimit = 8 << 10
)

// A plugin is constructed only for an explicitly selected, validated name.
type plugin string

func (p plugin) Lookup(ctx context.Context, b Batch) (LookupResult, error) {
	ctx, cancel := context.WithTimeout(ctx, pluginTimeout)
	defer cancel()

	// Allowlist fields sent across the process boundary. In particular, do not
	// send installation locations, discovery evidence or the private marker.
	request := Batch{APIVersion: APIVersion, Platform: b.Platform, Distribution: b.Distribution}
	request.Components = make([]Component, 0, len(b.Components))
	for _, c := range b.Components {
		request.Components = append(request.Components, Component{
			ID: c.ID, Type: c.Type, Name: c.Name, Version: c.Version,
			Ecosystem: c.Ecosystem, PURL: c.PURL, Owner: c.Owner,
		})
	}
	input, err := json.Marshal(request)
	if err != nil {
		return LookupResult{}, fmt.Errorf("encode lifecycle plugin request: %w", err)
	}
	stdout := &pluginBuffer{limit: pluginOutputLimit, cancel: cancel}
	stderr := &pluginBuffer{limit: pluginStderrLimit}
	cmd := exec.CommandContext(ctx, "copa-lifecycle-"+string(p)) // #nosec G204 -- fixed prefix and providerNamePattern; no shell or arguments.
	configurePluginProcess(cmd)
	cmd.Stdin = bytes.NewReader(append(input, '\n'))
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 100 * time.Millisecond // descendants may have inherited the pipes
	err = cmd.Run()
	if diagnostic := strings.TrimSpace(stderr.buf.String()); diagnostic != "" {
		log.Warnf("Lifecycle plugin %s stderr: %q", p, diagnostic)
	}
	switch {
	case stdout.truncated:
		return LookupResult{}, errors.New("lifecycle plugin output exceeds size limit")
	case ctx.Err() != nil:
		return LookupResult{}, ctx.Err()
	case err != nil:
		return LookupResult{}, fmt.Errorf("run lifecycle plugin: %w", err)
	}
	result, err := decodePluginOutput(stdout.buf.Bytes())
	if ctx.Err() != nil {
		return LookupResult{}, ctx.Err()
	}
	return result, err
}

// Drain stderr even when truncated. Oversized stdout cancels the command and
// must never be interpreted as a successful, possibly truncated response.
type pluginBuffer struct {
	buf       bytes.Buffer
	limit     int
	cancel    context.CancelFunc
	truncated bool
}

func (b *pluginBuffer) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-b.buf.Len())
	b.buf.Write(p[:n])
	if n != len(p) && !b.truncated {
		b.truncated = true
		if b.cancel != nil {
			b.cancel()
		}
	}
	return len(p), nil
}

func decodePluginOutput(data []byte) (LookupResult, error) {
	var response struct {
		APIVersion string          `json:"apiVersion"`
		Findings   json.RawMessage `json:"findings"`
		Errors     json.RawMessage `json:"errors"`
	}
	if !utf8.Valid(data) || json.Unmarshal(data, &response) != nil {
		return LookupResult{}, errors.New("invalid lifecycle plugin JSON response")
	}
	if response.APIVersion != APIVersion {
		return LookupResult{}, fmt.Errorf("unsupported lifecycle plugin apiVersion %.80q", response.APIVersion)
	}
	// Decode each record independently: a field with the wrong JSON type must
	// not invalidate other components in an otherwise well-formed document.
	result := LookupResult{APIVersion: APIVersion}
	if err := pluginRecords(response.Findings, func(dec *json.Decoder) {
		var f Finding
		if err := dec.Decode(&f); err != nil {
			f.Status = ""
		}
		f.Reason = pluginReason(f.Reason)
		result.Findings = append(result.Findings, f)
	}); err != nil {
		return LookupResult{}, err
	}
	if err := pluginRecords(response.Errors, func(dec *json.Decoder) {
		var e ComponentError
		if err := dec.Decode(&e); err != nil {
			e.Reason = "invalid lifecycle component error"
		}
		e.Reason = pluginReason(e.Reason)
		result.Errors = append(result.Errors, e)
	}); err != nil {
		return LookupResult{}, err
	}
	return result, nil
}

// A byte limit alone still permits millions of tiny invalid records. Decode
// the already syntax-checked array incrementally and cap allocations as well.
func pluginRecords(raw json.RawMessage, read func(*json.Decoder)) error {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return errors.New("invalid lifecycle plugin JSON array")
	}
	for i := 0; dec.More(); i++ {
		if i >= 100_000 {
			return errors.New("too many lifecycle plugin records")
		}
		read(dec)
	}
	return nil
}

// Reasons can appear in a terminal table or be repeated for many installations.
func pluginReason(reason string) string {
	if len(reason) > 1024 {
		reason = reason[:1024] + "…"
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, reason)
}

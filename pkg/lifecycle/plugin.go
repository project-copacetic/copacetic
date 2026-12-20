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
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

type plugin string

// Keep draining stderr. On stdout the last byte is an overflow sentinel.
type pluginBuffer struct {
	data   []byte
	limit  int
	cancel context.CancelFunc
}

func (b *pluginBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p[:min(len(p), b.limit-len(b.data))]...)
	if len(b.data) == b.limit && b.cancel != nil {
		b.cancel()
	}
	return len(p), nil
}

func (p plugin) Lookup(ctx context.Context, batch Batch) (LookupResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// Allowlist wire fields; paths, evidence and privacy markers stay local.
	request := Batch{APIVersion: APIVersion, Platform: batch.Platform, Distribution: batch.Distribution}
	request.Components = make([]Component, len(batch.Components))
	for i, c := range batch.Components {
		purl := c.PURL
		if i := strings.IndexAny(purl, "?#"); i >= 0 {
			purl = purl[:i]
		}
		request.Components[i] = Component{
			ID: c.ID, Type: c.Type, Name: c.Name, Version: c.Version,
			Ecosystem: c.Ecosystem, PURL: purl, Owner: c.Owner,
		}
	}
	var input bytes.Buffer
	if err := json.NewEncoder(&input).Encode(request); err != nil {
		return LookupResult{}, fmt.Errorf("encode lifecycle plugin request: %w", err)
	}
	stdout := &pluginBuffer{limit: 4<<20 + 1, cancel: cancel}
	stderr := &pluginBuffer{limit: 8 << 10}
	cmd := exec.CommandContext(ctx, "copa-lifecycle-"+string(p)) // #nosec G204 -- validated name with a fixed prefix; no shell.
	configurePluginProcess(cmd)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = &input, stdout, stderr
	cmd.WaitDelay = 100 * time.Millisecond // descendants may inherit the pipes
	err := cmd.Run()
	// WaitDelay closes inherited pipes but does not stop the helpers that
	// hold them. A nonzero exit can mask ErrWaitDelay, so handle both.
	if err != nil && cmd.ProcessState != nil {
		_ = cmd.Cancel()
	}
	if diagnostic := strings.TrimSpace(string(stderr.data)); diagnostic != "" {
		log.Warnf("Lifecycle plugin %s stderr: %q", p, diagnostic)
	}
	switch {
	case len(stdout.data) == stdout.limit:
		return LookupResult{}, errors.New("lifecycle plugin output exceeds size limit")
	case ctx.Err() != nil:
		return LookupResult{}, ctx.Err()
	case err != nil:
		return LookupResult{}, fmt.Errorf("run lifecycle plugin: %w", err)
	}
	result, err := decodePluginOutput(stdout.data)
	if ctx.Err() != nil {
		return LookupResult{}, ctx.Err()
	}
	return result, err
}

func decodePluginOutput(data []byte) (LookupResult, error) {
	var response struct {
		APIVersion       string
		Findings, Errors *json.RawMessage
	}
	if !utf8.Valid(data) || json.Unmarshal(data, &response) != nil {
		return LookupResult{}, errors.New("invalid lifecycle plugin JSON response")
	}
	if response.APIVersion != APIVersion {
		return LookupResult{}, fmt.Errorf("unsupported lifecycle plugin apiVersion %.80q", response.APIVersion)
	}
	// Stream each syntax-checked array to cap allocations and isolate type errors by record.
	result := LookupResult{APIVersion: APIVersion}
	sections := []struct {
		raw  *json.RawMessage
		read func(*json.Decoder)
	}{
		{response.Findings, func(dec *json.Decoder) {
			var f Finding
			if dec.Decode(&f) != nil {
				f.Status = ""
			}
			f.Reason = providerReason(f.Reason)
			result.Findings = append(result.Findings, f)
		}},
		{response.Errors, func(dec *json.Decoder) {
			var e ComponentError
			if dec.Decode(&e) != nil {
				e.Reason = "invalid lifecycle component error"
			}
			e.Reason = providerReason(e.Reason)
			result.Errors = append(result.Errors, e)
		}},
	}
	for _, section := range sections {
		if section.raw == nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(*section.raw))
		if token, err := dec.Token(); err != nil || token != json.Delim('[') {
			return LookupResult{}, errors.New("invalid lifecycle plugin JSON array")
		}
		for n := 0; dec.More(); n++ {
			if n >= 100_000 {
				return LookupResult{}, errors.New("too many lifecycle plugin records")
			}
			section.read(dec)
		}
	}
	return result, nil
}

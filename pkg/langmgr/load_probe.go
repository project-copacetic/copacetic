package langmgr

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	ocispecs "github.com/opencontainers/image-spec/specs-go/v1"
)

// ProbeVerdict is the differential outcome of comparing a load smoke probe on
// the original (baseline) state vs. the patched (candidate) state.
type ProbeVerdict string

const (
	// ProbePassed means both baseline and candidate probes succeeded.
	ProbePassed ProbeVerdict = "passed"
	// ProbeRegression means the baseline probe passed and the candidate probe
	// failed — proving a real load/ABI regression introduced by the patch.
	ProbeRegression ProbeVerdict = "regression"
	// ProbeInconclusive means the baseline probe itself failed or was
	// inapplicable (e.g. distroless without interpreter, ESM-only package
	// probed with require(), or missing runtime env vars), so no regression is
	// attributed to the patch.
	ProbeInconclusive ProbeVerdict = "inconclusive"
)

// LoadProbeResult records the differential load smoke check result for a single
// target package.
type LoadProbeResult struct {
	Target       string
	Verdict      ProbeVerdict
	BaselineErr  error
	CandidateErr error
}

// EvaluateDifferentialProbe classifies a baseline vs. candidate probe run.
// Only baseline-pass -> candidate-fail is a regression; if baseline fails, the
// probe is inconclusive so pre-existing environment/ESM issues never cause
// false failures.
func EvaluateDifferentialProbe(target string, baselineErr, candidateErr error) LoadProbeResult {
	switch {
	case baselineErr != nil:
		return LoadProbeResult{
			Target:       target,
			Verdict:      ProbeInconclusive,
			BaselineErr:  baselineErr,
			CandidateErr: candidateErr,
		}
	case candidateErr != nil:
		return LoadProbeResult{
			Target:       target,
			Verdict:      ProbeRegression,
			BaselineErr:  nil,
			CandidateErr: candidateErr,
		}
	default:
		return LoadProbeResult{
			Target:  target,
			Verdict: ProbePassed,
		}
	}
}

// BuildPythonLoadProbeArgs constructs a shell-free llb.Args invocation that
// imports moduleName directly via pythonBin (compatible with distroless images
// that lack /bin/sh). Uses -I (isolated mode) so CWD and PYTHON* env vars
// cannot shadow stdlib or site-packages modules.
func BuildPythonLoadProbeArgs(pythonBin, moduleName string) []string {
	if pythonBin == "" {
		pythonBin = "python3"
	}
	return []string{pythonBin, "-I", "-c", "import importlib, sys; importlib.import_module(sys.argv[1])", moduleName}
}

// BuildNodeLoadProbeArgs constructs a shell-free llb.Args invocation that
// resolves and loads pkgName from appDir directly via nodeBin. The "--"
// terminator ensures option-like package names are always treated as data.
func BuildNodeLoadProbeArgs(nodeBin, pkgName string) []string {
	if nodeBin == "" {
		nodeBin = "node"
	}
	return []string{nodeBin, "-e", "require(process.argv[1])", "--", pkgName}
}

// RunDifferentialLoadProbe evaluates args on both baselineState and
// candidateState inside throwaway, network-disabled BuildKit branches
// (discarding all filesystem writes) and classifies the result differentially.
func RunDifferentialLoadProbe(
	ctx context.Context,
	client gwclient.Client,
	platform *ocispecs.Platform,
	baselineState, candidateState *llb.State,
	workDir string,
	target string,
	args []string,
) LoadProbeResult {
	if client == nil || baselineState == nil || candidateState == nil || len(args) == 0 {
		return LoadProbeResult{Target: target, Verdict: ProbeInconclusive}
	}

	runProbe := func(st *llb.State) error {
		runOpts := []llb.RunOption{
			llb.Args(args),
			llb.Network(llb.NetModeNone),
		}
		probeState := *st
		if workDir != "" {
			probeState = probeState.Dir(workDir)
		}
		probeState = probeState.Run(runOpts...).Root()

		var marshalOpts []llb.ConstraintsOpt
		if platform != nil {
			marshalOpts = append(marshalOpts, llb.Platform(*platform))
		}
		def, err := probeState.Marshal(ctx, marshalOpts...)
		if err != nil {
			return err
		}
		_, err = client.Solve(ctx, gwclient.SolveRequest{
			Definition: def.ToPB(),
			Evaluate:   true,
		})
		return err
	}

	baseErr := runProbe(baselineState)
	if baseErr != nil {
		return EvaluateDifferentialProbe(target, baseErr, nil)
	}
	candErr := runProbe(candidateState)
	if candErr != nil && (ctx.Err() != nil || errors.Is(candErr, context.Canceled) || errors.Is(candErr, context.DeadlineExceeded)) {
		return LoadProbeResult{
			Target:       target,
			Verdict:      ProbeInconclusive,
			CandidateErr: candErr,
		}
	}
	return EvaluateDifferentialProbe(target, nil, candErr)
}

// CriticalGoBuildSettings lists the `go version -m` build settings that must
// match between the original and rebuilt Go binary to prevent subtle ABI/flag
// regressions (CGO, build tags, buildmode, ldflags, GOEXPERIMENT, architecture micro-level).
var CriticalGoBuildSettings = []string{
	"CGO_ENABLED",
	"-tags",
	"-buildmode",
	"-ldflags",
	"GOEXPERIMENT",
	"GOAMD64",
	"GOARM",
	"GOARM64",
}

// BuildSettingDrift describes a mismatch in a critical Go build setting
// between the original and rebuilt binary.
type BuildSettingDrift struct {
	Key      string
	Original string
	Rebuilt  string
}

func (d BuildSettingDrift) String() string {
	return fmt.Sprintf("%s: original=%q rebuilt=%q", d.Key, d.Original, d.Rebuilt)
}

// DiffGoBuildSettings compares critical `go version -m` build settings between
// original and rebuilt binary metadata maps, returning any drifts.
//
// In addition to exact equality on CriticalGoBuildSettings, it checks
// DefaultGODEBUG (Go 1.21+): newly added keys in the rebuilt binary are allowed
// (newer toolchains add keys to preserve old behavior for the unchanged go line),
// whereas any key that existed in the original binary and is missing or changed
// in the rebuilt binary is reported as a drift.
func DiffGoBuildSettings(original, rebuilt map[string]string) []BuildSettingDrift {
	var drifts []BuildSettingDrift
	for _, key := range CriticalGoBuildSettings {
		origVal, origOK := original[key]
		rebuiltVal, rebuiltOK := rebuilt[key]
		if !origOK && !rebuiltOK {
			continue
		}
		if origVal != rebuiltVal {
			drifts = append(drifts, BuildSettingDrift{
				Key:      key,
				Original: origVal,
				Rebuilt:  rebuiltVal,
			})
		}
	}

	origGodebug := parseGodebugMap(original["DefaultGODEBUG"])
	if len(origGodebug) > 0 {
		rebuiltGodebug := parseGodebugMap(rebuilt["DefaultGODEBUG"])
		for k, origVal := range origGodebug {
			rebuiltVal, ok := rebuiltGodebug[k]
			if !ok || rebuiltVal != origVal {
				drifts = append(drifts, BuildSettingDrift{
					Key:      "DefaultGODEBUG:" + k,
					Original: origVal,
					Rebuilt:  rebuiltVal,
				})
			}
		}
	}

	sort.Slice(drifts, func(i, j int) bool {
		return drifts[i].Key < drifts[j].Key
	})
	return drifts
}

func parseGodebugMap(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// BuildVerifyCmdArgs wraps a user-supplied verification command (e.g. from
// --verify-cmd) in `sh -c` for differential execution on baseline vs. candidate
// states with network disabled.
func BuildVerifyCmdArgs(verifyCmd string) []string {
	return []string{"sh", "-c", verifyCmd}
}

// GoBinaryReachabilityResult reports whether vulnerable symbols for a Go
// advisory appear in a compiled binary's linked symbol table.
type GoBinaryReachabilityResult struct {
	BinaryPath       string
	Module           string
	VulnerableSyms   []string
	ReachableSyms    []string
	Reachable        bool
	SuggestedVEXNote string
}

// CheckGoBinarySymbolReachability compares vulnerable symbols (from Go vuln DB
// ecosystem_specific.imports[].symbols, formatted as "pkg.Symbol") against the
// linked symbol set extracted from a Go binary (e.g. via `go tool nm`).
//
// Because `go tool nm` omits fully inlined functions and uses concrete receiver
// spellings (e.g. `pkg.(*T).M`), positive matches prove a vulnerable symbol is
// linked, while absence from `go tool nm` is advisory-only and stays
// conservative (Reachable=true / unknown) rather than recommending a false
// `not_affected` VEX statement.
func CheckGoBinarySymbolReachability(
	binaryPath, module string,
	linkedSymbols map[string]bool,
	vulnerableSyms []string,
) GoBinaryReachabilityResult {
	res := GoBinaryReachabilityResult{
		BinaryPath:     binaryPath,
		Module:         module,
		VulnerableSyms: vulnerableSyms,
		Reachable:      true, // Fail-safe default unless full inline-aware callgraph proves otherwise.
	}
	if len(vulnerableSyms) == 0 || len(linkedSymbols) == 0 {
		return res
	}
	for _, sym := range vulnerableSyms {
		s := strings.TrimSpace(sym)
		if s == "" {
			continue
		}
		if linkedSymbols[s] {
			res.ReachableSyms = append(res.ReachableSyms, s)
		}
	}
	sort.Strings(res.ReachableSyms)
	if len(res.ReachableSyms) > 0 {
		return res
	}
	res.SuggestedVEXNote = fmt.Sprintf(
		"advisory: none of %d vulnerable symbol(s) in %s appeared in `go tool nm` output for %s (verify with govulncheck before claiming not_affected; inlined functions may not appear in nm)",
		len(vulnerableSyms), module, binaryPath,
	)
	return res
}

// FormatGoBuildSettingDrifts formats build-setting drifts into a concise error,
// or returns nil when there is no drift.
func FormatGoBuildSettingDrifts(binaryPath string, drifts []BuildSettingDrift) error {
	if len(drifts) == 0 {
		return nil
	}
	parts := make([]string, len(drifts))
	for i, d := range drifts {
		parts[i] = d.String()
	}
	return fmt.Errorf("rebuilt Go binary %s drifted in critical build settings: %s", binaryPath, strings.Join(parts, "; "))
}

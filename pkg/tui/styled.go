package tui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
)

var (
	// Style colors.
	highlight = lipgloss.AdaptiveColor{Light: "#874BFD", Dark: "#7D56F4"}
	success   = lipgloss.AdaptiveColor{Light: "#43BF6D", Dark: "#73F59F"}
	warning   = lipgloss.AdaptiveColor{Light: "#FFA500", Dark: "#FFB347"}
	errorClr  = lipgloss.AdaptiveColor{Light: "#FF5555", Dark: "#FF6666"}
	dim       = lipgloss.AdaptiveColor{Light: "#666666", Dark: "#888888"}

	// Text styles (no boxes).
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(highlight)
	successStyle = lipgloss.NewStyle().Foreground(success)
	warningStyle = lipgloss.NewStyle().Foreground(warning)
	errorStyle   = lipgloss.NewStyle().Foreground(errorClr).Bold(true)
	dimStyle     = lipgloss.NewStyle().Foreground(dim)
	boldStyle    = lipgloss.NewStyle().Bold(true)
)

// PatchingPlan represents the patching plan to display.
type PatchingPlan struct {
	TargetPlatform     string
	PatchedImageName   string
	PreservedPlatforms []string
}

// RenderPatchingPlan renders the patching plan with colors.
func RenderPatchingPlan(plan PatchingPlan) string {
	if !isTerminal() {
		return renderPatchingPlanPlain(plan)
	}

	var b strings.Builder
	b.WriteString(titleStyle.Render("📦 Patching Plan") + "\n")
	b.WriteString("   ")
	b.WriteString(dimStyle.Render("Target: "))
	b.WriteString(boldStyle.Render(plan.TargetPlatform))
	b.WriteString(" → ")
	b.WriteString(successStyle.Render(plan.PatchedImageName))
	b.WriteString("\n")

	if len(plan.PreservedPlatforms) > 0 {
		b.WriteString("   ")
		b.WriteString(dimStyle.Render("Preserve: "))
		b.WriteString(warningStyle.Render(strings.Join(plan.PreservedPlatforms, ", ")))
		b.WriteString("\n")
	}
	return b.String()
}

func renderPatchingPlanPlain(plan PatchingPlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Patching: %s -> %s", plan.TargetPlatform, plan.PatchedImageName)
	if len(plan.PreservedPlatforms) > 0 {
		fmt.Fprintf(&b, " (preserving: %s)", strings.Join(plan.PreservedPlatforms, ", "))
	}
	b.WriteString("\n")
	return b.String()
}

// NextSteps represents the next steps to display after patching.
type NextSteps struct {
	PushCommands    []string
	ManifestCommand string
	SuccessMessage  string
}

// RenderNextSteps renders next steps with colors.
func RenderNextSteps(steps NextSteps) string {
	if !isTerminal() {
		return renderNextStepsPlain(steps)
	}

	var b strings.Builder
	b.WriteString(titleStyle.Render("🚀 Next Steps") + "\n")

	if steps.SuccessMessage != "" {
		b.WriteString("   ")
		b.WriteString(successStyle.Render("✓ "+steps.SuccessMessage) + "\n")
	}

	stepNum := 1
	if len(steps.PushCommands) > 0 {
		fmt.Fprintf(&b, "   %s Push architecture images:\n", boldStyle.Render(fmt.Sprintf("%d.", stepNum)))
		for _, cmd := range steps.PushCommands {
			fmt.Fprintf(&b, "      %s\n", dimStyle.Render(cmd))
		}
		stepNum++
	}
	if steps.ManifestCommand != "" {
		fmt.Fprintf(&b, "   %s Create multi-platform manifest:\n", boldStyle.Render(fmt.Sprintf("%d.", stepNum)))
		fmt.Fprintf(&b, "      %s\n", dimStyle.Render(steps.ManifestCommand))
	}
	return b.String()
}

func renderNextStepsPlain(steps NextSteps) string {
	var b strings.Builder
	if steps.SuccessMessage != "" {
		fmt.Fprintf(&b, "✓ %s\n", steps.SuccessMessage)
	}
	stepNum := 1
	if len(steps.PushCommands) > 0 {
		fmt.Fprintf(&b, "%d. Push architecture images:\n", stepNum)
		for _, cmd := range steps.PushCommands {
			fmt.Fprintf(&b, "   %s\n", cmd)
		}
		stepNum++
	}
	if steps.ManifestCommand != "" {
		fmt.Fprintf(&b, "%d. Create multi-platform manifest:\n", stepNum)
		fmt.Fprintf(&b, "   %s\n", steps.ManifestCommand)
	}
	return b.String()
}

// PlatformSummary represents the summary for a single platform.
type PlatformSummary struct {
	Platform string
	Status   string
	Ref      string
	Message  string
}

// RenderPatchSummary renders a summary of patched platforms with colors.
func RenderPatchSummary(summaries []PlatformSummary) string {
	if !isTerminal() {
		return renderPatchSummaryPlain(summaries)
	}

	var b strings.Builder
	b.WriteString(titleStyle.Render("📋 Summary") + "\n")

	for _, s := range summaries {
		b.WriteString("   ")
		b.WriteString(formatStatusStyled(s.Status))
		fmt.Fprintf(&b, " %-16s ", s.Platform)
		if s.Message != "" {
			b.WriteString(dimStyle.Render(s.Message))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func formatStatusStyled(status string) string {
	switch status {
	case "Patched":
		return successStyle.Render("✓ Patched    ")
	case "Not Patched":
		return warningStyle.Render("○ Preserved  ")
	case "Up-to-date":
		return successStyle.Render("✓ Up-to-date ")
	case "Error":
		return errorStyle.Render("✗ Error      ")
	case "Ignored":
		return warningStyle.Render("⊘ Ignored    ")
	default:
		return fmt.Sprintf("  %-12s", status)
	}
}

func renderPatchSummaryPlain(summaries []PlatformSummary) string {
	var b strings.Builder
	for _, s := range summaries {
		statusIcon := getStatusIcon(s.Status)
		fmt.Fprintf(&b, "%s %-16s %-12s %s\n", statusIcon, s.Platform, s.Status, s.Message)
	}
	return b.String()
}

func getStatusIcon(status string) string {
	switch status {
	case "Patched":
		return "✓"
	case "Not Patched":
		return "○"
	case "Up-to-date":
		return "✓"
	case "Error":
		return "✗"
	case "Ignored":
		return "⊘"
	default:
		return " "
	}
}

// ErrorInfo contains information about an error to display.
type ErrorInfo struct {
	Title   string
	Message string
	Hint    string
}

// RenderError renders an error message with colors.
func RenderError(info ErrorInfo) string {
	if !isTerminal() {
		return renderErrorPlain(info)
	}

	var b strings.Builder
	b.WriteString(errorStyle.Render("❌ "+info.Title) + "\n")
	b.WriteString("   ")
	b.WriteString(errorStyle.Render("✗ " + info.Message))
	b.WriteString("\n")

	if info.Hint != "" {
		b.WriteString("   ")
		b.WriteString(dimStyle.Render("💡 "+info.Hint) + "\n")
	}
	return b.String()
}

func renderErrorPlain(info ErrorInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Error: %s\n", info.Title)
	fmt.Fprintf(&b, "  %s\n", info.Message)
	if info.Hint != "" {
		fmt.Fprintf(&b, "  Hint: %s\n", info.Hint)
	}
	return b.String()
}

// DryRunWarning is a single behavioral warning displayed under a planned update.
type DryRunWarning struct {
	Label       string // e.g., CVE-2023-43804 or CWE-444
	Summary     string
	RolloutHint string
	Reference   string
}

// DryRunEntry represents a single planned or skipped package row in a dry-run plan.
type DryRunEntry struct {
	Class            string
	Type             string
	Name             string
	PkgPath          string
	InstalledVersion string
	TargetVersion    string
	Status           string // "planned" or "skipped"
	AdvisoryCount    int
	Warnings         []DryRunWarning
}

// DryRunPlanView is the view model rendered by RenderDryRunPlan.
type DryRunPlanView struct {
	Image    string
	Platform string
	Entries  []DryRunEntry
}

// IsStdoutTerminal reports whether stdout is an interactive terminal (not piped/redirected).
func IsStdoutTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd())) //nolint:gosec // G115: fd always fits in int
}

// RenderDryRunPlan renders a human-friendly dry-run patch plan with colors on TTY
// and clean plain text otherwise.
func RenderDryRunPlan(plan DryRunPlanView) string {
	styled := isTerminal()
	var b strings.Builder

	header := fmt.Sprintf("Dry-Run Patch Plan (%s)", plan.Platform)
	if styled {
		b.WriteString(titleStyle.Render("📦 "+header) + "\n")
		if plan.Image != "" {
			b.WriteString("   " + dimStyle.Render("Image: ") + boldStyle.Render(plan.Image) + "\n")
		}
	} else {
		fmt.Fprintf(&b, "%s\n", header)
		if plan.Image != "" {
			fmt.Fprintf(&b, "  Image: %s\n", plan.Image)
		}
	}

	var planned, skipped []DryRunEntry
	for i := range plan.Entries {
		if plan.Entries[i].Status == "planned" {
			planned = append(planned, plan.Entries[i])
		} else {
			skipped = append(skipped, plan.Entries[i])
		}
	}

	if len(planned) > 0 {
		b.WriteString("\n")
		sec := fmt.Sprintf("Planned (%d):", len(planned))
		if styled {
			b.WriteString("   " + boldStyle.Render(sec) + "\n")
		} else {
			fmt.Fprintf(&b, "  %s\n", sec)
		}
		for i := range planned {
			e := &planned[i]
			meta := formatEntryMeta(e.Type, e.AdvisoryCount, e.PkgPath)
			if styled {
				b.WriteString("   " + successStyle.Render("✓") + " " + boldStyle.Render(e.Name) + " " +
					e.InstalledVersion + " → " + successStyle.Render(e.TargetVersion) + "  " +
					dimStyle.Render(meta) + "\n")
			} else {
				fmt.Fprintf(&b, "  + %s %s -> %s  %s\n", e.Name, e.InstalledVersion, e.TargetVersion, meta)
			}
			for _, w := range e.Warnings {
				renderDryRunWarning(&b, w, styled)
			}
		}
	}

	if len(skipped) > 0 {
		b.WriteString("\n")
		sec := fmt.Sprintf("Skipped (%d):", len(skipped))
		if styled {
			b.WriteString("   " + dimStyle.Render(sec) + "\n")
		} else {
			fmt.Fprintf(&b, "  %s\n", sec)
		}
		for i := range skipped {
			e := &skipped[i]
			meta := formatEntryMeta(e.Type, e.AdvisoryCount, e.PkgPath)
			if styled {
				b.WriteString("   " + dimStyle.Render("○ "+e.Name+" "+e.InstalledVersion+"  "+meta) + "\n")
			} else {
				fmt.Fprintf(&b, "  - %s %s  %s\n", e.Name, e.InstalledVersion, meta)
			}
		}
	}

	if len(planned) == 0 && len(skipped) == 0 {
		if styled {
			b.WriteString("   " + dimStyle.Render("No updates found.") + "\n")
		} else {
			b.WriteString("  No updates found.\n")
		}
	}
	return b.String()
}

// RenderBehaviorWarningsBlock renders a compact warning block on stderr during
// normal `copa patch` runs whenever planned library updates carry behavioral notes.
func RenderBehaviorWarningsBlock(entries []DryRunEntry) string {
	var withWarnings []DryRunEntry
	for i := range entries {
		if entries[i].Status == "planned" && len(entries[i].Warnings) > 0 {
			withWarnings = append(withWarnings, entries[i])
		}
	}
	if len(withWarnings) == 0 {
		return ""
	}
	styled := isTerminal()
	var b strings.Builder
	if styled {
		b.WriteString(warningStyle.Render("⚠ Behavior Notes") + "\n")
	} else {
		b.WriteString("Behavior Notes:\n")
	}
	for i := range withWarnings {
		e := &withWarnings[i]
		if styled {
			b.WriteString("   " + boldStyle.Render(e.Name) + " " + dimStyle.Render(e.InstalledVersion+" → "+e.TargetVersion) + "\n")
		} else {
			fmt.Fprintf(&b, "  %s %s -> %s\n", e.Name, e.InstalledVersion, e.TargetVersion)
		}
		for _, w := range e.Warnings {
			renderDryRunWarning(&b, w, styled)
		}
	}
	return b.String()
}

func renderDryRunWarning(b *strings.Builder, w DryRunWarning, styled bool) {
	prefix := ""
	if w.Label != "" {
		prefix = "[" + w.Label + "] "
	}
	if styled {
		b.WriteString("     " + warningStyle.Render("⚠ "+prefix+w.Summary) + "\n")
		if w.RolloutHint != "" {
			b.WriteString("       " + dimStyle.Render("→ "+w.RolloutHint) + "\n")
		}
		if w.Reference != "" {
			b.WriteString("       " + dimStyle.Render(w.Reference) + "\n")
		}
	} else {
		fmt.Fprintf(b, "    ! %s%s\n", prefix, w.Summary)
		if w.RolloutHint != "" {
			fmt.Fprintf(b, "      Watch: %s\n", w.RolloutHint)
		}
		if w.Reference != "" {
			fmt.Fprintf(b, "      Ref: %s\n", w.Reference)
		}
	}
}

func formatEntryMeta(pkgType string, advCount int, pkgPath string) string {
	var parts []string
	if pkgType != "" {
		parts = append(parts, pkgType)
	}
	if advCount == 1 {
		parts = append(parts, "1 advisory")
	} else if advCount > 1 {
		parts = append(parts, fmt.Sprintf("%d advisories", advCount))
	}
	if pkgPath != "" {
		parts = append(parts, pkgPath)
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// isTerminal checks if stdout is a terminal.
func isTerminal() bool {
	// We print UI output to both stdout and stderr depending on call site.
	// Prefer enabling styles when either stream is a TTY to avoid losing colors
	// when e.g. stdout is redirected but stderr is still interactive.
	return term.IsTerminal(int(os.Stdout.Fd())) || term.IsTerminal(int(os.Stderr.Fd())) //nolint:gosec // G115: fd always fits in int
}

// FormatEmulationPrefix formats a platform prefix showing host→target when using QEMU emulation.
// Returns "arm64" for native builds, or "amd64 → arm64" (unicode) / "amd64 -> arm64" (ASCII) for emulated builds.
func FormatEmulationPrefix(hostArch, targetArch, targetVariant string) string {
	prefix := targetArch
	if targetVariant != "" {
		prefix += "/" + targetVariant
	}

	// Check if this is a native or compatible execution (no QEMU needed)
	if !requiresEmulation(hostArch, targetArch) {
		return prefix
	}

	// Cross-architecture with QEMU: show host → target
	if isTerminal() {
		return fmt.Sprintf("%s → %s", hostArch, prefix)
	}
	return fmt.Sprintf("%s -> %s", hostArch, prefix)
}

// requiresEmulation checks if running targetArch on hostArch requires QEMU emulation.
// Some architectures can run natively without emulation (e.g., 386 on amd64).
func requiresEmulation(hostArch, targetArch string) bool {
	if hostArch == targetArch {
		return false
	}

	// Define which architectures can run which targets natively (without QEMU)
	// Map: host -> list of compatible targets
	nativeCompat := map[string][]string{
		// amd64 can run 386 natively (32-bit compatibility mode)
		"amd64": {"386"},
		// arm64 can run 32-bit arm natively (with kernel support for AArch32)
		"arm64": {"arm"},
	}

	if compatTargets, ok := nativeCompat[hostArch]; ok {
		for _, compat := range compatTargets {
			if targetArch == compat {
				return false
			}
		}
	}

	return true
}

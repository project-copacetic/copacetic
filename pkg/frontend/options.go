package frontend

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/frontend/dockerui"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/util/bklog"
	"github.com/opencontainers/go-digest"
	"github.com/pkg/errors"

	copachisel "github.com/project-copacetic/copacetic/pkg/chisel"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const (
	trueStr = "true"
)

// ParseOptions parses the frontend options from the build context.
func ParseOptions(ctx context.Context, client gwclient.Client) (*types.Options, error) {
	// Wrap the client with dockerui for better Docker CLI compatibility
	// This provides automatic dockerignore handling and named context support
	c, err := dockerui.NewClient(client)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create dockerui client")
	}

	opts := c.BuildOpts()

	// LibraryPatchLevel stays empty unless library-patch-level is passed, like the CLI: Trivy reports
	// then use "patch", and plugin reports keep their own fixed versions.
	options := &types.Options{
		Scanner:  "trivy", // default scanner
		PkgTypes: "os",    // default to OS packages only
	}

	// Helper function to get option value, checking both direct and build-arg prefixed keys
	getOpt := func(key string) (string, bool) {
		// First try direct key (buildctl style)
		if v, ok := opts.Opts[key]; ok {
			return v, true
		}
		// Then try build-arg prefixed key (docker buildx style)
		if v, ok := opts.Opts["build-arg:"+key]; ok {
			return v, true
		}
		return "", false
	}

	// Parse base image
	if v, ok := getOpt(keyImage); ok {
		options.Image = v
	} else {
		return nil, errors.New("base image reference required via --opt image=<ref>")
	}

	// Parse scanner type
	if v, ok := getOpt(keyScanner); ok {
		options.Scanner = v
	}

	// Parse ignore errors flag
	if v, ok := getOpt(keyIgnoreErrors); ok {
		options.IgnoreError = v == trueStr || v == "1"
	}

	// Parse platforms (as string slice for multiarch support)
	if v, ok := getOpt(keyPlatform); ok {
		// Split comma-separated platforms
		options.Platforms = strings.Split(v, ",")
		bklog.G(ctx).WithField("component", "copa-frontend").WithField("platforms", options.Platforms).Debug("Parsed platforms")
	}

	// Parse vulnerability report
	if reportPath, ok := getOpt(keyReport); ok {
		bklog.G(ctx).WithField("component", "copa-frontend").WithField("reportPath", reportPath).Info("Vulnerability report provided, using report mode")

		// Extract the report from the BuildKit context
		extractedPath, err := extractReportFromContext(ctx, client, reportPath)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to extract report from context")
		}
		options.Report = extractedPath
	} else {
		// update all
		bklog.G(ctx).WithField("component", "copa-frontend").Info("No vulnerability report provided, using update-all mode")
	}

	// Parse Chisel release override. Named releases are passed through directly.
	// A path is extracted from the dedicated BuildKit local context named
	// "chisel-release" so frontend users can use the same local-directory form
	// as the CLI. Git URLs are intentionally rejected because accepting one from
	// an untrusted frontend caller would let it make the BuildKit worker access
	// an arbitrary network location.
	if value, ok := getOpt(keyChiselRelease); ok {
		if strings.Contains(value, "://") {
			return nil, errors.New(
				"Chisel release Git URLs are not supported by the BuildKit frontend; " +
					"use a named release such as ubuntu-24.04 or provide a release directory through the dedicated \"chisel-release\" build context",
			)
		}
		if isNamedChiselRelease(value) {
			release, parseErr := copachisel.ParseRelease(value)
			if parseErr != nil {
				return nil, errors.Wrap(parseErr, "invalid Chisel release override")
			}
			options.ChiselRelease = release.String()
		} else {
			extractedPath, extractErr := extractChiselReleaseFromContext(ctx, client, value)
			if extractErr != nil {
				return nil, errors.Wrap(extractErr, "failed to extract local Chisel release from context")
			}
			options.ChiselRelease = extractedPath
		}
	}

	// Parse package types (experimental). An empty value, such as from an unset
	// CI variable, means the default.
	if v, ok := getOpt(keyPkgTypes); ok && v != "" {
		options.PkgTypes = v
		bklog.G(ctx).WithField("component", "copa-frontend").WithField("pkgTypes", v).Debug("Package types specified")
	}

	// Parse library patch level (experimental)
	if v, ok := getOpt(keyLibraryPatchLevel); ok {
		options.LibraryPatchLevel = v
		bklog.G(ctx).WithField("component", "copa-frontend").WithField("libraryPatchLevel", v).Debug("Library patch level specified")

		if err := validateLibraryPatchLevel(options.LibraryPatchLevel, options.PkgTypes); err != nil {
			return nil, errors.Wrap(err, "invalid library patch level configuration")
		}
	}

	// Parse toolchain patch level (experimental)
	if v, ok := getOpt(keyToolchainPatchLevel); ok {
		options.ToolchainPatchLevel = v
		bklog.G(ctx).WithField("component", "copa-frontend").WithField("toolchainPatchLevel", v).Debug("Toolchain patch level specified")

		if err := validateToolchainPatchLevel(options.ToolchainPatchLevel, options.PkgTypes); err != nil {
			return nil, errors.Wrap(err, "invalid toolchain patch level configuration")
		}
	}

	// Validate that library package types require a report
	pkgTypesList, err := parsePkgTypes(options.PkgTypes)
	if err != nil {
		return nil, errors.Wrap(err, "invalid package types")
	}

	reportProvided := options.Report != ""
	if err := validateLibraryPkgTypesRequireReport(pkgTypesList, reportProvided); err != nil {
		return nil, errors.Wrap(err, "library package types validation failed")
	}

	var ignored []string
	for _, key := range []string{keyPatchedTag, keySuffix, keyOutput, keyFormat} {
		if v, _ := getOpt(key); v != "" {
			ignored = append(ignored, key)
		}
	}
	warnIgnoredOptions(ctx, client, ignored)

	return options, nil
}

// warnIgnoredOptions tells the user about options that only the CLI supports. A
// frontend returns an image to BuildKit, which names it, and cannot write files
// next to it.
func warnIgnoredOptions(ctx context.Context, client gwclient.Client, keys []string) {
	if len(keys) == 0 {
		return
	}
	message := fmt.Sprintf("Copa ignores these options in a BuildKit frontend build: %s. "+
		"Name the image with the build's --output, and use the Copa CLI to write a VEX document.", strings.Join(keys, ", "))
	warnUser(ctx, client, "check options", message)
}

// warnUser shows a warning in the output of the build. The log stays in the builder,
// and a warning reaches the user only through a build step, so it runs one that does
// nothing else.
func warnUser(ctx context.Context, client gwclient.Client, stepName, message string) {
	bklog.G(ctx).WithField("component", "copa-frontend").Warn(message)

	step, err := llb.Scratch().File(llb.Mkfile("/warning", 0o644, []byte(message)), llb.WithCustomName("[copa] "+stepName)).Marshal(ctx)
	if err == nil {
		_, err = client.Solve(ctx, gwclient.SolveRequest{Definition: step.ToPB(), Evaluate: true})
	}
	var vertex digest.Digest
	if err == nil {
		vertex, err = step.Head()
	}
	if err == nil {
		err = client.Warn(ctx, vertex, message, gwclient.WarnOpts{Level: 1})
	}
	if err != nil {
		bklog.G(ctx).WithError(err).WithField("component", "copa-frontend").Debug("Could not show a build warning")
	}
}

// isNamedChiselRelease reports whether value uses the exact standard release
// name form accepted by Chisel. Other values identify paths in the dedicated
// BuildKit context, even when their directory name starts with "ubuntu-".
func isNamedChiselRelease(value string) bool {
	const prefix = "ubuntu-"
	if len(value) != len(prefix)+5 || !strings.HasPrefix(value, prefix) {
		return false
	}

	version := value[len(prefix):]
	return isASCIIDigit(version[0]) &&
		isASCIIDigit(version[1]) &&
		version[2] == '.' &&
		isASCIIDigit(version[3]) &&
		isASCIIDigit(version[4])
}

func isASCIIDigit(value byte) bool {
	return value >= '0' && value <= '9'
}

// validateLibraryPatchLevel validates the library patch level flag and its usage.
func validateLibraryPatchLevel(libraryPatchLevel, pkgTypes string) error {
	// Valid library patch levels
	validLevels := map[string]bool{
		utils.PatchTypePatch: true,
		utils.PatchTypeMinor: true,
		utils.PatchTypeMajor: true,
	}

	// Check if the provided level is valid
	if !validLevels[libraryPatchLevel] {
		return fmt.Errorf("invalid library patch level '%s': must be one of 'patch', 'minor', or 'major'", libraryPatchLevel)
	}

	// If library patch level is specified and not the default, ensure library is in pkg-types
	if libraryPatchLevel != utils.PatchTypePatch && !strings.Contains(pkgTypes, utils.PkgTypeLibrary) {
		return fmt.Errorf("library-patch-level can only be used when 'library' is included in pkg-types")
	}

	return nil
}

// validateToolchainPatchLevel validates the toolchain patch level option. Only the Go library manager reads
// it, so without library in pkg-types it would silently do nothing.
func validateToolchainPatchLevel(toolchainPatchLevel, pkgTypes string) error {
	switch toolchainPatchLevel {
	case utils.PatchTypePatch, utils.PatchTypeMinor, utils.PatchTypeMajor:
	default:
		return fmt.Errorf("invalid toolchain patch level '%s': must be one of 'patch', 'minor', or 'major'", toolchainPatchLevel)
	}

	if !strings.Contains(pkgTypes, utils.PkgTypeLibrary) {
		return fmt.Errorf("toolchain-patch-level can only be used when 'library' is included in pkg-types")
	}

	return nil
}

// parsePkgTypes parses a comma-separated string of package types and validates them.
func parsePkgTypes(pkgTypesStr string) ([]string, error) {
	if pkgTypesStr == "" {
		return []string{utils.PkgTypeOS}, nil // default to OS
	}

	types := strings.Split(pkgTypesStr, ",")
	validTypes := []string{}

	for _, t := range types {
		t = strings.TrimSpace(t)
		if t == utils.PkgTypeOS || t == utils.PkgTypeLibrary {
			validTypes = append(validTypes, t)
		} else {
			return nil, fmt.Errorf("invalid package type '%s'. Valid types are: %s, %s", t, utils.PkgTypeOS, utils.PkgTypeLibrary)
		}
	}

	if len(validTypes) == 0 {
		return []string{utils.PkgTypeOS}, nil // default to OS
	}

	return validTypes, nil
}

// validateLibraryPkgTypesRequireReport validates that library package types require a scanner report.
func validateLibraryPkgTypesRequireReport(pkgTypes []string, reportProvided bool) error {
	if shouldIncludeLibraryUpdates(pkgTypes) && !reportProvided {
		return fmt.Errorf("library package types require a scanner report file to be provided")
	}
	return nil
}

// shouldIncludeLibraryUpdates returns true if library updates should be included based on package types.
func shouldIncludeLibraryUpdates(pkgTypes []string) bool {
	return slices.Contains(pkgTypes, utils.PkgTypeLibrary)
}

package types

import (
	"time"

	"github.com/moby/buildkit/util/progress/progressui"

	"github.com/project-copacetic/copacetic/pkg/gitauth"
	"github.com/project-copacetic/copacetic/pkg/ocilayout"
)

// Options contains common copacetic options.
type Options struct {
	// Core single image patch configuration
	Image         string
	Report        string
	PatchedTag    string
	Suffix        string
	ChiselRelease string

	// Bulk image patch configuration
	ConfigFile string

	// Working environment
	WorkingFolder string
	Timeout       time.Duration

	// Scanner and output
	Scanner     string
	IgnoreError bool

	// Output configuration
	Format   string
	Output   string
	Progress progressui.DisplayMode

	// Buildkit connection options
	BkAddr       string
	BkCACertPath string
	BkCertPath   string
	BkKeyPath    string

	// Platform and push
	Push             bool
	Platforms        []string
	Loader           string
	InputOCILayout   string
	OCIDir           string
	Compression      string
	ForceCompression bool
	OCISource        *ocilayout.Source

	// Package types and library patch level
	PkgTypes          string
	LibraryPatchLevel string // empty when --library-patch-level isn't set

	// Toolchain patch level (e.g., Go stdlib upgrade)
	ToolchainPatchLevel string
	GoVCSURL            string
	GitAuthSpecs        []string
	GitAuth             *gitauth.Store
	GoPrivate           string
	GoProxy             string
	GoNoProxy           string
	GoNoSumDB           string
	GoNetrcFile         string
	GoModConfig         *gitauth.GoModConfig

	// Generate specific
	OutputContext string

	// EOL configuration
	EOLAPIBaseURL string
	ExitOnEOL     bool

	// Chart patching
	ChartName     string
	ChartVersion  string
	ChartRepo     string
	ChartRegistry string
}

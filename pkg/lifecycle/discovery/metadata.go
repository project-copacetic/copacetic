package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	purl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

const (
	pythonRuntime     = "python"
	nodeRuntime       = "nodejs"
	dotnetRuntimeName = "dotnet"
	venvFile          = "pyvenv.cfg"
	rpmSQLiteName     = "rpmdb.sqlite"

	maxRetainedBytes = 128 << 20
	maxMetadataPath  = 4096
	maxMetadataField = 512
	maxMetadataFile  = 4 << 20
	maxPackageDB     = 64 << 20
	maxRPMDB         = 128 << 20
	maxRuntimeBinary = 256 << 20
)

var errMetadataLimit = errors.New("metadata limit exceeded")

// Keep only evidence, not readers: the walk closes each file before opening
// the next. dpkg's file lists and installed status can arrive in either order.
type metadata struct {
	nodeLaunchers []string
	components    []Component
	owned         map[string]string
	installedDeb  map[string]bool
	debFiles      map[string][]string
	frameworks    map[string]int
	directPython  map[string]bool
	retained      int
}

func (m *metadata) inspect(ctx context.Context, name string, r io.ReaderAt, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !metadataPath(name) || size < 0 {
		return errors.New("invalid metadata path or size")
	}
	if m.owned == nil {
		m.owned = make(map[string]string)
		m.installedDeb = make(map[string]bool)
		m.debFiles = make(map[string][]string)
		m.frameworks = make(map[string]int)
		m.directPython = make(map[string]bool)
	}
	dir, base := path.Split(name)
	reader := io.NewSectionReader(r, 0, size)
	switch {
	case name == "/var/lib/chisel/manifest.wall":
		if size > maxPackageDB {
			return errMetadataLimit
		}
		return m.chisel(ctx, name, reader)
	case dir == dpkgInfo || dir == dpkgStatusDir || name == dpkgStatus:
		return m.dpkg(ctx, name, reader)
	case name == "/lib/apk/db/installed" || name == "/usr/lib/apk/db/installed":
		return m.apk(ctx, name, reader)
	case name == "/var/lib/rpmmanifest/container-manifest-2":
		return m.rpmManifest(ctx, name, reader)
	case (dir == "/var/lib/rpm/" || dir == "/usr/lib/sysimage/rpm/" || dir == "/usr/share/rpm/") &&
		(base == "Packages" || base == "Packages.db" || base == rpmSQLiteName):
		return m.rpm(ctx, name, reader)
	case strings.HasSuffix(name, ".dist-info/direct_url.json"):
		// PEP 610 indicates a direct (possibly private) source. Never retain
		// the URL or assume the same name/version identifies a PyPI release.
		if err := m.reserve(64 + len(name)); err != nil {
			return err
		}
		m.directPython[dir+"METADATA"] = true
		return nil
	case base == venvFile || isPythonDistribution(name):
		return m.pythonMetadata(ctx, name, reader)
	case base == "package.json" && installedNPM.MatchString(name):
		return m.npm(ctx, name, reader)
	}
	if strings.Contains(dir, "/shared/") {
		return m.sharedFramework(name)
	}
	return nil
}

// Charge both bytes and per-entry overhead, including repeated directories
// expanded from compact APK/RPM records. Limit individual files separately.
func (m *metadata) reserve(n int) error {
	if n < 0 || n > maxRetainedBytes-m.retained {
		return errMetadataLimit
	}
	m.retained += n
	return nil
}

func componentCost(c *Component) int {
	return 256 + len(c.Name) + len(c.Version) + len(c.Ecosystem) + len(c.PURL) + len(c.Evidence)
}

func (m *metadata) add(c *Component) error {
	if len(m.components) >= 100_000 {
		return errMetadataLimit
	}
	if err := m.reserve(componentCost(c) + len(c.Paths[0])); err != nil {
		return err
	}
	m.components = append(m.components, *c)
	return nil
}

func (m *metadata) library(file, ecosystem, name, version string, private bool) error {
	ns, pkg, scoped := strings.Cut(name, "/")
	if !scoped {
		ns, pkg = "", name
	}
	return m.add(&Component{
		Type: lifecycle.Library, Ecosystem: ecosystem, Name: name, Version: version,
		PURL: purl.NewPackageURL(ecosystem, ns, pkg, version, nil, "").ToString(), Private: private,
		Paths: []string{file}, Evidence: path.Base(file),
	})
}

func (m *metadata) finish(inv *Inventory) {
	for pkg, files := range m.debFiles {
		if m.installedDeb[pkg] {
			name, _, _ := strings.Cut(pkg, ":")
			for _, file := range files {
				m.owned[file] = name
			}
		}
	}
	inv.Components = append(inv.Components, m.components...)
	observed := make(map[string]bool)
	for i := range inv.Components {
		c := &inv.Components[i]
		if c.Type == lifecycle.OSPackage {
			c.Owner = lifecycle.DistributionOwner
			continue
		}
		for _, file := range c.Paths {
			if c.Ecosystem == purl.TypePyPi && m.directPython[file] {
				c.Private = true
			}
			if pkg, ok := m.owned[file]; ok {
				c.Owner = lifecycle.DistributionOwner
				if c.Type == lifecycle.Runtime && (c.Name == pythonRuntime || c.Name == nodeRuntime) {
					observed[pkg] = true
				}
			}
		}
	}
	// An installed package can supply the runtime version when the binary
	// doesn't. Don't duplicate an observed interpreter or conflate local copies.
	nodes := make(map[string]int)
	for i := range m.components {
		c := &m.components[i]
		if c.Type != lifecycle.OSPackage || observed[c.Name] {
			continue
		}
		if rt, ok := packageRuntime(c); ok {
			if rt.Name == nodeRuntime {
				nodes[c.Name] = len(inv.Components)
			}
			inv.Components = append(inv.Components, rt)
		}
	}
	// libnode's ABI number is not the release. Require exact ownership.
	for _, file := range m.nodeLaunchers {
		pkg := m.owned[file]
		if i, ok := nodes[pkg]; ok {
			c := &inv.Components[i]
			c.Paths = append(c.Paths, file)
		} else if !observed[pkg] && len(inv.Gaps) < 100 {
			inv.Gaps = append(inv.Gaps, file+": Node.js version unavailable")
		}
	}
}

func metadataPath(s string) bool {
	return len(s) <= maxMetadataPath && path.IsAbs(s) && path.Clean(s) == s && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func metadataBytes(ctx context.Context, r *io.SectionReader, limit int64) ([]byte, error) {
	if r.Size() > limit {
		return nil, errMetadataLimit
	}
	data := make([]byte, r.Size())
	for buf := data; len(buf) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := io.ReadFull(r, buf[:min(len(buf), 1<<20)])
		if err != nil {
			return nil, fmt.Errorf("read metadata: %w", err)
		}
		buf = buf[n:]
	}
	return data, ctx.Err()
}

var sharedVersion = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// Only recognize installed shared framework markers, not paths in SDK packs
// or framework references in an application's manifests.
func (m *metadata) sharedFramework(name string) error {
	dir := path.Dir(name)
	framework := path.Base(path.Dir(dir))
	if path.Base(path.Dir(path.Dir(dir))) != "shared" {
		return nil
	}
	core := framework == "Microsoft.NETCore.App"
	if !core && framework != "Microsoft.AspNetCore.App" && framework != "Microsoft.WindowsDesktop.App" {
		return nil
	}
	base := path.Base(name)
	coreBinary := core && (base == "System.Private.CoreLib.dll" || base == "libcoreclr.so" || base == "coreclr.dll")
	if !coreBinary && base != ".version" && base != framework+".deps.json" && base != framework+".runtimeconfig.json" {
		return nil
	}
	version := path.Base(dir)
	if len(version) > maxMetadataField || !sharedVersion.MatchString(version) || !semver.IsValid("v"+version) {
		return errors.New("invalid shared framework version")
	}
	if index, ok := m.frameworks[dir]; ok {
		if err := m.reserve(16 + len(name)); err != nil {
			return err
		}
		c := &m.components[index]
		c.Paths = append(c.Paths, name)
		return nil
	}
	if err := m.add(&Component{Type: lifecycle.Runtime, Name: dotnetRuntimeName, Version: version, Paths: []string{name}, Evidence: "shared " + framework}); err != nil {
		return err
	}
	m.frameworks[dir] = len(m.components) - 1
	return nil
}

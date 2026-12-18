package discovery

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	pep440 "github.com/aquasecurity/go-pep440-version"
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

	maxComponents    = 100_000
	maxRetainedBytes = 128 << 20
	maxMetadataPath  = 4096
	maxMetadataField = 512
	maxMetadataFile  = 4 << 20
	maxPackageDB     = 64 << 20
	maxRPMDB         = 128 << 20
	maxRuntimeBinary = 256 << 20
)

var (
	errMetadataLimit = errors.New("metadata limit exceeded")
	rpmDatabase      = regexp.MustCompile(`^/(?:var/lib|usr/lib/sysimage|usr/share)/rpm/(?:Packages(?:\.db)?|rpmdb\.sqlite)$`)
	sharedDir        = regexp.MustCompile(`/shared/(Microsoft\.(?:NETCore|AspNetCore|WindowsDesktop)\.App)/([^/]+)/$`)
)

func (m *metadata) inspect(ctx context.Context, name string, r io.ReaderAt, size int64) error {
	if m.owned == nil {
		m.owned = make(map[string]string)
		m.installedDeb = make(map[string]bool)
		m.debFiles = make(map[string][]string)
		m.frameworks = make(map[string]int)
		m.directPython = make(map[string]bool)
		m.binaries = make(map[[sha256.Size]byte][]Component)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !metadataPath(name) || size < 0 {
		return errors.New("invalid metadata path or size")
	}
	dir, base := path.Split(name)
	reader := io.NewSectionReader(r, 0, size)
	switch {
	case name == "/var/lib/chisel/manifest.wall":
		if size > maxPackageDB {
			return errMetadataLimit
		}
		return m.chisel(ctx, name, reader)
	case dir == dpkgInfo, dir == dpkgStatusDir, name == dpkgStatus:
		return m.dpkg(ctx, name, reader)
	case name == "/lib/apk/db/installed", name == "/usr/lib/apk/db/installed":
		return m.apk(ctx, name, reader)
	case name == "/var/lib/rpmmanifest/container-manifest-2":
		return m.rpmManifest(ctx, name, reader)
	case rpmDatabase.MatchString(name):
		return m.rpm(ctx, name, reader)
	case installedNPM.MatchString(name):
		return m.npm(ctx, name, reader)
	case base == venvFile, pythonDistribution.MatchString(name):
		return m.pythonMetadata(ctx, name, reader)
	case strings.HasSuffix(name, ".dist-info/direct_url.json"):
		// PEP 610: retain only the corresponding installation, never its URL.
		if err := m.reserve(64 + len(name)); err != nil {
			return err
		}
		m.directPython[dir+"METADATA"] = true
	case strings.Contains(dir, "/shared/"):
		return m.sharedFramework(name, dir, base)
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

func (m *metadata) keepPath(paths *[]string, name string, overhead int) error {
	if err := m.reserve(overhead + len(name)); err != nil {
		return err
	}
	*paths = append(*paths, name)
	return nil
}

func componentCost(c *Component) int {
	return 256 + len(c.Name) + len(c.Version) + len(c.Ecosystem) + len(c.PURL) + len(c.Evidence)
}

func (m *metadata) add(c *Component) error {
	file := c.Paths[0]
	// Only the installation, not the cached digest, can supply a missing version.
	if c.Type == lifecycle.Runtime && c.Version == "" {
		switch c.Name {
		case nodeRuntime:
			return m.keepPath(&m.nodeLaunchers, file, 64)
		case pythonRuntime:
			match := pythonInterpreter.FindStringSubmatch(path.Base(file))
			if match == nil {
				return errors.New("missing Python interpreter version")
			}
			c.Version = match[1]
		}
	}
	if len(m.Components) >= maxComponents || m.reserve(componentCost(c)+len(file)) != nil {
		return errMetadataLimit
	}
	m.Components = append(m.Components, *c)
	return nil
}

func (m *metadata) library(file, ecosystem, name, version string, private bool) error {
	ns, pkg := path.Split(name)
	return m.add(&Component{
		Type: lifecycle.Library, Ecosystem: ecosystem, Name: name, Version: version,
		PURL: purl.NewPackageURL(ecosystem, strings.TrimSuffix(ns, "/"), pkg, version, nil, "").String(), Private: private,
		Paths: []string{file}, Evidence: path.Base(file),
	})
}

// File lists, installation records and binaries can arrive in any order.
func (m *metadata) result() Inventory {
	for pkg := range m.installedDeb {
		name, _, _ := strings.Cut(pkg, ":")
		for _, file := range m.debFiles[pkg] {
			m.owned[file] = name
		}
	}
	observed := make(map[string]bool)
	for i := range m.Components {
		c := &m.Components[i]
		for _, file := range c.Paths {
			c.Private = c.Private || c.Ecosystem == purl.TypePyPi && m.directPython[file]
			pkg, owned := m.owned[file]
			if !owned {
				continue
			}
			c.Owner = lifecycle.DistributionOwner
			if c.Type == lifecycle.Runtime && (c.Name == pythonRuntime || c.Name == nodeRuntime) {
				observed[pkg] = true
			}
		}
	}
	m.runtimes(observed)
	m.Components = combineRuntimeManifests(m.Components)
	// Only report unknowns after ownership is complete and parse gaps have priority.
	slices.Sort(m.unidentified)
	for _, name := range m.unidentified {
		if _, owned := m.owned[name]; !owned {
			m.gap(name, errors.New("unidentified executable"))
		}
	}
	return m.Inventory
}

func (m *metadata) runtimes(observed map[string]bool) {
	// Use package versions only for interpreters not already identified.
	nodes := make(map[string]int)
	for i := range m.Components {
		c := &m.Components[i]
		if c.Type != lifecycle.OSPackage {
			continue
		}
		rt, ok := packageRuntime(c)
		if !ok || observed[c.Name] {
			continue
		}
		if rt.Name == nodeRuntime {
			nodes[c.Name] = len(m.Components)
		}
		m.Components = append(m.Components, rt)
	}
	// libnode's ABI number isn't a release. Require exact ownership.
	for _, file := range m.nodeLaunchers {
		pkg := m.owned[file]
		if i, ok := nodes[pkg]; ok {
			c := &m.Components[i]
			c.Paths = append(c.Paths, file)
		} else if !observed[pkg] && len(m.Gaps) < 100 {
			m.Gaps = append(m.Gaps, file+": Node.js version unavailable")
		}
	}
}

func metadataPath(s string) bool {
	return len(s) <= maxMetadataPath && path.IsAbs(s) && path.Clean(s) == s && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

// x/mod/semver also accepts v1 and v1.2, not full releases here.
func fullVersion(v string) bool {
	return len(v) <= maxMetadataField && strings.Count(v, ".") >= 2 && semver.IsValid("v"+v)
}

// Require an installed framework marker, not a reference or SDK pack.
func (m *metadata) sharedFramework(name, dir, base string) error {
	match := sharedDir.FindStringSubmatch(dir)
	if match == nil {
		return nil
	}
	framework, version := match[1], match[2]
	core := framework == "Microsoft.NETCore.App" && (base == "System.Private.CoreLib.dll" || base == "libcoreclr.so" || base == "coreclr.dll")
	if !core && base != ".version" && base != framework+dotnetDeps && base != framework+dotnetConfig {
		return nil
	}
	if !fullVersion(version) {
		return errors.New("invalid shared framework version")
	}
	if i, ok := m.frameworks[dir]; ok {
		return m.keepPath(&m.Components[i].Paths, name, 16)
	}
	err := m.add(&Component{Type: lifecycle.Runtime, Name: dotnetRuntimeName, Version: version, Paths: []string{name}, Evidence: "shared " + framework})
	if err == nil {
		m.frameworks[dir] = len(m.Components) - 1
	}
	return err
}

var (
	installedNPM = regexp.MustCompile(`(?:/node_modules|^/usr/share/nodejs)/(?:@[^/]+/)?[^/]+/package\.json$`)
	npmName      = regexp.MustCompile(`^(?:@[a-z0-9_-][a-z0-9._~-]*/)?[a-z0-9_-][a-z0-9._~-]*$`)
)

func (m *metadata) npm(ctx context.Context, file string, r *io.SectionReader) error {
	data, err := metadataBytes(ctx, r, maxMetadataFile)
	if err != nil {
		return err
	}
	var pkg struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		Private       bool   `json:"private"`
		Resolved      string `json:"_resolved"`
		PublishConfig struct {
			Registry string `json:"registry"`
			Access   string `json:"access"`
		} `json:"publishConfig"`
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &pkg) != nil ||
		len(pkg.Name) > 214 || !npmName.MatchString(strings.ToLower(pkg.Name)) || !fullVersion(pkg.Version) {
		return errors.New("invalid installed npm package.json")
	}
	registry := strings.TrimSuffix(pkg.PublishConfig.Registry, "/")
	private := pkg.Private || pkg.PublishConfig.Access == "restricted" || (registry != "" && registry != "https://registry.npmjs.org")
	unofficial := pkg.Resolved != "" && !strings.HasPrefix(pkg.Resolved, "https://registry.npmjs.org/") && !strings.HasPrefix(pkg.Resolved, "https://registry.yarnpkg.com/")
	return m.library(file, purl.TypeNPM, strings.ToLower(pkg.Name), pkg.Version, private || unofficial)
}

const versionField = "version"

var (
	pythonDistribution = regexp.MustCompile(`\.(?:dist-info/METADATA|egg-info(?:/PKG-INFO)?|egg/EGG-INFO/PKG-INFO)$`)
	pythonInterpreter  = regexp.MustCompile(`^python([23]\.\d{1,3})[dmut]*$`)
	pythonVersion      = regexp.MustCompile(`^([23]\.\d{1,3}(?:\.\d{1,5})?)(?:\.(?:final|alpha|beta|candidate)\.\d+)?$`)
	pythonName         = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	pythonSeparators   = regexp.MustCompile(`[-_.]+`)
	errPythonMetadata  = errors.New("invalid Python distribution metadata")
)

func (m *metadata) pythonMetadata(ctx context.Context, file string, r *io.SectionReader) error {
	if r.Size() > maxMetadataFile {
		return errMetadataLimit
	}
	s := bufio.NewScanner(r)
	s.Buffer(nil, 256<<10)
	if path.Base(file) == venvFile {
		return m.venv(ctx, file, s)
	}
	var name, version string
	var private bool
	// The repeatable Classifier header is a privacy hint. Parse the unique
	// fields with the same bounded, single-stanza reader as dpkg.
	s.Split(func(data []byte, eof bool) (int, []byte, error) {
		n, line, err := bufio.ScanLines(data, eof)
		key, value, _ := bytes.Cut(line, []byte(":"))
		private = private || bytes.EqualFold(key, []byte("Classifier")) && bytes.HasPrefix(bytes.TrimSpace(value), []byte("Private ::"))
		return n, line, err
	})
	fields := map[string]*string{"name": &name, versionField: &version}
	if !s.Scan() || len(s.Bytes()) == 0 || stanza(ctx, s, fields, nil) != nil {
		return cmp.Or(ctx.Err(), errPythonMetadata)
	}
	v, err := pep440.Parse(version)
	if err != nil || version == "" || !pythonName.MatchString(name) {
		return errPythonMetadata
	}
	name = pythonSeparators.ReplaceAllString(strings.ToLower(name), "-")
	return m.library(file, purl.TypePyPi, name, version, private || v.Local() != "")
}

func (m *metadata) venv(ctx context.Context, file string, s *bufio.Scanner) error {
	var version string
	for ctx.Err() == nil && s.Scan() {
		key, value, _ := strings.Cut(s.Text(), "=")
		key = strings.TrimSpace(key)
		if key != versionField && key != "version_info" {
			continue // Never resolve home, executable, or command outside the image.
		}
		match := pythonVersion.FindStringSubmatch(strings.TrimSpace(value))
		if match == nil || version != "" && version != match[1] {
			return errors.New("invalid Python venv version")
		}
		version = strings.Clone(match[1])
	}
	if s.Err() != nil || version == "" || ctx.Err() != nil {
		return cmp.Or(ctx.Err(), errors.New("invalid pyvenv.cfg"))
	}
	return m.add(&Component{Type: lifecycle.Runtime, Name: pythonRuntime, Version: version, Paths: []string{file}, Evidence: venvFile})
}

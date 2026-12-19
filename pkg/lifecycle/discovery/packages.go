package discovery

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	purl "github.com/package-url/packageurl-go"

	"github.com/project-copacetic/copacetic/pkg/chisel"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

const (
	dpkgStatus    = "/var/lib/dpkg/status"
	dpkgStatusDir = dpkgStatus + ".d/"
	dpkgInfo      = "/var/lib/dpkg/info/"
)

var (
	osName           = regexp.MustCompile(`^[a-zA-Z0-9_+][a-zA-Z0-9_.+@-]*$`)
	osVersion        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+:_~^%-]*$`)
	runtimeVersion   = regexp.MustCompile(`^(?:\d+:)?((\d+\.\d+)(?:\.\d+)?)(?:$|[-+~_])`)
	runtimePackage   = regexp.MustCompile(`^(?:(python)(?:[23](?:\.\d+)?)?(?:-minimal)?|(nodejs)(?:\d+|-current|-lts)?)$`)
	debChecksum      = regexp.MustCompile(`^[a-fA-F0-9]{32}  `)
	errPackageRecord = errors.New("malformed package metadata")
)

func (m *metadata) osPackage(file, source, ecosystem, name, version string) error {
	// APK virtual packages such as .python-rundeps use one leading dot.
	base := name
	if ecosystem == purl.TypeApk {
		base = strings.TrimPrefix(name, ".")
	}
	if len(name) > maxMetadataField || len(version) > maxMetadataField || !osName.MatchString(base) || !osVersion.MatchString(version) {
		return errPackageRecord
	}
	return m.add(&Component{
		Type: lifecycle.OSPackage, Owner: lifecycle.DistributionOwner, Ecosystem: ecosystem,
		Name: name, Version: version, Paths: []string{file}, Evidence: source,
		PURL: purl.NewPackageURL(ecosystem, "", name, version, nil, "").String(),
	})
}

// A distribution can describe a single interpreter in multiple databases
// or split it across default, versioned and -minimal packages.
type runtimeInstall struct {
	Component
	specific bool
	observed *Component
}

func (r *runtimeInstall) addPackage(pkg *Component, version, series string) {
	// A versioned Python package describes the interpreter more precisely
	// than the distribution's python3 defaults package.
	specific := strings.TrimSuffix(pkg.Name, "-minimal") == pythonRuntime+series
	if r.Version == "" || specific && !r.specific {
		r.Version, r.specific = version, specific
		r.Evidence = pkg.Evidence + ": " + pkg.Name
	} else if specific == r.specific {
		r.Evidence = min(r.Evidence, pkg.Evidence+": "+pkg.Name)
		if version != r.Version {
			r.Version = series // Conflicting patch levels only establish the series.
		}
	}
	r.Paths = append(r.Paths, pkg.Paths...)
}

type runtimeOwner struct{ pkg, version string }

// Keep exact release evidence even if the package name alone is ambiguous.
func runtimePackages(components []Component) (map[string]*runtimeInstall, map[runtimeOwner]*runtimeInstall) {
	installs := make(map[string]*runtimeInstall)
	owners := make(map[runtimeOwner]*runtimeInstall)
	register := func(owner runtimeOwner, r *runtimeInstall) {
		if prev, ok := owners[owner]; ok && prev != r {
			r = nil
		}
		owners[owner] = r
	}
	for i := range components {
		pkg := &components[i]
		if pkg.Type != lifecycle.OSPackage {
			continue
		}
		name := runtimePackage.FindStringSubmatch(pkg.Name)
		version := runtimeVersion.FindStringSubmatch(pkg.Version)
		if name == nil || version == nil {
			continue
		}
		kind := cmp.Or(name[1], name[2])
		// Python binaries identify their major.minor series. Node embeds
		// a full release, or only a launcher ABI with no usable version.
		identity, release := kind, version[2]
		if kind == nodeRuntime {
			identity, release = pkg.Name, version[1]
		}
		key := pkg.Ecosystem + ":" + identity + "@" + release
		r := installs[key]
		if r == nil {
			r = &runtimeInstall{Component: Component{Type: lifecycle.Runtime, Owner: lifecycle.DistributionOwner, Name: kind}}
			installs[key] = r
		}
		r.addPackage(pkg, version[1], version[2])
		register(runtimeOwner{pkg.Name, release}, r)
		if kind == nodeRuntime {
			register(runtimeOwner{pkg.Name, ""}, r)
		}
	}
	return installs, owners
}

func (m *metadata) runtimes() {
	installs, owners := runtimePackages(m.Components)
	for i := range m.Components {
		c := &m.Components[i]
		if c.Type != lifecycle.Runtime || c.Evidence == venvFile || len(c.Paths) != 1 {
			continue
		}
		r := owners[runtimeOwner{m.owner(c.Paths[0]), c.Version}]
		if r == nil || r.Name != c.Name {
			continue
		}
		r.observed = c
		if c.Name == pythonRuntime && strings.HasPrefix(r.Version, c.Version+".") {
			c.Version = r.Version
			c.Evidence += "; " + r.Evidence
		}
	}
	for _, file := range m.nodeLaunchers {
		r := owners[runtimeOwner{m.owner(file), ""}]
		switch {
		case r == nil || r.Name != nodeRuntime:
			m.gap(file, errors.New("missing Node.js version"))
		case r.observed != nil:
			r.observed.Paths = append(r.observed.Paths, file)
		default:
			r.Paths = append(r.Paths, file)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(installs)) {
		r := installs[key]
		if r.observed == nil {
			slices.Sort(r.Paths)
			r.Paths = slices.Compact(r.Paths)
			m.gap(r.Paths[0], m.add(&r.Component))
		}
	}
}

func (m *metadata) own(pkg, file string) error {
	if !metadataPath(file) {
		return errPackageRecord
	}
	if err := m.reserve(64 + len(file)); err != nil {
		return err
	}
	m.owned[file] = pkg
	return nil
}

func (m *metadata) chisel(ctx context.Context, file string, r io.Reader) error {
	manifest, err := chisel.ParseManifest(r)
	if err != nil {
		return errors.New("invalid Chisel manifest")
	}
	for _, pkg := range manifest.Packages {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.osPackage(file, "Chisel manifest", purl.TypeDebian, pkg.Name, pkg.Version); err != nil {
			return err
		}
	}
	for file, entry := range manifest.OwnedPaths {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsRegular() && len(entry.Slices) > 0 {
			pkg, _, _ := strings.Cut(entry.Slices[0], "_")
			if err := m.own(pkg, file); err != nil {
				return err
			}
		}
	}
	return nil
}

// Scan one nonempty line at a time. Stanza readers consume through the next
// blank line. Keep good records even if another record is damaged.
func packageRecords(ctx context.Context, r *io.SectionReader, visit func(*bufio.Scanner) error) error {
	if r.Size() > maxPackageDB {
		return errMetadataLimit
	}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, min(r.Size(), 1<<20)), 1<<20)
	var gap error
	for s.Scan() && ctx.Err() == nil {
		if len(s.Bytes()) == 0 {
			continue
		}
		if err := visit(s); errors.Is(err, errPackageRecord) {
			gap = err
		} else if err != nil {
			return err
		}
	}
	return cmp.Or(ctx.Err(), s.Err(), gap)
}

func (m *metadata) dpkg(ctx context.Context, file string, r *io.SectionReader) error {
	dir, base := path.Split(file)
	ext := path.Ext(base)
	if ext == ".list" || ext == ".md5sums" {
		return m.dpkgList(ctx, r, strings.TrimSuffix(base, ext), ext == ".md5sums")
	}
	if dir == dpkgInfo {
		return nil
	}
	return packageRecords(ctx, r, func(s *bufio.Scanner) error {
		var name, version, arch, status string
		fields := map[string]*string{"package": &name, "version": &version, "architecture": &arch, "status": &status}
		if err := stanza(ctx, s, fields, nil); err != nil {
			return err
		}
		// Microsoft chiseled images retain control paragraphs rather than
		// dpkg state. Inventory these without trusting auxiliary file lists.
		if file == dpkgStatus && status == "" && arch != "" {
			return m.osPackage(file, "dpkg control inventory", purl.TypeDebian, name, version)
		}
		// Distroless status.d files frequently omit Status.
		if status == "" && dir == dpkgStatusDir {
			status = "install ok installed"
		}
		parts := strings.Fields(status)
		if name == "" || len(parts) != 3 {
			return errPackageRecord
		}
		if parts[1] != "ok" || parts[2] != "installed" {
			return nil
		}
		if err := m.osPackage(file, "dpkg status", purl.TypeDebian, name, version); err != nil {
			return err
		}
		m.installedDeb[name] = true
		if arch != "" {
			m.installedDeb[name+":"+arch] = true
		}
		return nil
	})
}

func (m *metadata) dpkgList(ctx context.Context, r *io.SectionReader, pkg string, checksum bool) error {
	return packageRecords(ctx, r, func(s *bufio.Scanner) error {
		line := s.Text()
		if line == "/." {
			return nil
		}
		if checksum {
			if !debChecksum.MatchString(line) {
				return errPackageRecord
			}
			line = "/" + line[34:]
		}
		if !metadataPath(line) {
			return errPackageRecord
		}
		if err := m.reserve(80 + len(line)); err != nil {
			return err
		}
		m.debFiles[pkg] = append(m.debFiles[pkg], line)
		return nil
	})
}

func (m *metadata) apk(ctx context.Context, file string, r *io.SectionReader) error {
	return packageRecords(ctx, r, func(s *bufio.Scanner) error {
		var name, version, dir string
		var files []string
		var gap error // A bad path doesn't invalidate the package.
		pathField := func(key, value string) error {
			switch key {
			case "F":
				dir = "/" + strings.TrimPrefix(value, "/")
				if !metadataPath(dir) {
					dir, gap = "", errPackageRecord
				}
			case "R":
				filename := strings.TrimSuffix(dir, "/") + "/" + value
				if dir == "" || value == "" || strings.Contains(value, "/") || !metadataPath(filename) {
					gap = errPackageRecord
				} else {
					return m.keepPath(&files, filename, 80)
				}
			}
			return nil
		}
		if err := stanza(ctx, s, map[string]*string{"P": &name, "V": &version}, pathField); err != nil {
			return err
		}
		if err := m.osPackage(file, "APK installed", purl.TypeApk, name, version); err != nil {
			return err
		}
		for _, filename := range files {
			m.owned[filename] = name
		}
		return gap
	})
}

// Both formats separate key:value records with blank lines. Only retain the
// requested fields. Always consume a malformed stanza up to its delimiter.
func stanza(ctx context.Context, s *bufio.Scanner, fields map[string]*string, apk func(string, string) error) error {
	var invalid error
	for more := true; more && ctx.Err() == nil; more = s.Scan() && len(s.Bytes()) > 0 {
		line := s.Text()
		key, value, ok := strings.Cut(line, ":")
		if apk == nil {
			if line[0] == ' ' || line[0] == '\t' {
				continue // Description continuation.
			}
			key, value = strings.ToLower(key), strings.TrimSpace(value)
		}
		dst := fields[key]
		switch {
		case !ok, apk != nil && len(key) != 1,
			dst != nil && (*dst != "" || value == "" || len(value) > maxMetadataField):
			invalid = errPackageRecord
		case dst != nil:
			*dst = strings.Clone(value)
		case apk != nil:
			if err := apk(key, value); err != nil {
				return err
			}
		}
	}
	return cmp.Or(ctx.Err(), s.Err(), invalid)
}

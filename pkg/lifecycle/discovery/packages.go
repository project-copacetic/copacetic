package discovery

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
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
	runtimeVersion   = regexp.MustCompile(`^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)(?:$|[-+~_])`)
	pythonPackage    = regexp.MustCompile(`^python(?:[23](?:\.\d+)?)?(?:-minimal)?$`)
	nodePackage      = regexp.MustCompile(`^nodejs(?:\d+|-current|-lts)?$`)
	debChecksum      = regexp.MustCompile(`^[a-fA-F0-9]{32}  `)
	errPackageRecord = errors.New("malformed package metadata")
)

func (m *metadata) osPackage(file, source, ecosystem, name, version string) error {
	if len(name) > maxMetadataField || len(version) > maxMetadataField || !osName.MatchString(name) || !osVersion.MatchString(version) {
		return errPackageRecord
	}
	return m.add(&Component{
		Type: lifecycle.OSPackage, Owner: lifecycle.DistributionOwner, Ecosystem: ecosystem,
		Name: name, Version: version, Paths: []string{file}, Evidence: source,
		PURL: purl.NewPackageURL(ecosystem, "", name, version, nil, "").String(),
	})
}

func packageRuntime(pkg *Component) (Component, bool) {
	var name string
	switch {
	case pythonPackage.MatchString(pkg.Name):
		name = pythonRuntime
	case nodePackage.MatchString(pkg.Name):
		name = nodeRuntime
	default:
		return Component{}, false
	}
	version := runtimeVersion.FindStringSubmatch(pkg.Version)
	if version == nil {
		return Component{}, false
	}
	return Component{
		Type: lifecycle.Runtime, Owner: lifecycle.DistributionOwner, Name: name, Version: version[1],
		Paths: pkg.Paths, Evidence: pkg.Evidence + ": " + pkg.Name,
	}, true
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

// A damaged record shouldn't hide the other installed packages in the same
// database. Empty lines end records; also flush the final record at EOF.
func packageLines(ctx context.Context, r *io.SectionReader, visit func(string) error) error {
	if r.Size() > maxPackageDB {
		return errMetadataLimit
	}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, min(r.Size(), 1<<20)), 1<<20)
	var gap error
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := visit(s.Text()); err != nil {
			if !errors.Is(err, errPackageRecord) {
				return err
			}
			gap = err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.Err(); err != nil {
		return fmt.Errorf("read package metadata: %w", err)
	}
	if err := visit(""); err != nil {
		return err
	}
	return gap
}

func (m *metadata) dpkg(ctx context.Context, file string, r *io.SectionReader) error {
	dir, base := path.Split(file)
	checksum := strings.HasSuffix(base, ".md5sums")
	if checksum || strings.HasSuffix(base, ".list") {
		pkg := strings.TrimSuffix(base, path.Ext(base))
		return packageLines(ctx, r, func(line string) error {
			if line == "" || line == "/." {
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
	if dir == dpkgInfo {
		return nil
	}
	var name, version, arch, status string
	var seen, invalid bool
	return packageLines(ctx, r, func(line string) error {
		if line == "" {
			if !seen {
				return nil
			}
			defer func() { name, version, arch, status, seen, invalid = "", "", "", "", false, false }()
			if invalid || name == "" {
				return errPackageRecord
			}
			// Distroless status.d control files frequently omit Status.
			if status != "" || dir != dpkgStatusDir {
				fields := strings.Fields(status)
				if len(fields) != 3 {
					return errPackageRecord
				}
				if fields[2] != "installed" || fields[1] != "ok" {
					return nil
				}
			}
			if err := m.osPackage(file, "dpkg status", purl.TypeDebian, name, version); err != nil {
				return err
			}
			m.installedDeb[name] = true
			if arch != "" {
				m.installedDeb[name+":"+arch] = true
			}
			return nil
		}
		seen = true
		if line[0] == ' ' || line[0] == '\t' {
			return nil // continuation (typically Description)
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			invalid = true
			return nil
		}
		var field *string
		switch {
		case strings.EqualFold(key, "Package"):
			field = &name
		case strings.EqualFold(key, "Version"):
			field = &version
		case strings.EqualFold(key, "Status"):
			field = &status
		case strings.EqualFold(key, "Architecture"):
			field = &arch
		default:
			return nil
		}
		value = strings.TrimSpace(value)
		if *field != "" || len(value) == 0 || len(value) > maxMetadataField {
			invalid = true
		} else {
			*field = strings.Clone(value)
		}
		return nil
	})
}

func (m *metadata) apk(ctx context.Context, file string, r *io.SectionReader) error {
	var name, version, dir string
	var seen, invalid bool
	var files []string
	return packageLines(ctx, r, func(line string) error {
		if line == "" {
			if !seen {
				return nil
			}
			defer func() { name, version, dir, files, seen, invalid = "", "", "", nil, false, false }()
			if invalid {
				return errPackageRecord
			}
			if err := m.osPackage(file, "APK installed", purl.TypeApk, name, version); err != nil {
				return err
			}
			for _, filename := range files {
				m.owned[filename] = name
			}
			return nil
		}
		seen = true
		if len(line) < 2 || line[1] != ':' {
			invalid = true
			return nil
		}
		value := line[2:]
		switch line[0] {
		case 'P':
			invalid = invalid || name != "" || value == ""
			name = value
		case 'V':
			invalid = invalid || version != "" || value == ""
			version = value
		case 'F':
			dir = "/" + strings.TrimPrefix(value, "/")
			if !metadataPath(dir) {
				dir = ""
				return errPackageRecord
			}
		case 'R':
			if dir == "" || value == "" || value == "." || value == ".." || strings.ContainsAny(value, "/\x00\r\n") {
				return errPackageRecord
			}
			filename := path.Join(dir, value)
			if !metadataPath(filename) {
				return errPackageRecord
			}
			if err := m.reserve(80 + len(filename)); err != nil {
				return err
			}
			files = append(files, filename)
		}
		return nil
	})
}

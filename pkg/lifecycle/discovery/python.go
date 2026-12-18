package discovery

import (
	"bufio"
	"context"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"
	purl "github.com/package-url/packageurl-go"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

var (
	pythonInterpreter = regexp.MustCompile(`^python([23]\.\d{1,3})[dmut]*$`)
	pythonVersion     = regexp.MustCompile(`^([23]\.\d{1,3}(?:\.\d{1,5})?)(?:\.(?:final|alpha|beta|candidate)\.\d+)?$`)
	pythonName        = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	pythonSeparators  = regexp.MustCompile(`[-_.]+`)
	errPythonMetadata = errors.New("invalid Python distribution metadata")
)

func isPythonDistribution(name string) bool {
	return strings.HasSuffix(name, ".dist-info/METADATA") || strings.HasSuffix(name, ".egg-info/PKG-INFO") ||
		strings.HasSuffix(name, ".egg-info") || strings.HasSuffix(name, ".egg/EGG-INFO/PKG-INFO")
}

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
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := s.Text()
		if line == "" {
			break // Ignore the description body, including apparent headers.
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return errPythonMetadata
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(key) {
		case "name":
			if name != "" || len(value) > maxMetadataField || !pythonName.MatchString(value) {
				return errPythonMetadata
			}
			name = pythonSeparators.ReplaceAllString(strings.ToLower(value), "-")
		case "version":
			if version != "" || len(value) > maxMetadataField {
				return errPythonMetadata
			}
			v, err := pep440.Parse(value)
			if err != nil {
				return errPythonMetadata
			}
			private = private || v.Local() != ""
			version = strings.Clone(value)
		case "classifier":
			private = private || strings.HasPrefix(value, "Private ::")
		}
	}
	if s.Err() != nil || name == "" || version == "" {
		return errPythonMetadata
	}
	return m.library(file, purl.TypePyPi, name, version, private)
}

func (m *metadata) venv(ctx context.Context, file string, s *bufio.Scanner) error {
	var version string
	for s.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		key, value, _ := strings.Cut(s.Text(), "=")
		key = strings.TrimSpace(key)
		if key != "version" && key != "version_info" {
			continue // Never resolve home, executable, or command outside the image.
		}
		match := pythonVersion.FindStringSubmatch(strings.TrimSpace(value))
		if match == nil || version != "" && version != match[1] {
			return errors.New("invalid Python venv version")
		}
		version = strings.Clone(match[1])
	}
	if s.Err() != nil || version == "" {
		return errors.New("invalid pyvenv.cfg")
	}
	return m.add(&Component{Type: lifecycle.Runtime, Name: pythonRuntime, Version: version, Paths: []string{file}, Evidence: venvFile})
}

package discovery

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"path"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

// GoDetector finds the linker build info, which survives -s -w stripping.
type GoDetector struct{}

func (GoDetector) Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error) {
	if err := ctx.Err(); err != nil || size < 64 {
		return nil, err
	}
	reader := &goBuildReader{ctx: ctx, file: io.NewSectionReader(r, 0, size), budget: 16 << 20}
	info, err := readGoBuildInfo(reader)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if reader.err != nil {
		return nil, reader.err
	}
	if err != nil {
		// buildinfo.Read folds both malformed metadata and non-Go binaries
		// into unexported errors. Only report damage after seeing the magic.
		if !reader.recognized {
			return nil, nil
		}
		return nil, fmt.Errorf("read Go build info: %w", err)
	}
	if info == nil {
		return nil, nil
	}
	if len(info.GoVersion) > 4096 || !utf8.ValidString(info.GoVersion) || strings.ContainsAny(info.GoVersion, "\x00\t\n\r") {
		return nil, errors.New("invalid Go version")
	}
	return goComponents(ctx, info)
}

// The debug object readers explicitly permit panics on malformed files. Keep
// recovery local to the probe, not the rest of inventory collection.
func readGoBuildInfo(r *goBuildReader) (info *debug.BuildInfo, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("malformed executable metadata")
		}
	}()
	if !boundedObject(r) {
		return nil, nil
	}
	return buildinfo.Read(r)
}

type goBuildReader struct {
	ctx        context.Context
	file       *io.SectionReader
	budget     int
	recognized bool
	err        error
}

func (r *goBuildReader) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > r.budget || len(p) > 4<<20 {
		err := errors.New("exceeded Go build info read limit")
		if r.recognized {
			r.err = err
		}
		return 0, err
	}
	r.budget -= len(p)
	n, err := r.file.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	if bytes.Contains(p[:n], []byte("\xff Go buildinf:")) {
		r.recognized = true
	}
	if r.recognized && (bytes.Count(p[:n], []byte{'\n'}) > 65536 || bytes.Count(p[:n], []byte{'\t'}) > 4*65536) {
		r.err = errors.New("oversized Go build info")
		return 0, r.err
	}
	return n, err
}

func goComponents(ctx context.Context, info *debug.BuildInfo) ([]Component, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	components := []Component{{Type: lifecycle.Runtime, Name: "go", Version: info.GoVersion, Evidence: "Go build info"}}
	if info.Main.Path != "" {
		components = append(components, goModule(info.Main, "Go main module"))
	}
	for _, dep := range info.Deps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if dep.Path != "" {
			components = append(components, goModule(*dep, "Go dependency"))
		}
	}
	return components, nil
}

func goModule(mod debug.Module, evidence string) Component {
	name, version := mod.Path, mod.Version
	if repl := mod.Replace; repl != nil {
		// Do not publish a local filesystem path or retain the superseded
		// dependency's release as if it were the code built into the program.
		evidence += " replacement"
		version = repl.Version
		if version != "" && version != "(devel)" && module.CheckPath(repl.Path) == nil {
			name = repl.Path
		} else {
			version = ""
		}
	}
	private := version == "" || module.CanonicalVersion(version) != version || module.CheckPath(name) != nil || module.IsZeroPseudoVersion(version)
	if private {
		version = ""
	}
	ns, pkg := path.Split(name)
	return Component{
		Type: lifecycle.Library, Name: strings.Clone(name), Version: strings.Clone(version), Ecosystem: packageurl.TypeGolang, Private: private, Evidence: evidence,
		PURL: packageurl.NewPackageURL(packageurl.TypeGolang, strings.TrimSuffix(ns, "/"), pkg, version, nil, "").String(),
	}
}

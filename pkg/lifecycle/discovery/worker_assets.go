package discovery

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"

	"github.com/moby/buildkit/client"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/tonistiigi/fsutil"
	fstypes "github.com/tonistiigi/fsutil/types"
)

// A session exposes only the executable for each supported Linux platform.
// BuildKit requests the selected mount; other architectures stay compressed.
type workerFS struct {
	mount string
	size  int64
	open  func() (io.ReadCloser, error)
}

func (w workerFS) Walk(_ context.Context, _ string, fn fs.WalkDirFunc) error {
	return fn("copa", &fsutil.DirEntryInfo{Stat: &fstypes.Stat{Path: "copa", Mode: 0o555, Size: w.size}}, nil)
}

func (w workerFS) Open(name string) (io.ReadCloser, error) {
	if name != "copa" {
		return nil, fs.ErrNotExist
	}
	return w.open()
}

var bundledWorkers map[string][]byte

// Workers contains only the mounts registered for this solve. The gateway
// reports executable platforms inside Build, after the session is created.
type Workers struct{ mounts map[string]workerFS }

// Give each helper a content-specific mount name. Equal sizes and timestamps
// must not cause BuildKit to reuse an older executable.
var packaged = sync.OnceValue(func() Workers {
	available := make(map[string]workerFS, len(bundledWorkers))
	for arch, data := range bundledWorkers {
		if len(data) < 18 {
			continue // No complete gzip header and trailer.
		}
		available[arch] = workerFS{
			mount: fmt.Sprintf("%s-%s-%x", workerMount, arch, sha256.Sum256(data)),
			// gzip ISIZE is the uncompressed size modulo 4 GiB; these are small static tools.
			size: int64(binary.LittleEndian.Uint32(data[len(data)-4:])),
			open: func() (io.ReadCloser, error) { return gzip.NewReader(bytes.NewReader(data)) },
		}
	}
	return Workers{available}
})

func AttachWorkers(opt *client.SolveOpt) Workers {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Path != "github.com/project-copacetic/copacetic" {
		return Workers{}
	}
	available := packaged()
	if len(available.mounts) == 0 && runtime.GOOS == workerOS && slices.Contains(info.Settings, debug.BuildSetting{Key: "CGO_ENABLED", Value: "0"}) {
		available = staticCLI()
	}
	for _, w := range available.mounts {
		if opt.LocalMounts == nil {
			opt.LocalMounts = make(map[string]fsutil.FS)
		}
		opt.LocalMounts[w.mount] = w
	}
	return available
}

// A plain static Linux CLI can run itself. Hash the running executable once,
// even when a bulk invocation creates several BuildKit sessions.
var staticCLI = sync.OnceValue(func() Workers {
	const executable = "/proc/self/exe"
	f, err := os.Open(executable)
	if err != nil {
		return Workers{}
	}
	defer f.Close()
	digest := sha256.New()
	size, err := io.Copy(digest, f)
	if err != nil {
		return Workers{}
	}
	return Workers{map[string]workerFS{runtime.GOARCH: {
		mount: fmt.Sprintf("%s-%s-%x", workerMount, runtime.GOARCH, digest.Sum(nil)),
		size:  size,
		open:  func() (io.ReadCloser, error) { return os.Open(executable) },
	}}}
})

// Use the builder's advertised order, not the target image's architecture.
func (w Workers) architecture(builders []gw.WorkerInfo) string {
	for _, b := range builders {
		for _, p := range b.Platforms {
			if _, ok := w.mounts[p.Architecture]; ok && p.OS == workerOS {
				return p.Architecture
			}
		}
	}
	// Older gateways may omit worker metadata. Only try a bundled or static
	// helper for the client architecture, never the macOS executable itself.
	if _, ok := w.mounts[runtime.GOARCH]; ok && len(builders) == 0 {
		return runtime.GOARCH
	}
	return ""
}

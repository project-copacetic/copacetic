package generate

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	fstypes "github.com/tonistiigi/fsutil/types"
	"golang.org/x/sync/errgroup"
)

const (
	// removeToolImage supplies a static rm to images that have none.
	removeToolImage = "docker.io/library/busybox:stable-musl"
	removeToolMount = "/.copa-rm"
	removeToolStage = "copa-rm"

	// maxConcurrentReads bounds the directory reads sent to BuildKit at once.
	maxConcurrentReads = 32

	// maxRemoveArgBytes keeps one rm command well below the kernel's limit for
	// a process's arguments.
	maxRemoveArgBytes = 512 << 10
)

// imageUserPattern is the form of a USER value that is safe to repeat in a
// Dockerfile: names or IDs, with nothing a Dockerfile would expand.
var imageUserPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)

// removedPaths are the paths of an image that COPY cannot take away when it
// applies a patch. Both lists hold absolute paths in lexical order, and never a
// path below another one in the list.
type removedPaths struct {
	// gone no longer exist in the patched image.
	gone []string
	// retyped are a directory in only one of the two images. COPY refuses to
	// replace a directory with a file or the reverse, so these go before it.
	retyped []string
}

// findRemovedPaths compares the file trees of the two images. It reads only
// directories present in both, without following symlinks.
func findRemovedPaths(ctx context.Context, base, patched gwclient.Reference) (*removedPaths, error) {
	removed := &removedPaths{}
	type listing struct{ gone, retyped, shared []string }
	for dirs := []string{"/"}; len(dirs) > 0; {
		listings := make([]listing, len(dirs))
		eg, egCtx := errgroup.WithContext(ctx)
		eg.SetLimit(maxConcurrentReads)
		for i, dir := range dirs {
			eg.Go(func() error {
				before, err := readDirectory(egCtx, base, dir)
				if err != nil {
					return fmt.Errorf("read %s of the image: %w", dir, err)
				}
				after, err := readDirectory(egCtx, patched, dir)
				if err != nil {
					return fmt.Errorf("read %s of the patched image: %w", dir, err)
				}
				for name, wasDir := range before {
					entry := path.Join(dir, name)
					isDir, exists := after[name]
					switch {
					case !exists:
						listings[i].gone = append(listings[i].gone, entry)
					case wasDir != isDir:
						listings[i].retyped = append(listings[i].retyped, entry)
					case wasDir:
						listings[i].shared = append(listings[i].shared, entry)
					}
				}
				return nil
			})
		}
		if err := eg.Wait(); err != nil {
			return nil, err
		}
		dirs = nil
		for i := range listings {
			removed.gone = append(removed.gone, listings[i].gone...)
			removed.retyped = append(removed.retyped, listings[i].retyped...)
			dirs = append(dirs, listings[i].shared...)
		}
	}
	slices.Sort(removed.gone)
	slices.Sort(removed.retyped)
	return removed, nil
}

// readDirectory returns the names in dir and whether each is a directory.
func readDirectory(ctx context.Context, ref gwclient.Reference, dir string) (map[string]bool, error) {
	stats, err := ref.ReadDir(ctx, gwclient.ReadDirRequest{Path: dir})
	if err != nil {
		return nil, err
	}
	entries := make(map[string]bool, len(stats))
	for _, stat := range stats {
		if err := checkEntryName(stat); err != nil {
			return nil, err
		}
		entries[stat.Path] = fs.FileMode(stat.Mode).IsDir()
	}
	return entries, nil
}

// checkEntryName refuses names that would make a removal reach another path.
func checkEntryName(stat *fstypes.Stat) error {
	name := stat.Path
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("invalid file name %q", name)
	}
	// JSON, and so a Dockerfile command, can hold only UTF-8.
	if !utf8.ValidString(name) {
		return fmt.Errorf("file name %q is not UTF-8", name)
	}
	return nil
}

// removeCommand is how the generated Dockerfile runs rm in the image.
type removeCommand struct {
	image   string   // image to mount as removeToolStage, if any
	options string   // RUN options, if any
	argv    []string // rm, without the paths
}

// findRemoveCommand uses the image's own rm where both images have it, since it
// runs before and after the patch is applied. Others, such as distroless
// images, get one mounted.
func findRemoveCommand(ctx context.Context, base, patched gwclient.Reference) removeCommand {
	for _, rm := range []string{"/bin/rm", "/usr/bin/rm"} {
		request := gwclient.StatRequest{Path: rm}
		if _, err := base.StatFile(ctx, request); err != nil {
			continue
		}
		if _, err := patched.StatFile(ctx, request); err != nil {
			continue
		}
		return removeCommand{argv: []string{rm}}
	}
	return removeCommand{
		image:   removeToolImage,
		options: fmt.Sprintf("--mount=type=bind,from=%s,source=/bin,target=%s ", removeToolStage, removeToolMount),
		argv:    []string{removeToolMount + "/busybox", "rm"},
	}
}

// instructions returns RUN instructions that remove paths. The JSON form needs
// no shell and passes every path on as it is.
func (c removeCommand) instructions(paths []string) (string, error) {
	var out strings.Builder
	for len(paths) > 0 {
		count, size := 0, 0
		for count < len(paths) && (count == 0 || size+len(paths[count]) < maxRemoveArgBytes) {
			size += len(paths[count]) + 1
			count++
		}
		words := append(slices.Clone(c.argv), "-rf", "--")
		words = append(words, paths[:count]...)
		out.WriteString("RUN " + c.options + "[")
		for i, word := range words {
			if i > 0 {
				// One word per line, since a Dockerfile line has a size limit.
				out.WriteString(", \\\n  ")
			}
			quoted, err := json.Marshal(word)
			if err != nil {
				return "", fmt.Errorf("quote %q: %w", word, err)
			}
			out.Write(quoted)
		}
		out.WriteString("]\n")
		paths = paths[count:]
	}
	return out.String(), nil
}

// asRoot wraps instructions so that they run as root in an image that sets
// another user, and restores that user.
func asRoot(instructions, imageUser string) (string, error) {
	if instructions == "" || imageUser == "" || imageUser == "0" || imageUser == "root" {
		return instructions, nil
	}
	if !imageUserPattern.MatchString(imageUser) {
		return "", fmt.Errorf("cannot restore the image's user %q in a Dockerfile", imageUser)
	}
	return "USER 0:0\n" + instructions + "USER " + imageUser + "\n", nil
}

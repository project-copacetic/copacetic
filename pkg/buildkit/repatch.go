package buildkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	log "github.com/sirupsen/logrus"
	fstypes "github.com/tonistiigi/fsutil/types"
)

// SquashRepatch returns the patched filesystem final as the original image
// with one layer holding everything every patch so far has changed. Copying a
// merged diff into scratch would also give one layer, but one that discards
// deletions and brings back files an earlier update removed. A diff from the
// original to a flat copy of final is computed by comparing the two
// filesystems, so it records deletions as well as changes, and keeps
// ownership, modes, extended attributes and hard links. That comparison can
// miss some changes, so use SafeSquashRepatch unless the caller has ruled
// them out.
//
// A first patch is returned unchanged: it already adds layers only to the
// image as supplied.
func SquashRepatch(config *Config, final *llb.State) llb.State {
	if config == nil || config.PatchedConfigData == nil {
		return *final
	}
	flat := llb.Scratch().File(llb.Copy(*final, "/", "/"), llb.WithCustomName("Flattening patched filesystem"))
	return llb.Merge([]llb.State{config.ImageState, llb.Diff(config.ImageState, flat)}, llb.WithCustomName("Squashing all patches into one layer"))
}

// ErrUnexportableChange reports a change BuildKit cannot export: a file
// rewritten with its size and sub-second modification time unchanged, which
// the containerd differ takes as unchanged without reading it, whether it
// compares layers for an export or the original for a squash.
var ErrUnexportableChange = errors.New("patched file keeps its size and modification time, so BuildKit would export its old content")

// squashCheckBudget bounds the optional squash check, leaving most of the
// patch deadline for the patch and export themselves.
func squashCheckBudget(ctx context.Context) time.Duration {
	budget := 2 * time.Minute
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/4)
	}
	return budget
}

// SafeSquashRepatch returns SquashRepatch(config, final) when the squash is
// known to keep every change final makes to the original, and final itself
// otherwise, with more layers. It fails with ErrUnexportableChange when the
// export it would use is known to lose a change, as BuildKit's own layer
// export does for a file rewritten with the same stats.
//
// The squash compares the original with a flat copy of final the way the
// containerd differ does, which treats a file as unchanged without reading it
// when its mode, owner, capabilities, size and a nanosecond-precision
// modification time all match, and writes no extended attributes other than
// capabilities. Both trees are walked to find such files and attributes
// before the squash is trusted. The walk cannot see hard links, so a patch
// that breaks a hard link without changing either file is not detected.
func SafeSquashRepatch(ctx context.Context, c gwclient.Client, config *Config, final *llb.State) (llb.State, error) {
	// A first patch has nothing to squash, nor has an unchanged supplied image.
	if config == nil || config.PatchedConfigData == nil || final.Output() == config.PatchedImageState.Output() {
		return *final, nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, squashCheckBudget(ctx))
	defer cancel()
	finding := checkSquash(checkCtx, c, config, final)
	if err := ctx.Err(); err != nil {
		return llb.State{}, err
	}
	squash, err := finding.choose()
	switch {
	case err != nil:
		return llb.State{}, err
	case squash:
		return SquashRepatch(config, final), nil
	case finding.squashLost != "":
		log.Warnf("Keeping the re-patched image's layers unsquashed: a squash would lose the change to %s", finding.squashLost)
	case finding.unsquashable != "":
		log.Warnf("Keeping the re-patched image's layers unsquashed: a squash could lose the change to %s", finding.unsquashable)
	default:
		log.Warnf("Keeping the re-patched image's layers unsquashed: cannot check the squash: %v", finding.originalErr)
	}
	// Unchecked, the new update's layer is exported as for a first patch.
	if finding.suppliedErr != nil {
		log.Warnf("Could not check the re-patched layer against the supplied image: %v", finding.suppliedErr)
	}
	return *final, nil
}

// squashFinding records what the walk learned about the two ways a re-patch
// can be exported. The squash is compared with the original: unsquashable
// names a path whose change the squash cannot write, and squashLost one whose
// changed content it would not see. Unsquashed, the new update is compared
// with the supplied image: fallbackLost names a path whose changed content
// that would not see. An error leaves the corresponding comparison
// incomplete.
type squashFinding struct {
	unsquashable, squashLost, fallbackLost string
	originalErr, suppliedErr               error
}

// choose reports whether to squash, and fails when the export that would be
// used could lose a change.
func (finding *squashFinding) choose() (squash bool, err error) {
	switch {
	case finding.squashSafe():
		return true, nil
	case finding.fallbackLost != "":
		return false, fmt.Errorf("%w: %s", ErrUnexportableChange, finding.fallbackLost)
	case finding.squashLost != "" && finding.suppliedErr != nil:
		// The squash would lose a change and the unsquashed result is unchecked.
		return false, fmt.Errorf("%w: %s", ErrUnexportableChange, finding.squashLost)
	}
	return false, nil
}

func (finding *squashFinding) squashSafe() bool {
	return finding.originalErr == nil && finding.unsquashable == "" && finding.squashLost == ""
}

// fail leaves both comparisons incomplete.
func (finding *squashFinding) fail(err error) {
	setOnce(&finding.originalErr, err)
	setOnce(&finding.suppliedErr, err)
}

// setOnce keeps the first path or error a finding records.
func setOnce[T comparable](field *T, value T) {
	var unset T
	if *field == unset {
		*field = value
	}
}

// squashWalk compares the patched filesystem, after, with the original for
// the squash and with the supplied image for the new update's own layer.
type squashWalk struct {
	original, supplied, after gwclient.Reference
	finding                   squashFinding
}

// checkSquash walks final against the original and the supplied image.
// BuildKit computes diffs between states with the same comparison the squash
// uses, so the changed paths cannot be listed through a diff.
func checkSquash(ctx context.Context, c gwclient.Client, config *Config, final *llb.State) squashFinding {
	solve := func(state llb.State) (gwclient.Reference, error) {
		opts := []llb.ConstraintsOpt{}
		if config.Platform != nil {
			opts = append(opts, llb.Platform(*config.Platform))
		}
		definition, err := state.Marshal(ctx, opts...)
		if err != nil {
			return nil, err
		}
		result, err := c.Solve(ctx, gwclient.SolveRequest{Definition: definition.ToPB(), Evaluate: true})
		if err != nil {
			return nil, err
		}
		return result.SingleRef()
	}
	var w squashWalk
	var err error
	if w.after, err = solve(*final); err != nil {
		w.finding.fail(fmt.Errorf("solve patched filesystem: %w", err))
		return w.finding
	}
	if w.original, err = solve(config.ImageState); err != nil {
		w.finding.originalErr = fmt.Errorf("solve original: %w", err)
	}
	if w.supplied, err = solve(config.PatchedImageState); err != nil {
		w.finding.suppliedErr = fmt.Errorf("solve supplied image: %w", err)
	}
	w.walk(ctx, "/", true, true)
	return w.finding
}

// walk checks the entries of dir in after against each baseline that has dir.
// A failure reading one baseline leaves only its comparison incomplete; a
// failure reading after leaves both incomplete.
func (w *squashWalk) walk(ctx context.Context, dir string, originalHasDir, suppliedHasDir bool) {
	finding := &w.finding
	entries, err := w.after.ReadDir(ctx, gwclient.ReadDirRequest{Path: dir})
	if err != nil {
		finding.fail(fmt.Errorf("read patched %s: %w", dir, err))
		return
	}
	if len(entries) == 0 {
		return
	}
	// list reads dir in a baseline that has it and whose comparison is still
	// complete.
	list := func(ref gwclient.Reference, present bool, name string, failed *error) map[string]*fstypes.Stat {
		stats := map[string]*fstypes.Stat{}
		if !present || *failed != nil {
			return stats
		}
		prior, err := ref.ReadDir(ctx, gwclient.ReadDirRequest{Path: dir})
		if err != nil && !pathNotFound(err, dir) {
			setOnce(failed, fmt.Errorf("read %s %s: %w", name, dir, err))
			return stats
		}
		for _, entry := range prior {
			stats[path.Base(entry.Path)] = entry
		}
		return stats
	}
	originalDir := list(w.original, originalHasDir, "original", &finding.originalErr)
	suppliedDir := list(w.supplied, suppliedHasDir, "supplied", &finding.suppliedErr)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			finding.fail(err)
			return
		}
		name := path.Base(entry.Path)
		full := path.Join(dir, name)
		original, inOriginal := originalDir[name]
		if finding.originalErr == nil {
			// The squash writes every new or changed path into its own layer,
			// and only capabilities among its extended attributes, so any other
			// attribute such as an ACL or SELinux label would be lost.
			hasOther := len(otherXattrs(entry)) > 0
			rewritten := !inOriginal
			if inOriginal {
				xattrsMissed, skipped := differWouldMiss(original, entry)
				if xattrsMissed {
					setOnce(&finding.unsquashable, full)
				}
				rewritten = !sameStat(original, entry)
				// Equal stats still let the differ read a file it does not
				// skip, and changed content makes it write the file again.
				if skipped || !rewritten && hasOther {
					changed, err := changedContent(ctx, w.original, w.after, original, entry, full)
					switch {
					case err != nil:
						setOnce(&finding.originalErr, err)
					case skipped && changed:
						setOnce(&finding.squashLost, full)
					}
					rewritten = rewritten || !skipped && changed
				}
			}
			if rewritten && hasOther {
				setOnce(&finding.unsquashable, full)
			}
		}
		// Unsquashed, the new update is exported as a diff from the supplied
		// image, so the same comparison against it decides what that keeps.
		prior, inSupplied := suppliedDir[name]
		if finding.suppliedErr == nil && inSupplied {
			if _, skipped := differWouldMiss(prior, entry); skipped {
				changed, err := changedContent(ctx, w.supplied, w.after, prior, entry, full)
				switch {
				case err != nil:
					setOnce(&finding.suppliedErr, err)
				case changed:
					setOnce(&finding.fallbackLost, full)
				}
			}
		}
		if os.FileMode(entry.Mode).IsDir() {
			w.walk(ctx, full, inOriginal && os.FileMode(original.Mode).IsDir(), inSupplied && os.FileMode(prior.Mode).IsDir())
		}
		// Stop once the result fails whatever the rest of the walk finds.
		if _, err := finding.choose(); err != nil {
			return
		}
	}
}

// changedContent reports whether entry's content or symlink target differs
// from prior's in baseline. A regular file is read in bounded chunks, and one
// that cannot be read is reported as changed.
func changedContent(ctx context.Context, baseline, after gwclient.Reference, prior, entry *fstypes.Stat, full string) (bool, error) {
	mode := os.FileMode(entry.Mode)
	if mode&os.ModeSymlink != 0 {
		return prior.Linkname != entry.Linkname, nil
	}
	if !mode.IsRegular() {
		return false, nil
	}
	const chunk = 4 << 20
	for offset := int64(0); offset < entry.Size; offset += chunk {
		read := func(ref gwclient.Reference) ([]byte, error) {
			length := min(chunk, entry.Size-offset)
			return ref.ReadFile(ctx, gwclient.ReadRequest{Filename: full, Range: &gwclient.FileRange{Offset: int(offset), Length: int(length)}})
		}
		a, err := read(baseline)
		if err != nil {
			return true, fmt.Errorf("read original %s: %w", full, err)
		}
		b, err := read(after)
		if err != nil {
			return true, fmt.Errorf("read patched %s: %w", full, err)
		}
		if !bytes.Equal(a, b) {
			return true, nil
		}
	}
	return false, nil
}

// sameStat reports whether a path's stats are unchanged, so the squash keeps
// it in the original's layers rather than writing it again.
func sameStat(before, after *fstypes.Stat) bool {
	return before.Mode == after.Mode && before.Uid == after.Uid && before.Gid == after.Gid &&
		before.Size == after.Size && before.ModTime == after.ModTime && before.Linkname == after.Linkname &&
		before.Devmajor == after.Devmajor && before.Devminor == after.Devminor &&
		maps.EqualFunc(before.Xattrs, after.Xattrs, bytes.Equal)
}

const capabilityXattr = "security.capability"

// otherXattrs returns the extended attributes other than capabilities, which
// the differ never compares and the squash never writes.
func otherXattrs(stat *fstypes.Stat) map[string][]byte {
	others := maps.Clone(stat.Xattrs)
	delete(others, capabilityXattr)
	return others
}

// differWouldMiss predicts how the containerd differ compares the same path
// in the original (before) and the result (after). xattrsMissed reports a
// change to extended attributes other than capabilities, which it never
// compares. skipped reports that it would take the path as unchanged without
// reading its content or symlink target, so those must be compared to know.
// A directory it takes as unchanged keeps its contents' changes and loses
// only its own times.
func differWouldMiss(before, after *fstypes.Stat) (xattrsMissed, skipped bool) {
	if before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid ||
		before.Devmajor != after.Devmajor || before.Devminor != after.Devminor ||
		!bytes.Equal(before.Xattrs[capabilityXattr], after.Xattrs[capabilityXattr]) {
		return false, false
	}
	// Attributes it never compares do not decide whether it reads the file.
	xattrsMissed = !maps.EqualFunc(otherXattrs(before), otherXattrs(after), bytes.Equal)
	if os.FileMode(after.Mode).IsDir() || before.Size != after.Size || before.ModTime/1e9 != after.ModTime/1e9 {
		return xattrsMissed, false
	}
	// With whole-second times the differ compares content and symlink targets
	// itself; with different sub-second times it sees the change. Equal
	// sub-second times are taken as unchanged without reading anything.
	return xattrsMissed, before.ModTime%1e9 != 0 && before.ModTime == after.ModTime
}

// pathNotFound reports whether err from a gateway read of p means that p does
// not exist. Gateway errors can lose their typed NotFound status, so a
// filesystem-style message naming p also counts.
func pathNotFound(err error, p string) bool {
	if errors.Is(err, fs.ErrNotExist) || errdefs.IsNotFound(err) || status.Code(err) == codes.NotFound {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), strings.ToLower(p+": no such file or directory"))
}

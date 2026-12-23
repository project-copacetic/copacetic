package generate

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/containerd/platforms"
	"github.com/distribution/reference"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/auth/authprovider"
	"github.com/moby/buildkit/util/progress/progressui"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/docker/cli/cli/config"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/patch"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
	"github.com/project-copacetic/copacetic/pkg/vex"
)

const (
	copaProduct = "copa"
	defaultTag  = "latest"
	maxFileSize = 1 << 30 // 1GB
)

// maxPatchLayerSize caps the buffered patch layer to mitigate memory DoS.
// It is a var (not const) so tests can temporarily lower it without
// allocating gigabyte-sized buffers.
var maxPatchLayerSize int64 = 1 << 30 // 1GB

// for testing.
var (
	bkNewClient = buildkit.NewClient
	runGenerate = Generate
)

// Generate creates a tar stream containing a Dockerfile and patch layer.
func Generate(ctx context.Context, opts *types.Options) error {
	// Extract timeout for context
	timeout := opts.Timeout

	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Buffered, because a failure can be sent more than once and only the first
	// one is read.
	const senders = 8
	ch := make(chan error, senders)
	go func() {
		ch <- generateWithContext(timeoutCtx, ch, opts)
	}()

	select {
	case err := <-ch:
		return err
	case <-timeoutCtx.Done():
		<-time.After(1 * time.Second)
		err := fmt.Errorf("generate exceeded timeout %v", timeout)
		log.Error(err)
		return err
	}
}

func generateWithContext(
	ctx context.Context,
	ch chan error,
	opts *types.Options,
) error {
	// Extract options
	image := opts.Image
	reportFile := opts.Report
	patchedTag := opts.PatchedTag
	suffix := opts.Suffix
	workingFolder := opts.WorkingFolder
	ignoreErrors := opts.IgnoreError
	outputPath := opts.OutputContext
	bkOpts := buildkit.Opts{
		Addr:       opts.BkAddr,
		CACertPath: opts.BkCACertPath,
		CertPath:   opts.BkCertPath,
		KeyPath:    opts.BkKeyPath,
	}
	progress := opts.Progress

	// Parse image reference
	imageName, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		return fmt.Errorf("failed to parse reference: %w", err)
	}

	// Resolve patched tag
	patchedTag, err = common.ResolvePatchedTag(imageName, patchedTag, suffix)
	if err != nil {
		return err
	}
	patchedImageName := fmt.Sprintf("%s:%s", imageName.Name(), patchedTag)
	log.Infof("Patched image name: %s", patchedImageName)

	// Validate the request and parse the vulnerability report if provided
	platform, updates, err := patch.PrepareSinglePlatform(opts)
	if err != nil {
		return err
	}
	if updates != nil {
		log.Debugf("updates to apply: %v", updates)
		if !updates.HasFixes() {
			log.Warn("The report has no vulnerability with a fix to install; the generated context leaves the image unchanged.")
		}
	}

	// Create buildkit client
	bkClient, err := bkNewClient(ctx, bkOpts)
	if err != nil {
		return errors.Wrap(err, "failed to create buildkit client")
	}
	defer bkClient.Close()

	// Normalize image reference
	var ref string
	if reference.IsNameOnly(imageName) {
		log.Warnf("Image name has no tag or digest, using latest as tag")
		ref = fmt.Sprintf("%s:%s", imageName.Name(), defaultTag)
	} else {
		ref = imageName.String()
	}

	// Create working folder if needed
	if workingFolder == "" {
		workingFolder, err = utils.MkdirTemp("copa-*")
		if err != nil {
			return err
		}
		defer func() {
			if log.GetLevel() < log.DebugLevel {
				os.RemoveAll(workingFolder)
			}
		}()
		if err = os.Chmod(workingFolder, 0o744); err != nil {
			return err
		}
	}

	// Extract the patch layer using buildkit
	patchLayer, err := extractPatchLayer(ctx, ch, bkClient, ref, patchedImageName, platform, updates, workingFolder, ignoreErrors, reportFile, opts.Format, opts.Output, progress)
	if err != nil {
		return err
	}

	if patchLayer == nil {
		// No updates found, create an empty tar
		log.Error("Image is already up-to-date. No packages to upgrade.")
		return nil
	}

	// Create tar stream with Dockerfile and patch layer
	return createTarStream(image, patchLayer, outputPath)
}

// patchLayer is what a patch changes in an image: the files it adds or changes,
// as a tar, and the paths it removes.
type patchLayer struct {
	platform  ispec.Platform
	imageUser string
	files     []byte
	removed   *removedPaths
	remove    removeCommand
}

// dockerfile returns the Dockerfile that applies the layer to image.
func (l *patchLayer) dockerfile(image string) (string, error) {
	var beforeCopy, afterCopy string
	if l.removed != nil {
		for _, step := range []struct {
			paths        []string
			instructions *string
		}{{l.removed.retyped, &beforeCopy}, {l.removed.gone, &afterCopy}} {
			instructions, err := l.remove.instructions(step.paths)
			if err != nil {
				return "", err
			}
			if *step.instructions, err = asRoot(instructions, l.imageUser); err != nil {
				return "", err
			}
		}
	}
	// The files are for one platform only, whatever platform the build targets, and
	// so is the tool that runs in the image.
	platform := platforms.Format(l.platform)
	var toolStage string
	if l.remove.image != "" && beforeCopy+afterCopy != "" {
		if image == removeToolStage {
			image += ":latest" // A name without a tag would mean the stage.
		}
		toolStage = fmt.Sprintf("FROM --platform=%s %s AS %s\n", platform, l.remove.image, removeToolStage)
	}
	return fmt.Sprintf("%sFROM --platform=%s %s\n%sCOPY patch/ /\n%sLABEL sh.copa.image.patched=%q\n",
		toolStage, platform, image, beforeCopy, afterCopy, time.Now().UTC().Format(time.RFC3339)), nil
}

// baseImage is the image the generated Dockerfile starts from.
type baseImage struct {
	state llb.State
	ref   gwclient.Reference
	user  string
}

// readBaseImage resolves the image as supplied. For an image Copa patched
// before, that is not the original the new patch is built on, but it is what the
// new patch has to change.
func readBaseImage(ctx context.Context, c gwclient.Client, image string, platform *ispec.Platform) (*baseImage, error) {
	config, err := buildkit.InitializeBuildkitConfig(ctx, c, image, platform)
	if err != nil {
		return nil, err
	}
	base := &baseImage{state: config.ImageState}
	configData := config.ConfigData
	if config.PatchedConfigData != nil {
		base.state, configData = config.PatchedImageState, config.PatchedConfigData
	}
	var imageConfig ispec.Image
	if err := json.Unmarshal(configData, &imageConfig); err != nil {
		return nil, errors.Wrap(err, "failed to parse image config")
	}
	if err := checkImagePlatform(image, &imageConfig.Platform, platform); err != nil {
		return nil, err
	}
	base.user = imageConfig.Config.User

	def, err := base.state.Marshal(ctx, llb.Platform(*platform))
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal image state")
	}
	res, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	if err != nil {
		return nil, errors.Wrap(err, "failed to solve image state")
	}
	base.ref, err = res.SingleRef()
	if err != nil {
		return nil, errors.Wrap(err, "failed to get single ref from image")
	}
	return base, nil
}

// checkImagePlatform rejects a single-platform image for another platform,
// which BuildKit returns for any platform requested.
func checkImagePlatform(image string, declared, wanted *ispec.Platform) error {
	if declared.OS == "" || declared.Architecture == "" {
		return nil
	}
	got, want := platforms.Normalize(*declared), platforms.Normalize(*wanted)
	if got.OS != want.OS || got.Architecture != want.Architecture || (declared.Variant != "" && got.Variant != want.Variant) {
		return errors.Errorf("image %s is for %s, not %s; choose its platform with --platform", image, platforms.Format(got), platforms.Format(want))
	}
	return nil
}

func extractPatchLayer(
	ctx context.Context,
	ch chan error,
	bkClient *client.Client,
	image string,
	patchedImageName string,
	patchPlatform *types.PatchPlatform,
	updates *unversioned.UpdateManifest,
	workingFolder string,
	ignoreErrors bool,
	reportFile, format, output string,
	progress progressui.DisplayMode,
) (*patchLayer, error) {
	dockerConfig := config.LoadDefaultConfigFile(os.Stderr)
	cfg := authprovider.DockerAuthProviderConfig{AuthConfigProvider: authprovider.LoadAuthConfig(dockerConfig)}
	attachable := []session.Attachable{authprovider.NewDockerAuthProvider(cfg)}

	// Channel to collect the patch layer data
	patchChannel := make(chan []byte, 1)
	buildChannel := make(chan *client.SolveStatus, 128)

	eg, ctx := errgroup.WithContext(ctx)

	// Variables for VEX generation
	var pkgType string
	var validatedManifest *unversioned.UpdateManifest
	layer := &patchLayer{platform: patchPlatform.Platform}

	// Solve options for extracting the diff
	solveOpt := client.SolveOpt{
		Frontend: "",
		Session:  attachable,
		Exports: []client.ExportEntry{
			{
				Type:  client.ExporterTar,
				Attrs: map[string]string{},
				Output: func(_ map[string]string) (io.WriteCloser, error) {
					// Create a size-limited buffer to collect the tar data
					buf := &bytes.Buffer{}
					writer := &tarWriter{
						Writer: &limitedBufferWriter{
							buf:   buf,
							limit: maxPatchLayerSize,
						},
						onClose: func() {
							patchChannel <- buf.Bytes()
						},
					}
					return writer, nil
				},
			},
		},
	}

	eg.Go(func() error {
		solveResponse, buildErr := bkClient.Build(ctx, solveOpt, copaProduct, func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
			base, err := readBaseImage(ctx, c, image, &patchPlatform.Platform)
			if err != nil {
				ch <- err
				return nil, err
			}

			// Setup patch options
			patchOpts := &patch.Options{
				ImageName:      image,
				TargetPlatform: patchPlatform,
				Updates:        updates,
				WorkingFolder:  workingFolder,
				IgnoreError:    ignoreErrors,
				ErrorChannel:   ch,
			}

			// Create patch context
			patchCtx := &patch.Context{
				Context: ctx,
				Client:  c,
			}

			// Execute core patching logic
			result, err := patch.ExecutePatchCore(patchCtx, patchOpts)
			if err != nil {
				ch <- err
				return nil, err
			}

			// Update validation data for VEX document generation
			pkgType = result.PackageType
			validatedManifest = result.ValidatedUpdates

			// Create a diff between original and patched states
			// We need to resolve the result to get the patched state
			patchedRef, err := result.Result.SingleRef()
			if err != nil {
				wrappedErr := errors.Wrap(err, "failed to get single ref from result")
				ch <- wrappedErr
				return nil, wrappedErr
			}

			patchedState, err := patchedRef.ToState()
			if err != nil {
				wrappedErr := errors.Wrap(err, "failed to convert ref to state")
				ch <- wrappedErr
				return nil, wrappedErr
			}

			// The exported files say nothing about what the patch removed.
			layer.imageUser = base.user
			layer.removed, err = findRemovedPaths(ctx, base.ref, patchedRef)
			if err != nil {
				wrappedErr := errors.Wrap(err, "failed to find the files the patch removed")
				ch <- wrappedErr
				return nil, wrappedErr
			}
			layer.remove = findRemoveCommand(ctx, base.ref, patchedRef)

			diffState := llb.Diff(base.state, patchedState)

			// Export just the diff layer
			def, err := diffState.Marshal(ctx, llb.Platform(patchPlatform.Platform))
			if err != nil {
				wrappedErr := errors.Wrap(err, "failed to marshal diff state")
				ch <- wrappedErr
				return nil, wrappedErr
			}

			res, err := c.Solve(ctx, gwclient.SolveRequest{
				Definition: def.ToPB(),
			})
			if err != nil {
				wrappedErr := errors.Wrap(err, "failed to solve diff state")
				ch <- wrappedErr
				return nil, wrappedErr
			}

			return res, nil
		}, buildChannel)

		// Handle build errors, particularly for no upgradable packages
		if buildErr != nil {
			return buildErr
		}

		_ = solveResponse // Suppress unused variable warning
		return buildErr
	})

	common.DisplayProgress(ctx, eg, buildChannel, progress)

	if err := eg.Wait(); err != nil {
		return nil, err
	}

	// Generate VEX document if applicable (after build completes successfully)
	if reportFile != "" && validatedManifest != nil && output != "" {
		// For generate command, we don't have a digest yet since we're not creating an image
		// Use the patched image name with tag
		nameWithTag := patchedImageName
		// vex document must contain at least one statement
		if len(validatedManifest.OSUpdates) > 0 || len(validatedManifest.LangUpdates) > 0 {
			if err := vex.TryOutputVexDocument(validatedManifest, pkgType, nameWithTag, format, output); err != nil {
				return nil, err
			}
		}
	}

	// Get the patch layer data
	select {
	case patchData := <-patchChannel:
		layer.files = patchData
		return layer, nil
	case <-time.After(5 * time.Second):
		// Check if we have data in the channel after a timeout
		select {
		case patchData := <-patchChannel:
			layer.files = patchData
			return layer, nil
		default:
			return nil, errors.New("timeout waiting for patch data")
		}
	case <-ctx.Done():
		// Check if we have data even if context is done
		select {
		case patchData := <-patchChannel:
			layer.files = patchData
			return layer, nil
		default:
			return nil, ctx.Err()
		}
	}
}

func createTarStream(image string, layer *patchLayer, outputPath string) error {
	if int64(len(layer.files)) > maxPatchLayerSize {
		return errors.Errorf("patch layer exceeds maximum allowed size of %d bytes", maxPatchLayerSize)
	}
	dockerfile, err := layer.dockerfile(image)
	if err != nil {
		return err
	}

	// Open output writer
	var w io.Writer = os.Stdout
	if outputPath != "" {
		f, err := os.Create(outputPath)
		if err != nil {
			return errors.Wrap(err, "failed to create output file")
		}
		defer f.Close()
		w = f
	}

	tw := tar.NewWriter(w)
	defer tw.Close()

	// Write Dockerfile
	dockerfileHeader := &tar.Header{
		Name:    "Dockerfile",
		Mode:    0o600,
		Size:    int64(len(dockerfile)),
		ModTime: time.Now(),
	}
	if err := tw.WriteHeader(dockerfileHeader); err != nil {
		return errors.Wrap(err, "failed to write Dockerfile header")
	}
	if _, err := tw.Write([]byte(dockerfile)); err != nil {
		return errors.Wrap(err, "failed to write Dockerfile content")
	}

	// Extract and rewrite the patch layer tar with proper paths
	tr := tar.NewReader(bytes.NewReader(layer.files))
	hardlinks := make(map[string]*tar.Header)
	hardlinkTargets := make(map[string]struct{})
	written := 0

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "failed to read patch layer tar")
		}

		// Handle hardlinks by converting them to regular files
		if hdr.Typeflag == tar.TypeLink {
			// Store hardlink info for later
			hardlinks[hdr.Name] = hdr
			hardlinkTargets[hdr.Linkname] = struct{}{}
			continue
		}

		// Rewrite the path to be under patch/
		hdr.Name = "patch/" + strings.TrimPrefix(hdr.Name, "/")

		// Write the modified header
		if err := tw.WriteHeader(hdr); err != nil {
			return errors.Wrap(err, "failed to write patch file header")
		}
		written++

		// Copy the file content with size limit to prevent decompression bombs
		if hdr.Size > 0 {
			// Limit file size to 1GB to prevent decompression bombs
			if hdr.Size > maxFileSize {
				return errors.Errorf("file %s exceeds maximum allowed size of 1GB", hdr.Name)
			}
			if _, err := io.CopyN(tw, tr, hdr.Size); err != nil {
				return errors.Wrap(err, "failed to write patch file content")
			}
		}
	}

	// Nothing to patch gives an empty layer. Keep patch/ in the context so `COPY patch/ /` still builds.
	if written == 0 {
		dirHeader := &tar.Header{
			Name:     "patch/",
			Mode:     0o755,
			ModTime:  time.Now(),
			Typeflag: tar.TypeDir,
		}
		if err := tw.WriteHeader(dirHeader); err != nil {
			return errors.Wrap(err, "failed to write patch directory header")
		}
	}

	// Process hardlinks by finding their targets and copying content
	if len(hardlinks) > 0 {
		// Re-read the tar to find hardlink targets
		tr = tar.NewReader(bytes.NewReader(layer.files))
		fileContents := make(map[string][]byte, len(hardlinkTargets))

		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return errors.Wrap(err, "failed to read patch layer tar for hardlinks")
			}

			// Store only file contents that are actual hardlink targets. The first
			// pass has already copied every regular file into the output context;
			// this second pass only needs bytes for materializing hardlinks as files.
			if _, needed := hardlinkTargets[hdr.Name]; needed && hdr.Typeflag == tar.TypeReg {
				// Limit file size to 1GB to prevent decompression bombs
				if hdr.Size > maxFileSize {
					return errors.Errorf("file %s exceeds maximum allowed size of 1GB", hdr.Name)
				}
				content := make([]byte, hdr.Size)
				if _, err := io.ReadFull(tr, content); err != nil {
					return errors.Wrap(err, "failed to read file content")
				}
				fileContents[hdr.Name] = content
			}
		}

		// Write hardlinks as regular files. Sort names so identical inputs produce
		// deterministic build contexts instead of inheriting map iteration order.
		hardlinkNames := make([]string, 0, len(hardlinks))
		for name := range hardlinks {
			hardlinkNames = append(hardlinkNames, name)
		}
		sort.Strings(hardlinkNames)
		for _, name := range hardlinkNames {
			hdr := hardlinks[name]
			if content, ok := fileContents[hdr.Linkname]; ok {
				// Convert to regular file
				newHdr := &tar.Header{
					Name:     "patch/" + strings.TrimPrefix(name, "/"),
					Mode:     hdr.Mode,
					Uid:      hdr.Uid,
					Gid:      hdr.Gid,
					Size:     int64(len(content)),
					ModTime:  hdr.ModTime,
					Typeflag: tar.TypeReg,
				}

				if err := tw.WriteHeader(newHdr); err != nil {
					return errors.Wrap(err, "failed to write hardlink header")
				}

				if _, err := tw.Write(content); err != nil {
					return errors.Wrap(err, "failed to write hardlink content")
				}
			}
		}
	}

	// Flush the tar writer
	if err := tw.Flush(); err != nil {
		return errors.Wrap(err, "failed to flush tar writer")
	}

	log.Info("Successfully generated Docker build context")
	return nil
}

// tarWriter wraps an io.Writer and calls onClose when closed.
type tarWriter struct {
	io.Writer
	onClose func()
}

func (tw *tarWriter) Close() error {
	if tw.onClose != nil {
		tw.onClose()
	}
	return nil
}

type limitedBufferWriter struct {
	buf     *bytes.Buffer
	written int64
	limit   int64
}

func (w *limitedBufferWriter) Write(p []byte) (int, error) {
	// If a write would exceed the limit, refuse it entirely rather than
	// writing a partial chunk: a partial write would leave a corrupt tar
	// in the buffer that downstream consumers might still try to use.
	if int64(len(p))+w.written > w.limit {
		return 0, errors.Errorf("patch layer exceeds maximum allowed size of %d bytes", w.limit)
	}

	n, err := w.buf.Write(p)
	w.written += int64(n)
	return n, err
}

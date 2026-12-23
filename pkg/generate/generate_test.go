package generate

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/buildkit/client"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerate_Timeout(t *testing.T) {
	ctx := context.Background()
	opts := &types.Options{
		Image:         "test:latest",
		Report:        "",
		PatchedTag:    "patched",
		Suffix:        "",
		WorkingFolder: "",
		Timeout:       1 * time.Millisecond, // Very short timeout
		Scanner:       "trivy",
		IgnoreError:   false,
		OutputContext: "",
	}

	// Mock buildkit client creation to simulate slow operation
	originalBkNewClient := bkNewClient
	bkNewClient = func(ctx context.Context, _ buildkit.Opts) (*client.Client, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
			return nil, nil
		}
	}
	defer func() {
		bkNewClient = originalBkNewClient
	}()

	err := Generate(ctx, opts)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded timeout")
}

func TestTarWriter(t *testing.T) {
	var closed bool
	tw := &tarWriter{
		Writer: &bytes.Buffer{},
		onClose: func() {
			closed = true
		},
	}

	// Test Write
	data := []byte("test data")
	n, err := tw.Write(data)
	assert.NoError(t, err)
	assert.Equal(t, len(data), n)

	// Test Close
	err = tw.Close()
	assert.NoError(t, err)
	assert.True(t, closed, "onClose should have been called")
}

func TestLimitedBufferWriter_ExceedsLimit(t *testing.T) {
	buf := &bytes.Buffer{}
	w := &limitedBufferWriter{
		buf:   buf,
		limit: 4,
	}

	// Write within the limit succeeds.
	n, err := w.Write([]byte("12"))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, "12", buf.String())

	// A write that would exceed the limit is refused atomically:
	// no partial bytes are written and the buffer remains valid.
	n, err = w.Write([]byte("345"))
	require.Error(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, "12", buf.String(), "buffer should not contain partial writes")
}

func TestCreateTarStream(t *testing.T) {
	// Create a minimal patch layer tar
	patchBuf := &bytes.Buffer{}
	patchTw := tar.NewWriter(patchBuf)

	// Add a test file
	testContent := []byte("test file content")
	hdr := &tar.Header{
		Name:     "etc/test.conf",
		Mode:     0o644,
		Size:     int64(len(testContent)),
		ModTime:  time.Now(),
		Typeflag: tar.TypeReg,
	}
	err := patchTw.WriteHeader(hdr)
	require.NoError(t, err)
	_, err = patchTw.Write(testContent)
	require.NoError(t, err)

	// Add a hardlink
	linkHdr := &tar.Header{
		Name:     "etc/test.link",
		Mode:     0o644,
		Linkname: "etc/test.conf",
		Typeflag: tar.TypeLink,
	}
	err = patchTw.WriteHeader(linkHdr)
	require.NoError(t, err)

	err = patchTw.Close()
	require.NoError(t, err)

	// Test creating tar stream to a temporary file
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "test-output.tar")

	err = createTarStream("ubuntu:22.04", testPatchLayer(patchBuf.Bytes()), outputPath)
	require.NoError(t, err)

	// Read the file back
	outputData, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	outputBuf := bytes.NewBuffer(outputData)

	// Verify the output tar
	tr := tar.NewReader(outputBuf)

	// First should be Dockerfile
	hdr, err = tr.Next()
	require.NoError(t, err)
	assert.Equal(t, "Dockerfile", hdr.Name)

	dockerfileContent := make([]byte, hdr.Size)
	_, err = io.ReadFull(tr, dockerfileContent)
	require.NoError(t, err)
	assert.Contains(t, string(dockerfileContent), "FROM --platform=linux/amd64 ubuntu:22.04\n")
	assert.Contains(t, string(dockerfileContent), "COPY patch/ /")
	assert.Contains(t, string(dockerfileContent), "LABEL sh.copa.image.patched=")

	// Next should be our test file under patch/
	hdr, err = tr.Next()
	require.NoError(t, err)
	assert.Equal(t, "patch/etc/test.conf", hdr.Name)

	content := make([]byte, hdr.Size)
	_, err = io.ReadFull(tr, content)
	require.NoError(t, err)
	assert.Equal(t, testContent, content)

	// The hardlink should be converted to a regular file
	hdr, err = tr.Next()
	require.NoError(t, err)
	assert.Equal(t, "patch/etc/test.link", hdr.Name)
	assert.Equal(t, byte(tar.TypeReg), hdr.Typeflag)

	content = make([]byte, hdr.Size)
	_, err = io.ReadFull(tr, content)
	require.NoError(t, err)
	assert.Equal(t, testContent, content)
}

func TestCreateTarStream_OutputToFile(t *testing.T) {
	// Create a minimal patch layer tar
	patchBuf := &bytes.Buffer{}
	patchTw := tar.NewWriter(patchBuf)

	testContent := []byte("test file content")
	hdr := &tar.Header{
		Name:     "test.txt",
		Mode:     0o644,
		Size:     int64(len(testContent)),
		ModTime:  time.Now(),
		Typeflag: tar.TypeReg,
	}
	err := patchTw.WriteHeader(hdr)
	require.NoError(t, err)
	_, err = patchTw.Write(testContent)
	require.NoError(t, err)
	err = patchTw.Close()
	require.NoError(t, err)

	// Test output to file
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "output.tar")

	err = createTarStream("alpine:3.18", testPatchLayer(patchBuf.Bytes()), outputPath)
	require.NoError(t, err)

	// Verify file was created
	_, err = os.Stat(outputPath)
	require.NoError(t, err)

	// Read and verify the tar file
	f, err := os.Open(outputPath)
	require.NoError(t, err)
	defer f.Close()

	tr := tar.NewReader(f)

	// First should be Dockerfile
	hdr, err = tr.Next()
	require.NoError(t, err)
	assert.Equal(t, "Dockerfile", hdr.Name)
}

// TestCreateTarStream_PatchDirectory checks that the context always has the patch/ path its Dockerfile
// copies: an empty patch layer gets an empty patch/ directory, and a layer with files gets no extra entry.
func TestCreateTarStream_PatchDirectory(t *testing.T) {
	tests := []struct {
		name      string
		files     []string
		wantNames []string
	}{
		{name: "empty patch layer", files: nil, wantNames: []string{"Dockerfile", "patch/"}},
		{name: "patch layer with a file", files: []string{"etc/test.conf"}, wantNames: []string{"Dockerfile", "patch/etc/test.conf"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patchBuf := &bytes.Buffer{}
			patchTw := tar.NewWriter(patchBuf)
			for _, name := range tt.files {
				require.NoError(t, patchTw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg}))
			}
			require.NoError(t, patchTw.Close())

			outputPath := filepath.Join(t.TempDir(), "output.tar")
			require.NoError(t, createTarStream("alpine:3.18", testPatchLayer(patchBuf.Bytes()), outputPath))

			f, err := os.Open(outputPath)
			require.NoError(t, err)
			defer f.Close()

			var names []string
			tr := tar.NewReader(f)
			for {
				hdr, err := tr.Next()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
				names = append(names, hdr.Name)
				if hdr.Name == "patch/" {
					assert.Equal(t, byte(tar.TypeDir), hdr.Typeflag)
				}
			}
			assert.Equal(t, tt.wantNames, names)
		})
	}
}

func TestCreateTarStream_HardlinkToEmptyFile(t *testing.T) {
	layer := &bytes.Buffer{}
	tw := tar.NewWriter(layer)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/empty", Mode: 0o644, Typeflag: tar.TypeReg}))
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "etc/link", Linkname: "etc/empty", Mode: 0o644, Typeflag: tar.TypeLink}))
	require.NoError(t, tw.Close())
	outputPath := filepath.Join(t.TempDir(), "output.tar")
	require.NoError(t, createTarStream("alpine:3.18", testPatchLayer(layer.Bytes()), outputPath))

	f, err := os.Open(outputPath)
	require.NoError(t, err)
	defer f.Close()
	var names []string
	for tr := tar.NewReader(f); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, hdr.Name)
	}
	assert.Equal(t, []string{"Dockerfile", "patch/etc/empty", "patch/etc/link"}, names)
}

func TestCreateTarStream_LargeFile(t *testing.T) {
	// Test is simplified since we can't easily create a 2GB file in tests
	// The size check happens when reading the tar, not when creating it
	t.Skip("Skipping large file test - requires 2GB of data")
}

func TestCreateTarStream_PatchLayerTooLarge(t *testing.T) {
	// Temporarily lower the cap so we can exercise the size guard
	// without allocating a real >1GB buffer in CI.
	prev := maxPatchLayerSize
	maxPatchLayerSize = 1024
	t.Cleanup(func() { maxPatchLayerSize = prev })

	err := createTarStream("ubuntu:22.04", testPatchLayer(make([]byte, maxPatchLayerSize+1)), "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "patch layer exceeds maximum allowed size")
}

func TestGenerateWithContext_InvalidImage(t *testing.T) {
	ctx := context.Background()
	ch := make(chan error, 1)

	opts := &types.Options{
		Image: "invalid::image::ref",
	}
	err := generateWithContext(ctx, ch, opts)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse reference")
}

func TestGenerateWithContext_NoTagNoDigest(t *testing.T) {
	ctx := context.Background()
	ch := make(chan error, 1)

	// Mock buildkit client
	originalBkNewClient := bkNewClient
	bkNewClient = func(_ context.Context, _ buildkit.Opts) (*client.Client, error) {
		// Return error to avoid nil client issues
		return nil, assert.AnError
	}
	defer func() {
		bkNewClient = originalBkNewClient
	}()

	// This should work and add "latest" tag
	opts := &types.Options{
		Image:   "ubuntu",
		Scanner: "trivy",
	}
	err := generateWithContext(ctx, ch, opts)
	// Will fail later in the process, but should get past reference parsing
	assert.Error(t, err)
	assert.NotContains(t, err.Error(), "failed to parse reference")
}

func TestCreateTarStream_PathSanitization(t *testing.T) {
	// Create a patch layer with various path formats
	patchBuf := &bytes.Buffer{}
	patchTw := tar.NewWriter(patchBuf)

	testCases := []struct {
		inputPath    string
		expectedPath string
	}{
		{"/etc/config", "patch/etc/config"},
		{"etc/config", "patch/etc/config"},
		{"./etc/config", "patch/./etc/config"},
		{"//etc//config", "patch//etc//config"},
	}

	for _, tc := range testCases {
		content := []byte("content for " + tc.inputPath)
		hdr := &tar.Header{
			Name:     tc.inputPath,
			Mode:     0o644,
			Size:     int64(len(content)),
			ModTime:  time.Now(),
			Typeflag: tar.TypeReg,
		}
		err := patchTw.WriteHeader(hdr)
		require.NoError(t, err)
		_, err = patchTw.Write(content)
		require.NoError(t, err)
	}

	err := patchTw.Close()
	require.NoError(t, err)

	// Create tar stream to a file
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "test-paths.tar")

	err = createTarStream("test:latest", testPatchLayer(patchBuf.Bytes()), outputPath)
	require.NoError(t, err)

	// Read the file back
	outputData, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	outputBuf := bytes.NewBuffer(outputData)

	// Verify paths in output
	tr := tar.NewReader(outputBuf)

	// Skip Dockerfile
	_, err = tr.Next()
	require.NoError(t, err)

	// Check each file
	for _, tc := range testCases {
		hdr, err := tr.Next()
		require.NoError(t, err)
		assert.Equal(t, tc.expectedPath, hdr.Name)

		// Verify content
		content := make([]byte, hdr.Size)
		_, err = io.ReadFull(tr, content)
		require.NoError(t, err)
		assert.Equal(t, "content for "+tc.inputPath, string(content))
	}
}

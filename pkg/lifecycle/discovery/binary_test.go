package discovery

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBinaryDetectorsUnrecognizedAndCanceled(t *testing.T) {
	data := make([]byte, 128)
	copy(data, "\x7fELF arbitrary bytes go1.23.0 Microsoft.NETCore.App 8.0.2")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, d := range []BinaryDetector{GoDetector{}, DotnetDetector{}} {
		got, err := d.Detect(t.Context(), bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		require.Empty(t, got)
		got, err = d.Detect(ctx, bytes.NewReader(data), int64(len(data)))
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, got)
	}
}

type probeReadAt func([]byte, int64) (int, error)

func (r probeReadAt) ReadAt(b []byte, off int64) (int, error) {
	return r(b, off)
}

func TestBinaryDetectorsReadFailureAndCancellation(t *testing.T) {
	for _, d := range []BinaryDetector{GoDetector{}, DotnetDetector{}} {
		got, err := d.Detect(t.Context(), probeReadAt(func([]byte, int64) (int, error) { return 0, io.ErrUnexpectedEOF }), 128)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Empty(t, got)

		ctx, cancel := context.WithCancel(t.Context())
		got, err = d.Detect(ctx, probeReadAt(func(b []byte, _ int64) (int, error) {
			cancel()
			return len(b), nil
		}), 128)
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, got)
	}
}

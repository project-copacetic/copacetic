package discovery

import (
	"bytes"
	"context"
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

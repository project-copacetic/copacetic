package patch

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
)

// Only the pointer may be an error. If the value type were one too, wrapping the
// pointer with %w would defeat errors.Is against the value, which go vet rejects
// for go 1.27 and later modules.
func TestIndexLookupErrorIsPointerOnly(t *testing.T) {
	errorType := reflect.TypeFor[error]()
	require.True(t, reflect.TypeFor[*indexLookupError]().Implements(errorType), "*indexLookupError must be an error")
	require.False(t, reflect.TypeFor[indexLookupError]().Implements(errorType), "indexLookupError must not be an error")
}

func TestIndexLookupErrorSurvivesWrapping(t *testing.T) {
	cause := errors.New("registry unreachable")
	source := &buildkit.ImageSource{}
	wrapped := fmt.Errorf("%w: resolve: %w", errRecordedIndexOrigin, &indexLookupError{error: cause, source: source})

	require.ErrorIs(t, wrapped, errRecordedIndexOrigin)
	require.ErrorIs(t, wrapped, cause)
	require.ErrorContains(t, wrapped, "registry unreachable")

	var lookup *indexLookupError
	require.ErrorAs(t, wrapped, &lookup)
	require.Same(t, source, lookup.source)
}

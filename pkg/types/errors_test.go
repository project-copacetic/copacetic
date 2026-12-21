package types

import (
	"errors"
	"fmt"
	"testing"

	"github.com/hashicorp/go-multierror"
	"github.com/stretchr/testify/require"
)

func TestIsNoUpdates(t *testing.T) {
	current := fmt.Errorf("image: %w", ErrNoUpdatesFound)
	for _, err := range []error{current, errors.Join(current, ErrNoUpdatesFound), multierror.Append(nil, current, current)} {
		require.True(t, IsNoUpdates(err))
	}
	for _, err := range []error{nil, ErrLifecyclePolicy, errors.Join(current, ErrLifecyclePolicy), multierror.Append(nil, current, errors.New("export failed"))} {
		require.False(t, IsNoUpdates(err))
	}
}

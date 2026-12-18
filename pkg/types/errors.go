package types

import "errors"

// ErrNoUpdatesFound indicates that no package updates are available for the image.
var ErrNoUpdatesFound = errors.New("no package updates found for image")

// ErrLifecyclePolicy marks a confirmed OS EOL rejection, not a package failure.
var ErrLifecyclePolicy = errors.New("exiting due to EOL operating system")

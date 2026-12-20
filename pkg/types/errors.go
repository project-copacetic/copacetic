package types

import "errors"

// ErrNoUpdatesFound indicates that no package updates are available for the image.
var ErrNoUpdatesFound = errors.New("no package updates found for image")

// ErrLifecyclePolicy marks a confirmed OS EOL rejection, not a package failure.
var ErrLifecyclePolicy = errors.New("exiting due to EOL operating system")

// ErrImageReuseConversion rejects a substituted bulk target without claiming it is EOL.
var ErrImageReuseConversion = errors.New("source policy selects a different image for reuse")

// IsNoUpdates is true only when every result is a no-op. A single failed
// platform or image must not turn into success alongside an up-to-date one.
func IsNoUpdates(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if err == ErrNoUpdatesFound {
			return true
		}
		var group []error
		switch e := err.(type) {
		case interface{ Unwrap() []error }:
			group = e.Unwrap()
		case interface{ WrappedErrors() []error }: // bulk multierror
			group = e.WrappedErrors()
		default:
			continue
		}
		for _, item := range group {
			if !IsNoUpdates(item) {
				return false
			}
		}
		return len(group) > 0
	}
	return false
}

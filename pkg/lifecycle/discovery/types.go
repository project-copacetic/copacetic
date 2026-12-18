// Package discovery inventories the input filesystem without executing its contents.
package discovery

import (
	"context"
	"io"

	"github.com/project-copacetic/copacetic/pkg/lifecycle"
)

type Component = lifecycle.Component

type BinaryDetector interface {
	Detect(ctx context.Context, r io.ReaderAt, size int64) ([]Component, error)
}

type Inventory struct {
	Components []Component `json:"components"`
	Gaps       []string    `json:"gaps"`
}

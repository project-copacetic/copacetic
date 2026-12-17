package buildkit

import (
	"encoding/json"
	"fmt"

	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"

	"github.com/project-copacetic/copacetic/pkg/types"
)

// A patched image records the ChainID of the layers its patch was built on, so
// a re-patch can find them in the image itself, without a lookup and whatever
// any tag points to now. Without it, an image patched as supplied names itself
// through a tag, and re-patching that tag in place would add a layer each time.
//
// Whoever pushed the image chooses the label, so it is only a hint: it selects
// which of the image's own layers to rebuild from, never content from anywhere
// else, and it identifies no origin. A forged value can only drop the image's
// own layers, which classifyPatchLayers still requires to be patch layers.

// rootFSLayers is the only rootfs type whose diff IDs identify layers.
const rootFSLayers = "layers"

// layerDiffIDs returns the diff IDs of the layers configData describes, or
// none unless every one is valid.
func layerDiffIDs(configData []byte) []digest.Digest {
	var image imageLayersConfig
	if err := json.Unmarshal(configData, &image); err != nil || image.RootFS.Type != rootFSLayers {
		return nil
	}
	for _, diffID := range image.RootFS.DiffIDs {
		if diffID.Validate() != nil {
			return nil
		}
	}
	return image.RootFS.DiffIDs
}

// WithOriginalChainID returns output with the label recording the ChainID of
// the layers base describes, the layers the patch in output was built on. A
// stale label is removed when base describes no layers.
func WithOriginalChainID(output, base []byte) ([]byte, error) {
	diffIDs := layerDiffIDs(base)
	if len(diffIDs) == 0 {
		return RemoveImageConfigLabels(output, types.LabelPatchOriginalChainID)
	}
	return AddImageConfigLabels(output, map[string]string{types.LabelPatchOriginalChainID: identity.ChainID(diffIDs).String()})
}

// fingerprintedPrefix returns the number of leading layers of configData whose
// ChainID is fingerprint, or 0. Only a proper prefix counts: with no layer
// above it there is no previous patch to rebuild without.
func fingerprintedPrefix(configData []byte, fingerprint string) int {
	expected, err := digest.Parse(fingerprint)
	if err != nil {
		return 0
	}
	chainIDs := identity.ChainIDs(layerDiffIDs(configData))
	for i, chainID := range chainIDs[:max(len(chainIDs)-1, 0)] {
		if chainID == expected {
			return i + 1
		}
	}
	return 0
}

// prefixConfig returns configData describing only its first n layers: its
// rootfs is cut to them, and its history to their entries and the empty-layer
// entries that follow them before the next layer. Every other field is kept.
// The history must describe each layer, as classifyPatchLayers also requires.
func prefixConfig(configData []byte, n int) ([]byte, error) {
	var image map[string]json.RawMessage
	if err := json.Unmarshal(configData, &image); err != nil {
		return nil, fmt.Errorf("parse image config: %w", err)
	}
	var layers imageLayersConfig
	if err := json.Unmarshal(configData, &layers); err != nil {
		return nil, fmt.Errorf("parse image config layers: %w", err)
	}
	if n <= 0 || n > len(layers.RootFS.DiffIDs) {
		return nil, fmt.Errorf("image config has no %d-layer prefix", n)
	}
	var history []json.RawMessage
	if raw, ok := image["history"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &history); err != nil {
			return nil, fmt.Errorf("parse image config history: %w", err)
		}
	}
	if len(history) != len(layers.History) {
		return nil, fmt.Errorf("image config history is malformed")
	}
	end, seen := 0, 0
	for ; end < len(layers.History); end++ {
		if layers.History[end].EmptyLayer {
			continue
		}
		if seen == n {
			break
		}
		seen++
	}
	if seen != n {
		return nil, fmt.Errorf("image config history does not describe each layer")
	}
	rootFS := layers.RootFS
	rootFS.DiffIDs = rootFS.DiffIDs[:n]
	var err error
	if image["rootfs"], err = json.Marshal(rootFS); err != nil {
		return nil, err
	}
	if image["history"], err = json.Marshal(history[:end]); err != nil {
		return nil, err
	}
	return json.Marshal(image)
}

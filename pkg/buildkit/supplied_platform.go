package buildkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/containerd/platforms"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
)

// readSuppliedImageRoot reads an image's index through the gateway. Tests
// replace it.
var readSuppliedImageRoot = ReadImageRootWithClient

// VerifySuppliedPlatform checks that the supplied image is for platform. A
// single-platform image resolves whatever platform is requested, and so can
// an index through BuildKit's compatible-platform matching, and the result
// would otherwise be exported under the requested platform.
func VerifySuppliedPlatform(ctx context.Context, client gwclient.Client, config *Config, platform *specs.Platform, image string) error {
	if platform == nil {
		return nil
	}
	supplied := config.ConfigData
	if config.PatchedConfigData != nil {
		supplied = config.PatchedConfigData
	}
	var declared specs.Platform
	if err := json.Unmarshal(supplied, &declared); err != nil {
		return fmt.Errorf("failed to parse image config: %w", err)
	}
	if declared.OS == "" || declared.Architecture == "" {
		return nil
	}
	want, got := platforms.Normalize(*platform), platforms.Normalize(declared)
	mismatch := fmt.Errorf("image %s has no %s image; it is %s", image, platforms.Format(want), platforms.Format(got))
	if want.OS != got.OS || want.Architecture != got.Architecture {
		return mismatch
	}
	// byConfig is the verdict when the normalized variants decide.
	var byConfig error
	if want.Variant != got.Variant {
		byConfig = mismatch
	}
	if declared.Variant != "" || want.Variant == "" {
		return byConfig
	}
	// The config omits the variant requested, so its normalized default
	// cannot tell a v6 image matched for a v7 request from a v7 image. A
	// manifest descriptor for exactly that platform in the image's index can;
	// a nested index is matched again by BuildKit, so it cannot. A single
	// manifest is the image whatever the platform, and keeps the default.
	unverifiable := func(reason string) error {
		return fmt.Errorf("cannot verify that image %s is %s: its config names no variant and %s", image, platforms.Format(want), reason)
	}
	if config.SuppliedImage == "" {
		return unverifiable("it has no digest")
	}
	index, err := readSuppliedImageRoot(ctx, client, config.SuppliedImage, platform)
	switch {
	case errors.Is(err, ErrImageRootUnavailable):
		return unverifiable("this BuildKit cannot read its manifest")
	case err != nil:
		return fmt.Errorf("failed to verify the platform of image %s: %w", image, err)
	case index == nil:
		return byConfig
	}
	descriptor, err := (&ImageSource{Index: index}).PlatformDescriptor(platform)
	switch {
	case err != nil || descriptor.Platform == nil || platforms.Normalize(*descriptor.Platform).Variant != want.Variant:
		return mismatch
	case !v1types.MediaType(descriptor.MediaType).IsImage():
		return unverifiable("its index names a nested index for that platform")
	}
	return nil
}

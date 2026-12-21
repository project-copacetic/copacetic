---
title: Multi-Platform Patching
---

This guide covers Copa's multi-platform patching capabilities for securing applications across diverse hardware platforms.

## Overview

[Multi-platform images](https://docs.docker.com/build/building/multi-platform/) contain multiple platform-specific variants of the same application. Copa can automatically detect and patch these images across all supported platforms or target specific architectures based on your needs.

### Supported Architectures

Copa supports patching the following platforms:

| Platform        | Description                              |
| --------------- | ---------------------------------------- |
| `linux/amd64`   | 64-bit x86 (Intel/AMD)                   |
| `linux/arm64`   | 64-bit ARM (Apple Silicon, AWS Graviton) |
| `linux/arm/v7`  | 32-bit ARM v7                            |
| `linux/arm/v6`  | 32-bit ARM v6                            |
| `linux/386`     | 32-bit x86                               |
| `linux/ppc64le` | PowerPC 64-bit Little Endian             |
| `linux/s390x`   | IBM System z                             |
| `linux/riscv64` | 64-bit RISC-V                            |

Native Chisel re-cuts have one narrower exception: `linux/arm/v6` is not
supported for images that use `/var/lib/chisel/manifest.wall`. See
[Ubuntu Chiseled Images](./chiseled-images.md#platforms-and-provenance).

:::note
Copa skips unsupported platforms such as `windows/amd64` and `linux/loong64` during automatic patching and lifecycle inspection. A pushed index or an OCI layout patched with `--input-oci-layout` preserves these platforms unchanged. Without a report, an image with no supported platforms is rejected before connecting to BuildKit.
:::

## Multi-Platform Patching Strategies

Copa offers several approaches for multi-platform patching, each optimized for different use cases:

### Report-Based Patching

Generate platform-specific vulnerability reports and patch only affected platforms:

```bash
# Generate reports for specific platforms
export IMAGE=docker.io/library/nginx:1.25.0
mkdir -p reports

# Create platform-specific reports
export PLATFORMS="linux/amd64 linux/arm64"
for platform in $PLATFORMS; do
  arch=$(echo $platform | cut -d'/' -f2 | sed 's/\//-/g')
  echo "Scanning $platform..."
  trivy image --pkg-types os --scanners vuln --ignore-unfixed \
    -f json -o reports/${arch}.json --image-src remote --platform $platform $IMAGE || \
    echo "Warning: Failed to scan $platform"
done

# Patch only platforms with reports
copa patch --image $IMAGE --report reports --tag nginx:1.25.0-patched
```

### Platform-Selective Patching

Target specific platforms:

```bash
# Patch only linux/amd64 and linux/arm64 platforms
# Rest of the platforms will be preserved unchanged
copa patch --image $IMAGE \
  --platform linux/amd64,linux/arm64 \
  --tag nginx:1.25.0-patched

# Patch all available platforms (default behavior)
copa patch --image $IMAGE --tag nginx:1.25.0-patched
```

### Comprehensive Patching

Update all platforms with the latest patches:

```bash
# Patch all platforms in the manifest list
copa patch --image $IMAGE --tag nginx:1.25.0-patched
```

### OCI Image Layouts

To patch a multi-platform image that is stored on disk as an OCI Image Layout, or to write the patched index to a layout with `--oci-dir`, see [OCI Image Layouts](./oci-layouts.md).

## Multi-Platform Command Reference

### Platform-Specific Flags

These flags are essential for multi-platform patching:

| Flag              | Description                                                     | Example                              |
| ----------------- | --------------------------------------------------------------- | ------------------------------------ |
| `--platform`      | Specifies which platforms to patch from manifest list           | `--platform linux/amd64,linux/arm64` |
| `--report`        | One report file or a directory of platform-specific reports      | `--report ./platform-reports/`       |
| `--ignore-errors` | Continue patching other platforms if one fails                  | `--ignore-errors`                    |
| `--push`          | Push all manifests and index/manifest list to registry          | `--push`                             |
| `--input-oci-layout` | Read the source image from a local [OCI Image Layout](./oci-layouts.md) | `--input-oci-layout ./input-layout`  |
| `--oci-dir`       | Export the patched image as an OCI layout directory (required with `--input-oci-layout`) | `--oci-dir ./output-directory`       |

## Multi-Platform Behavior

- **Automatic platform detection**: Copa automatically detects whether an image is multi-platform (Docker manifest list or OCI Index) or single-platform and handles them accordingly.

- **Single report**: If the report declares an image OS, it must match the target OS, even when the report omits the architecture. Reports without an image OS still work. You can specify one `--platform` that matches the reported architecture and variant. Otherwise, Copa uses the report metadata, falling back to the host's default Linux platform for named images.

- **Report directory**: Copa selects platforms from the reports and ignores `--platform`. For named images, it skips incompatible reports and preserves unsupported siblings. For OCI layout inputs, it rejects incompatible reports. Without a report, use `--platform` to select a subset of supported platforms.

- **Platform preservation**: When using `--platform`, only specified platforms are patched; others are preserved unchanged in a pushed index or an OCI layout.

- **VEX output**: `--output` writes one VEX document for the run, with one product per platform image Copa patched. Preserved and already up-to-date platforms are not included. See [VEX Output](output.md).

- **OCI layout export**: The `--oci-dir` flag creates a complete local OCI Image Layout containing the output index, patched platforms, and unchanged platform descriptors and blobs. Use it when not pushing to a registry. `--push` and `--oci-dir` cannot be used together.

- **Single-platform inputs**: A report directory can also be used with an ordinary single-manifest image. Copa patches its matching platform without claiming an original index.

- **Patch origin**: Newly patched OCI manifests and their image-config labels record `sh.copa.patch.origin.kind`, `sh.copa.patch.origin.name`, and `sh.copa.patch.origin.digest`. They identify the original non-Copa image that was patched: kind `image-ref`, its name, and the digest of the exact platform manifest. A patched index also records the original index when every output platform maps to it. Re-patching records the same original, so every generation points directly to it, when Copa can read that original: with your credentials only in the same repository as the image being patched, and anonymously from a public registry otherwise (see [Quick Start](quick-start.md)). These fields describe content identity, not authenticated provenance. Application-owned `org.opencontainers.image.base.*` metadata and unchanged platforms are left as they are. The `oci-layout` kind (a digest, an optional portable name, and never a local path) is reserved for OCI layout input; Copa doesn't produce it yet, so images patched from `--input-oci-layout` record no patch origin. On an older BuildKit server without image-blob support, a remote-only single-platform source can record its index digest. For the BuildKit frontend, see [patch origin metadata](docker-build.md#patch-origin-metadata).

  Copa validates the selected patch origins before patching. If a recorded original can't be recovered by its digest, or recovery fails during patching, Copa returns an error even with `--ignore-errors` and doesn't publish the final index; restore the original and retry. The exception is a recorded original in another repository that is not publicly readable: Copa can't read it without credentials the image doesn't carry, so it patches the image as supplied, from the layers recorded in the image when it can, and records no origin. Platform images exported before such a failure remain available. Images patched by older Copa versions carry only the `BaseImage` label; they are re-patched as before, with a warning and no origin.

- **Source access**: Multi-platform discovery and source capture require registry or local-daemon access from the Copa process, except with `--input-oci-layout`, which reads only the layout. Gateway-only capture through an authenticated BuildKit session supports single-platform patching, including one selected child of an index.

- **Normal local image loading**: Without `--push`, Copa loads the individually patched platform images into the local runtime, also when `--oci-dir` is set. Unchanged platforms remain available from the source registry but are not loaded locally. Images patched from `--input-oci-layout` are written only to the output layout.

- **No-report platform discovery**: In comprehensive no-report mode, Copa inspects the image. A single-platform image is patched as that discovered platform; otherwise the selected or discovered multi-platform set is used.

:::note
**Report-based vs. Platform-based patching:**

- With a report directory, only platforms with vulnerability reports are patched. Other platforms pass through unchanged in the pushed index or OCI layout.

- With one report file, Copa performs a single-platform patch. An optional single `--platform` value selects that platform explicitly; otherwise Copa uses the platform in the report metadata, falling back to the host's default Linux platform only when the report does not identify one.

- When using `--platform` without a report, only the specified platforms are patched, and others are preserved unchanged in the pushed index or OCI layout.

- When using neither flag, Copa patches all available platforms if the image is multi-platform.

:::

:::warning
Copa does not transfer source signatures or attestations to newly patched subjects or copy registry referrers to the new output. OCI layout export retains embedded attestation-manifest descriptors associated with unchanged platform manifests and their referenced blobs; it does not verify or renew those attestations.

Docker schema 2 manifests and manifest lists do not define OCI annotations; consumers may discard nonstandard annotation fields even if an exporter includes them. Patch-origin annotations are therefore guaranteed only for OCI manifests, OCI indexes, and OCI layouts; Copa does not silently convert Docker-format output to OCI.
:::

## Understanding the Results
 
After a multi-platform run, Copa prints a tabular summary so you can quickly see what happened for each platform. 
A typical example looks like (including a failure case):

```text
Multi-arch patch summary:
PLATFORM        STATUS   REFERENCE                                        MESSAGE
linux/amd64     Patched  docker.io/library/nginx:1.27.1-patched-amd64     Successfully patched image (linux/amd64)
linux/arm/v7    Patched  docker.io/library/nginx:1.27.1-patched-arm-v7    Successfully patched image (linux/arm/v7)
linux/arm64     Patched  docker.io/library/nginx:1.27.1-patched-arm64     Successfully patched image (linux/arm64)
linux/386       Error    -                                                Emulation is not enabled for platform linux/386
linux/mips64le  Patched  docker.io/library/nginx:1.27.1-patched-mips64le  Successfully patched image (linux/mips64le)
linux/ppc64le   Patched  docker.io/library/nginx:1.27.1-patched-ppc64le   Successfully patched image (linux/ppc64le)
linux/s390x     Patched  docker.io/library/nginx:1.27.1-patched-s390x     Successfully patched image (linux/s390x)
```
In this example, the linux/386 platform failed with Error because QEMU emulation is not enabled on the host.
If you see a similar error, follow the steps in [Cross-Platform Emulation Setup](#cross-platform-emulation-setup) to enable emulation and then rerun the patch.

## Cross-Platform Emulation Setup

When patching images for architectures different from your host machine (e.g., patching ARM64 images on an AMD64 host), Copa uses QEMU emulation through BuildKit.

### Why Emulation is Required

#### Package Manager Execution

- Copa executes package managers (`apt`, `yum`, `apk`, `zypper`) inside the target architecture environment
- Native binaries for foreign architectures cannot run without emulation
- QEMU provides transparent binary translation

#### Architecture Compatibility

- Ensures patches are applied correctly for the target architecture
- Prevents compatibility issues between different instruction sets
- Maintains image integrity across platforms

### Setup Requirements

#### Docker Desktop Users (macOS/Windows)

**No setup required** - QEMU emulation is pre-configured and ready to use.

#### Linux

QEMU static binaries must be registered with the kernel's `binfmt_misc` handler:

```bash
# Install QEMU emulation support
docker run --privileged --rm tonistiigi/binfmt --install all

# Verify installation
ls /proc/sys/fs/binfmt_misc/qemu-*
```

For more details, see [Docker's QEMU documentation](https://docs.docker.com/build/building/multi-platform/#qemu).

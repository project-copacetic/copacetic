---
title: Quick Start
---

This guide walks you through patching container vulnerabilities using Copa. You'll learn how to scan an image for vulnerabilities, apply security patches, and verify the results.

## What You'll Learn

- How to scan container images for OS-level vulnerabilities
- Two patching strategies: comprehensive vs. targeted patching
- How to verify successful patching and test patched images

## Prerequisites

Before you begin, ensure you have:

- **Copa CLI** - Follow the [installation guide](./installation.md) to build and install Copa
- **Container Runtime** - Copa supports both Docker and Podman:
  - **Docker** - Docker running with CLI installed ([installation guide](https://docs.docker.com/desktop/linux/install/#generic-installation-steps))
  - **Podman** - Podman running with CLI installed ([installation guide](https://podman.io/docs/installation))
- **BuildKit instance** - Copa auto-detects available instances in this order:
  1. Docker's built-in BuildKit (requires Docker v24.0+ with [containerd image store](https://docs.docker.com/storage/containerd/#enable-containerd-image-store-on-docker-engine) enabled for local images)
  2. Current buildx builder (create one with `docker buildx create --use`)
  3. BuildKit daemon at `/run/buildkit/buildkitd.sock` (see [custom addresses](custom-address.md) for examples)
- **Trivy CLI** (optional) - For vulnerability scanning ([installation guide](https://trivy.dev/docs/latest/getting-started/installation/))

:::info
For advanced BuildKit configurations, see [custom BuildKit addresses](custom-address.md).
:::

## Tutorial

This tutorial demonstrates patching the `nginx:1.26.3-bookworm` image, which is based on Debian 12 (bookworm) and contains numerous fixable OS vulnerabilities.

:::tip
This tutorial shows Docker commands, but Copa works with both Docker and Podman. Where Docker commands are shown, you can substitute `podman` for `docker` in most cases.
:::

### Step 1: Set up the Environment

First, set the image we'll be working with:

```bash
export IMAGE=docker.io/library/nginx:1.26.3-bookworm
```

:::tip

If you want to patch an image using the digest, you can specify the digest like this:

```bash
export IMAGE=docker.io/library/nginx@sha256:41b194461e4bae16f9b25d68b0976ed4735b89ca625c89aad88e1c1c3b7e8860
```

:::

Copa automatically detects and connects to an available BuildKit instance. If you need a specific instance, see [custom BuildKit addresses](custom-address.md).

### Step 2: Scan for Vulnerabilities

Scan the image to identify OS-level vulnerabilities:

```bash
trivy image --vuln-type os --ignore-unfixed $IMAGE
```

**Expected output** (exact counts change as new advisories are published):

```text
docker.io/library/nginx:1.26.3-bookworm (debian 12.10)
======================================================
Total: 306 (UNKNOWN: 11, LOW: 63, MEDIUM: 141, HIGH: 80, CRITICAL: 11)
```

### Step 3: Choose Your Patching Strategy

Copa offers two patching approaches:

#### Option A: Comprehensive Patching

Update all outdated packages to their latest versions:

```bash
copa patch -i $IMAGE --platform linux/amd64
```

`--platform` limits patching to the listed platforms and keeps the others unchanged. Without it, Copa patches every platform in the image. That needs QEMU emulation for platforms that differ from your host, and some of this image's platforms (such as `linux/arm/v5` and `linux/mips64le`) are not supported. Replace `linux/amd64` with your host platform if needed.

:::warning
This approach provides the most comprehensive security updates but may introduce compatibility issues. Always test patched images thoroughly before production use.
:::

#### Option B: Targeted Patching

Update only packages with known vulnerabilities:

1. Generate a vulnerability report:

   ```bash
   trivy image --vuln-type os --ignore-unfixed -f json -o nginx-report.json $IMAGE
   ```

2. (Optional) Preview the planned updates without modifying the image using `--dry-run`:

   ```bash
   copa patch -r nginx-report.json -i $IMAGE --dry-run
   ```

   Copa shows a summary in a terminal. Redirect stdout (`> plan.json`) for JSON: one object for a report file or an array for a report directory. The [preview](./app-level-patching.md#previewing-a-patch-plan-with---dry-run) uses the report without checking the remote image, so a planned update is not a verified fix.

3. Patch using the vulnerability report:

   ```bash
   copa patch -r nginx-report.json -i $IMAGE
   ```

:::note Ubuntu Chiseled images

Apt-less images with `/var/lib/dpkg/status` support both strategies. Native
images with `/var/lib/chisel/manifest.wall` support comprehensive patching only
and reject `--report`. See [Ubuntu Chiseled Images](./chiseled-images.md) before
patching either layout.

:::

Both methods create a new image tagged `nginx:1.26.3-bookworm-patched` in your local registry.

For local exports, Copa stores newly created patch layers with `--compression=uncompressed` by default so scanners can read the patched image reliably. Existing base layers are preserved in their original compression unless you use `--force-compression` to re-encode layers exported for patched platforms to the selected compression. Platforms preserved unchanged in a multi-platform OCI layout keep their original layer blobs and compression.

Patched OCI manifests also record `sh.copa.patch.origin.{kind,name,digest}` for the original non-Copa image selected for patching; indexes record a common original index when it can be established. Re-patching points to the same original image, and application-owned `org.opencontainers.image.base.*` metadata is preserved. An image built `FROM` a Copa output inherits these labels, but its own layers sit above the patch layers; Copa patches such an image as supplied, keeps its layers, and records it as the original. Copa recognizes its own patch layers by the history entries BuildKit adds for them, so an image built on a Copa output by a tool that writes no image history, such as a direct LLB client, is still re-patched from the recorded original, and such an image recorded as a patch origin is treated as a Copa output. Docker schema 2 does not define portable manifest annotations. Copa guarantees them only for OCI output and does not automatically convert Docker output; the origin tuple is also recorded in image-config labels.

When re-patching, Copa reads the original image named by `BaseImage` or the recorded origin with your registry credentials and local image store only when it is in the same repository as the image being patched. An original in another repository is read anonymously from its registry, over publicly routable addresses only, so only a public original is used; its layers are then read from the image being patched. On a BuildKit server without image layer-limit support, they are read from the original's registry instead, which the server must be able to reach. Patched images also record `sh.copa.patch.original.chainid` in their config: the OCI ChainID of the layers the patch was built on. When the image records no patch origin, a re-patch uses the ChainID to find those layers in the image itself without looking up the original; this also needs image layer-limit support. A recorded origin is still looked up first: when it is in another repository and that anonymous lookup fails, Copa then falls back to the ChainID, and when it is in the same repository and cannot be recovered, the re-patch fails even if the ChainID matches. A re-patched image normally consists of the original image's layers and one layer holding every patch applied so far, including the files earlier updates removed, so re-patching, even a tag in place, does not add a layer each time. Like the origin labels, this label identifies content, not authenticated provenance. When Copa can use neither, it patches the image as supplied and keeps its previous patch layer; patch the original image to remove it. BuildKit cannot export an update that rewrites a file without changing its size or modification time, because it takes such a file as unchanged; when Copa detects such a change while re-patching, it keeps the image's patch layers unsquashed if they export it, and otherwise fails rather than publish the old content.

:::tip

The image used in this tutorial is a multi-platform image containing many different platforms. To learn more about multi-platform patching, see [multi-platform patching](./multiplatform-patching.md) docs.

:::

### Step 4: Verify the Patch

Scan the patched image to confirm vulnerabilities were resolved:

```bash
trivy image --vuln-type os --ignore-unfixed $IMAGE-patched
```

**Expected output:**

```text
Report Summary

┌────────────────────────────────────────────────────────────────┬────────┬─────────────────┬─────────┐
│                             Target                             │  Type  │ Vulnerabilities │ Secrets │
├────────────────────────────────────────────────────────────────┼────────┼─────────────────┼─────────┤
│ docker.io/library/nginx:1.26.3-bookworm-patched (debian 12.10) │ debian │        0        │    -    │
└────────────────────────────────────────────────────────────────┴────────┴─────────────────┴─────────┘
```

:::note Ubuntu Chiseled verification

This Trivy verification works for apt-less Chiseled images that retain
`/var/lib/dpkg/status`. For native images that contain
`/var/lib/chisel/manifest.wall`, a zero-package or zero-vulnerability Trivy
result is not evidence that the image is current. Copa validates the replacement
manifest and managed filesystem; also run the patched application's normal
startup or smoke test before deployment.

:::

### Step 5: Test the Patched Image

Verify the patched image works correctly:

```bash
docker run -d --name test-nginx -p 8080:80 $IMAGE-patched
```

Test that nginx is responding:

```bash
curl -I http://localhost:8080
```

**Expected output:**

```text
HTTP/1.1 200 OK
Server: nginx/1.26.3
```

Clean up:

```bash
docker stop test-nginx && docker rm test-nginx
```

### Step 6: Inspect the Changes (Optional)

View the patch layer added by Copa:

```bash
# Using Docker
docker history $IMAGE-patched --format "table {{.ID}}\t{{.CreatedSince}}\t{{.Size}}\t{{.Comment}}"
```

The first entry shows the patch layer with security updates.

## Summary

You've successfully:

1. ✅ Scanned a container image for vulnerabilities
2. ✅ Applied security patches using Copa
3. ✅ Reviewed scanner results and tested the patched application
4. ✅ Learned about different patching strategies

The selected fixable package updates have been applied to
`nginx:1.26.3-bookworm-patched`. Review the scanner results appropriate to the image
layout and complete application testing before deployment.

## Next Steps

- Learn about [scanner plugins](./scanner-plugins.md) for custom vulnerability sources
- Explore [custom BuildKit configurations](./custom-address.md)
- Read [best practices](./best-practices.md) for production use
- Check out the [Copa Action](./github-action.md) for GitHub Action integration
- Check out the [Docker Extension](./docker-extension.md) for GUI-based patching

---
title: Docker Build Integration
---

The `copa generate` command enables you to leverage Docker's native build capabilities for patching container images. By producing a standard Docker build context, it allows you to use familiar `docker build` commands and options like `--push`, `--cache-from`, and `--output` that aren't available with `copa patch`. This integration with Docker's build system provides maximum flexibility for incorporating security patches into your existing container workflows.

## Overview

Instead of directly patching and pushing images like `copa patch`, the `generate` command produces a tar stream containing:

- A Dockerfile with instructions to apply the patch
- A patch layer directory with the security updates

This output can be piped directly to `docker build` or saved as a tar file for later use, giving you full control over the build process with all of Docker's advanced features.

## Key Advantages over `copa patch`

With `copa generate`, you can use any Docker build flag:

```bash
# Build and push with buildx
copa generate -i nginx:1.21.6 | docker buildx build -t myregistry.io/nginx:patched --push -

# Use build cache
copa generate -i nginx:1.21.6 | docker build --cache-from nginx:cache -t nginx:patched -

# Export to different formats
copa generate -i nginx:1.21.6 | docker build --output type=tar,dest=patched.tar -

# Set custom build arguments
copa generate -i nginx:1.21.6 | docker build --build-arg HTTP_PROXY=http://proxy:8080 -t nginx:patched -

# Specify target registry directly
copa generate -i nginx:1.21.6 | docker build -t myregistry.io/nginx:patched --push -
```

## Use Cases

The `copa generate` command is ideal for:

- **Docker Build Integration** - Use native Docker build flags and features not available in `copa patch`
- **Cross-platform Patching** - Generate a context for another platform with `--platform`
- **CI/CD Pipelines** - Integrate patches using standard Docker commands your team already knows
- **Build Cache Optimization** - Use Docker's layer caching mechanisms for faster builds
- **Air-gapped Environments** - Create patch contexts offline and apply them later
- **Custom Registries** - Push directly to any registry using Docker's native push capabilities

## Command Syntax

```bash
copa generate [flags]
```

### Flags

| Flag               | Short | Description                                                                                                                                                                                                             | Default             |
| ------------------ | ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| `--image`          | `-i`  | Application image name and tag to patch **(required)**                                                                                                                                                                  |                     |
| `--report`         | `-r`  | Vulnerability report file path (optional)                                                                                                                                                                               |                     |
| `--tag`            | `-t`  | Tag for the patched image                                                                                                                                                                                               |                     |
| `--tag-suffix`     |       | Suffix for the patched image (if no explicit --tag provided)                                                                                                                                                            | `patched`           |
| `--output-context` |       | Path to save the generated tar context (instead of stdout)                                                                                                                                                              | stdout              |
| `--scanner`        | `-s`  | Scanner that generated the report                                                                                                                                                                                       | `trivy`             |
| `--addr`           | `-a`  | Address of buildkitd service                                                                                                                                                                                            | local docker daemon |
| `--working-folder` | `-w`  | Working folder                                                                                                                                                                                                          | system temp folder  |
| `--timeout`        |       | Timeout for the operation                                                                                                                                                                                               | `5m`                |
| `--ignore-errors`  |       | Ignore errors during patching                                                                                                                                                                                           | `false`             |
| `--format`         | `-f`  | Output format for VEX document                                                                                                                                                                                          | `openvex`           |
| `--output`         | `-o`  | Output file path for VEX document                                                                                                                                                                                       |                     |
| `--platform`       |       | Platform to patch, such as `linux/arm64`. A build context is for one platform, so only one can be given. Valid platforms: `linux/amd64`, `linux/arm64`, `linux/riscv64`, `linux/ppc64le`, `linux/s390x`, `linux/386`, `linux/arm/v7`, `linux/arm/v6` | platform of the report, or else of the host |
| `--cacert`         |       | Absolute path to buildkitd CA certificate                                                                                                                                                                               |                     |
| `--cert`           |       | Absolute path to buildkit client certificate                                                                                                                                                                            |                     |
| `--key`            |       | Absolute path to buildkit client key                                                                                                                                                                                    |                     |

## Basic Usage

### Pipe to Docker Build

The most common usage is piping the generated context directly to `docker build`:

```bash
# Generate and immediately build the patched image
copa generate -i nginx:1.21.6 | docker build -t nginx:1.21.6-patched -
```

### Save to File

Save the build context for later use:

```bash
# Generate and save the build context
copa generate -i nginx:1.21.6 --output-context patch-context.tar

# Later, build the patched image
docker build -t nginx:1.21.6-patched - < patch-context.tar
```

### With Vulnerability Report

Use a specific vulnerability report for targeted patching:

```bash
# First, generate a vulnerability report
trivy image --vuln-type os --ignore-unfixed -f json -o nginx-report.json nginx:1.21.6

# Generate patch context using the report
copa generate -i nginx:1.21.6 -r nginx-report.json | docker build -t nginx:1.21.6-patched -
```

### With VEX Output

Generate a VEX (Vulnerability Exploitability eXchange) document alongside the patch context:

```bash
# Generate patch context and VEX document
copa generate -i nginx:1.21.6 -r nginx-report.json \
  -f openvex -o nginx-patched.vex.json \
  --output-context patch-context.tar

# Build the patched image
docker build -t nginx:1.21.6-patched - < patch-context.tar

# The VEX document can be used for compliance and attestation
cat nginx-patched.vex.json
```

**Note:** The VEX document generated by `copa generate` uses the image tag as the reference (e.g., `nginx:1.21.6-patched`), since the image digest is not available until after the Docker build completes. If you need the digest in your VEX document, use `copa patch` instead.

The product in the document is a package URL with the repository and tag as qualifiers, such as `pkg:oci/nginx?repository_url=docker.io%2Flibrary%2Fnginx&tag=1.21.6-patched`.

### For Another Platform

A build context patches one platform of an image: the one given with `--platform`, or else the platform of the report, or else the platform of the host. The report must be for the same platform. The generated Dockerfile pins that platform, so the build gives the same image wherever it runs:

```bash
trivy image --platform linux/arm64 -f json -o arm64.json nginx:1.21.6
copa generate -i nginx:1.21.6 -r arm64.json --platform linux/arm64 | docker build -t nginx:patched-arm64 -
```

To patch several platforms, generate and build a context for each and combine the images with `docker buildx imagetools create`, or use [`copa patch`](./multiplatform-patching.md). Do not pass several platforms to one `docker buildx build`.

## Build Context Structure

The generated tar file contains:

```text
├── Dockerfile              # Instructions to apply the patch
└── patch/                  # Directory with updated packages
    ├── usr/
    ├── lib/
    └── ...                 # Other patched files
```

### Generated Dockerfile

The Dockerfile in the build context looks like:

```dockerfile
FROM --platform=linux/amd64 nginx:1.21.6
COPY patch/ /
RUN ["/bin/rm", \
  "-rf", \
  "--", \
  "/usr/share/doc/libexample/changelog.old.gz"]
LABEL sh.copa.image.patched="2024-03-20T10:30:00Z"
```

The `RUN` instruction is present when the patch removes files, such as those of the old version of a package, because `COPY` can only add and replace files. It runs the image's own `rm`, as root, without a shell. If the image has no `rm`, as with distroless images, the instruction mounts one from `docker.io/library/busybox:stable-musl`, in a build stage for the platform of the patched image. The build then needs access to that image, and needs BuildKit. Nothing of it is left in the patched image. A file that becomes a directory, or the reverse, is removed before the `COPY`.

## Comparison with `copa patch`

| Feature                   | `copa patch`                     | `copa generate`               |
| ------------------------- | -------------------------------- | ----------------------------- |
| **Output**                | Patched image in registry/daemon | Build context tar stream      |
| **Registry Access**       | Required for push                | Not required                  |
| **Use Case**              | Direct patching                  | Pipeline integration          |
| **Flexibility**           | Less flexible                    | Highly flexible               |
| **Performance**           | Single operation                 | Can be parallelized           |
| **VEX Output**            | Yes (with image digest)          | Yes (with image tag only)     |
| **Docker Build Features** | Limited (no buildx flags)        | Full (all docker build flags) |

## Best Practices

### 1. Always Verify Output

When using stdout, ensure the output is valid before piping:

```bash
# Verify the context first
copa generate -i nginx:1.21.6 --output-context test.tar
tar -tf test.tar  # Check contents

# Then use in production
copa generate -i nginx:1.21.6 | docker build -t nginx:patched -
```

### 2. Handle TTY Detection

Copa refuses to write tar data to a terminal. Always redirect output:

```bash
# ❌ Wrong - outputs to terminal
copa generate -i nginx:1.21.6

# ✅ Correct - redirect to file or pipe
copa generate -i nginx:1.21.6 > patch.tar
copa generate -i nginx:1.21.6 | docker build -t nginx:patched -
```

### 3. Use Specific Reports for Reproducibility

For consistent results across environments:

```bash
# Generate report once
trivy image --vuln-type os -f json -o report.json nginx:1.21.6

# Use the same report for all patch generations
copa generate -i nginx:1.21.6 -r report.json --output-context patch.tar
```

### 4. Optimize for CI/CD

Cache generated contexts when possible:

```bash
# Generate context with cache key
CACHE_KEY=$(sha256sum report.json | cut -d' ' -f1)
CACHE_FILE="patch-cache/${CACHE_KEY}.tar"

if [ ! -f "$CACHE_FILE" ]; then
  copa generate -i nginx:1.21.6 -r report.json --output-context "$CACHE_FILE"
fi

docker build -t nginx:patched - < "$CACHE_FILE"
```

### Patch origin metadata

Frontend outputs record `sh.copa.patch.origin.{kind,name,digest}` in image-config labels and OCI manifest annotations. The tuple identifies the original non-Copa source resolved by BuildKit. For an index input, BuildKit can return the original index digest together with the selected platform config; the frontend preserves that source identity. When a BuildKit source policy converts the input to another image, content reads and the first-patch `BaseImage` and origin metadata use that policy-selected image. Both first and subsequent patches point directly to the same original source. Re-patching these outputs with the CLI preserves their recorded origin.

Application-owned `org.opencontainers.image.base.*` config labels remain unchanged. Legacy `BaseImage`-only images without a verified origin omit the origin tuple. Source resolution uses BuildKit's client authentication session. When the server supports image blob sources, immutable OCI-index and Docker manifest-list recovery uses that session as well. Older servers retain the compatibility recovery path, which requires the Copa process to access the original index.

## Troubleshooting

### "No local sources enabled" Error

This error from `docker build` indicates an invalid or empty build context:

```bash
# Check if copa generate succeeded
copa generate -i nginx:1.21.6 --output-context test.tar || echo "Generation failed"

# Verify tar contents
tar -tf test.tar
```

### Empty Patch Layer

If the image has no upgradable packages, Copa will log a message and return nothing:

```bash
# Copa will log when an image is already up-to-date
copa generate -i alpine:latest --output-context patch.tar
# Output: INFO[0005] Image is already up-to-date. No packages to upgrade.

# Resulting patch.tar will not be created.
```

### BuildKit Connection Issues

If BuildKit isn't detected automatically, specify the address:

```bash
# Use Docker's BuildKit
copa generate -i nginx:1.21.6 --addr docker://

# Use a specific buildx builder
docker buildx create --name copa-builder --use
copa generate -i nginx:1.21.6 --addr buildx://copa-builder
```

## Summary

The `copa generate` command provides a flexible way to integrate Copa's patching capabilities into any container build workflow. By producing standard Docker build contexts, it enables:

- Seamless CI/CD integration
- Offline patching workflows
- Custom build pipelines
- Parallel processing of multiple images

Whether you're automating security updates in production or integrating patches into complex build systems, `copa generate` offers the flexibility and control needed for enterprise container security.

## Next Steps

- Learn about [scanner plugins](./scanner-plugins.md) for custom vulnerability sources
- Explore [best practices](./best-practices.md) for production use
- Check out the [quick start guide](./quick-start.md) for basic Copa usage
- Read about [multi-platform patching](./multiplatform-patching.md) for complex images

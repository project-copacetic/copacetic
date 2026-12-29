---
title: BuildKit Frontend
---

Copa can be used as a [BuildKit frontend](https://docs.docker.com/build/buildkit/frontend/) to patch container images directly within BuildKit builds. This approach offers better integration with CI/CD pipelines and containerized workflows compared to the traditional CLI approach.

## Overview

The Copa BuildKit frontend leverages BuildKit's [gateway interface](https://github.com/moby/buildkit?tab=readme-ov-file#exploring-dockerfiles) to provide container vulnerability patching as a native BuildKit operation. This enables:

- **Containerized Patching**: No need to install Copa CLI on build machines
- **Build Context Integration**: Direct access to vulnerability reports and build artifacts
- **CI/CD Optimized**: Seamless integration with Docker Buildx, GitHub Actions, and other BuildKit-based tools
- **Progress Tracking**: Native BuildKit progress reporting during patch operations
- **Multi-platform Support**: Automatic handling of multi-architecture images

## Prerequisites

Before using the Copa BuildKit frontend, ensure you have:

- **BuildKit Instance**: Access to BuildKit via:
  - `buildctl` CLI tool; or
  - Docker Buildx (`docker buildx build`); or
  - BuildKit daemon running locally
- **Copa Frontend Image**: Available at `ghcr.io/project-copacetic/copacetic-frontend`
  - Use `:latest` for the most recent stable release
  - Use `:vX.Y.Z` (e.g., `:v0.13.0`) to pin to a specific Copa version
  - Frontend versions are aligned with Copa CLI releases
- **Vulnerability Scanner**: Trivy or another supported scanner for generating reports
- **Container Runtime**: Docker or Podman for image operations

## Basic Usage

### Docker Buildx (Recommended)

Docker Buildx provides the most seamless integration with existing Docker workflows:

```bash
# Create build context directory with reports
mkdir build-context

# Generate vulnerability report
trivy image --format json --output build-context/report.json nginx:1.21.6

# Set up buildx builder
docker buildx create --name copa-builder

# Patch using buildx
docker buildx build \
  --builder copa-builder \
  --build-arg BUILDKIT_SYNTAX=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --build-arg image=docker.io/library/nginx:1.21.6 \
  --build-arg report=report.json \
  --build-context report=./build-context \
  --output type=image,name=nginx:1.21.6-patched \
  -f /dev/null \
  ./build-context

# Clean up builder
docker buildx rm copa-builder
rm build-context/report.json
rmdir build-context
```

### BuildKit CLI Alternative

For environments without Docker Buildx, use the `buildctl` CLI directly:

```bash
# Create report context directory
mkdir reports

# Generate vulnerability report (same as above)
trivy image --format json --output reports/report.json nginx:1.21.6

# Patch using buildctl
buildctl build \
  --frontend=gateway.v0 \
  --opt source=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --opt image=docker.io/library/nginx:1.21.6 \
  --opt report=report.json \
  --opt scanner=trivy \
  --local report=./reports \
  --opt context:report=local:report \
  --output type=image,name=nginx:1.21.6-patched

# Clean up report
rm reports/report.json
rmdir reports
```

## Configuration Options

The Copa BuildKit frontend accepts the following options via `--build-arg` (or `--opt` in `buildctl`) flags:

### Required Options

| Option  | Description                   | Example        |
| ------- | ----------------------------- | -------------- |
| `image` | Base container image to patch | `nginx:1.21.6` |

### Report Options

| Option    | Description                                 | Default | Example                                |
| --------- | ------------------------------------------- | ------- | -------------------------------------- |
| `report`  | Path to vulnerability report within context | -       | `report.json` or `.` (for directories) |
| `scanner` | Vulnerability scanner type                  | `trivy` | `trivy`, `grype`                       |

### Platform Options

| Option     | Description                         | Default     | Example                   |
| ---------- | ----------------------------------- | ----------- | ------------------------- |
| `platform` | Target platform(s), comma-separated | Auto-detect | `linux/amd64,linux/arm64` |

### Output

BuildKit names and stores the patched image, so set its name with the build's `--output` (or `-t` with Docker Buildx). The frontend cannot write files next to the image. The CLI's `tag`, `suffix`, `output` and `format` options therefore have no effect here, and the build shows a warning if they are given. To get a VEX document, use the [Copa CLI](./output.md).

### Behavior Options

| Option           | Description                                                               | Default          | Example          |
| ---------------- | ------------------------------------------------------------------------- | ---------------- | ---------------- |
| `ignore-errors`  | Continue patching on non-critical errors, and return the image unpatched if none of the reported fixes can be applied or the report did not scan the selected packages | `false`          | `true`           |
| `chisel-release` | Native Chisel release name or path in the dedicated `chisel-release` build context | Target inference | `ubuntu-24.04`   |

### Ubuntu Chiseled images

For a native image containing `/var/lib/chisel/manifest.wall`, omit the report
option and run a comprehensive re-cut. Targeted native-manifest patching is not
supported. Apt-less images with a full `/var/lib/dpkg/status` file can use
either report mode or comprehensive mode, and ignore `chisel-release`. Native
community images without a usable `/etc/os-release` must provide an explicit
release override.

```bash
buildctl build \
  --frontend=gateway.v0 \
  --opt source=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --opt image=example.com/app:1.0 \
  --opt chisel-release=ubuntu-24.04 \
  --output type=image,name=example.com/app:1.0-patched
```

The BuildKit frontend rejects Git URL values for `chisel-release`. This
prevents a frontend caller from making the BuildKit worker fetch an arbitrary
network location. Use a named release or provide a release directory through
the dedicated `chisel-release` build context. Pinned HTTPS Git release sources
remain available through the Copa CLI and bulk configuration.

For a local release directory, add a dedicated context and refer to a path
within it:

```bash
buildctl build \
  --frontend=gateway.v0 \
  --opt source=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --opt image=example.com/app:1.0 \
  --local chisel-release=./releases/ubuntu-24.04 \
  --opt context:chisel-release=local:chisel-release \
  --opt chisel-release=. \
  --output type=image,name=example.com/app:1.0-patched
```

Docker Buildx users should select the frontend with a Dockerfile syntax
directive:

```dockerfile
# syntax=ghcr.io/project-copacetic/copacetic-frontend:latest
```

Then provide the named context and a path relative to it:

```bash
docker buildx build \
  --build-arg image=example.com/app:1.0 \
  --build-arg chisel-release=. \
  --build-context chisel-release=./releases/ubuntu-24.04 \
  --output type=image,name=example.com/app:1.0-patched \
  .
```

The `.` value is resolved inside the named `chisel-release` context. See
[Ubuntu Chiseled Images](./chiseled-images.md) for the complete support matrix
and archive limitations.

### Experimental Options

:::warning Experimental Features
These options are experimental and subject to change. Use with caution in production environments.
:::

| Option                 | Description                                                                                 | Default | Example              |
| ---------------------- | ------------------------------------------------------------------------------------------- | ------- | -------------------- |
| `pkg-types`            | Package types to patch, comma-separated list of `os` and `library`                         | `os`    | `os,library`         |
| `library-patch-level`  | Library patch level preference: `patch`, `minor`, or `major` (only when `library` is set)  | `patch` | `minor`              |
| `toolchain-patch-level` | Upgrade the Go compiler to fix Go stdlib vulnerabilities: `patch`, `minor`, or `major` (only when `library` is set). See [the `--toolchain-patch-level` flag](app-level-patching.md#the---toolchain-patch-level-flag) | unset | `patch` |

## Context Handling

The Copa frontend uses BuildKit's context system to access vulnerability reports and other build artifacts.

### Single Report File

For single-platform patching with one vulnerability report. The frontend reads the report in 8MB chunks, so reports of any size work:

```bash
# Directory structure
reports/
└── report.json

# Command
buildctl build \
  --opt report=report.json \
  --local report=./reports \
  --opt context:report=local:report \
  # ... other options
```

### Multi-platform Directory

For multi-platform patching with platform-specific reports:

```bash
# Directory structure
reports/
├── linux-amd64.json
├── linux-arm64.json
└── linux-arm-v7.json

# Command
buildctl build \
  --opt report=. \
  --opt platform=linux/amd64,linux/arm64,linux/arm/v7 \
  --local report=./reports \
  --opt context:report=local:report \
  # ... other options
```

:::note Platform Naming
Copa reads the `.json` files in the directory and uses each report for the platform it declares, whatever the file is named, and without the `platform` option patches the platforms the reports declare. A report that declares no platform is used for the platform its file name names, such as `linux-amd64.json` for `linux/amd64`, so a consistent naming convention is still recommended. A requested platform with no report is kept as supplied.
:::

## Advanced Examples

### Multi-platform Patching

Patch a multi-architecture image with platform-specific vulnerability reports:

```bash
# Create reports directory
mkdir reports

# Generate reports for each platform
trivy image --platform linux/amd64 --format json --output reports/linux-amd64.json nginx:1.21.6
trivy image --platform linux/arm64 --format json --output reports/linux-arm64.json nginx:1.21.6

# Patch all platforms
buildctl build \
  --frontend=gateway.v0 \
  --opt source=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --opt image=docker.io/library/nginx:1.21.6 \
  --opt report=. \
  --opt scanner=trivy \
  --opt platform=linux/amd64,linux/arm64 \
  --local report=./reports \
  --opt context:report=local:report \
  --output type=image,name=nginx:1.21.6-multiarch-patched

# Clean up reports
rm reports/linux-*.json
rmdir reports
```

### CI/CD Integration

Example GitHub Actions workflow:

```yaml
name: Patch Container Images
on: [push]

jobs:
  patch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: Install Trivy
        run: |
          curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

      - name: Generate vulnerability report
        run: |
          mkdir build-context
          trivy image --format json --output build-context/report.json nginx:1.21.6

      - name: Patch image with Copa frontend
        run: |
          docker buildx build \
            --build-arg BUILDKIT_SYNTAX=ghcr.io/project-copacetic/copacetic-frontend:v0.13.0 \
            --build-arg image=docker.io/library/nginx:1.21.6 \
            --build-arg report=report.json \
            --build-context report=./build-context \
            --output type=image,name=nginx:1.21.6-patched,push=true \
            -f /dev/null \
            ./build-context
```

### Custom BuildKit Address

Use with a specific BuildKit daemon:

```bash
# Connect to remote BuildKit
buildctl --addr tcp://buildkit-server:1234 build \
  --frontend=gateway.v0 \
  --opt source=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --opt image=docker.io/library/nginx:1.21.6 \
  --opt report=report.json \
  --local report=./reports \
  --opt context:report=local:report \
  --output type=image,name=nginx:1.21.6-patched
```

### Library Vulnerability Patching (Experimental)

:::warning Experimental Feature
Library patching features (`pkg-types` and `library-patch-level`) are experimental and may change in future releases. When using the Copa CLI, set `COPA_EXPERIMENTAL=1` to enable these options. The BuildKit frontend supports these options without requiring the environment variable - simply include them as `--build-arg` or `--opt` parameters.
:::

Patch both OS and library vulnerabilities with preferred update level:

```bash
# Create build context
mkdir build-context

# Generate comprehensive vulnerability report
trivy image --format json --output build-context/report.json myapp:latest

# Patch both OS and library vulnerabilities, preferring minor version updates for libraries
docker buildx build \
  --build-arg BUILDKIT_SYNTAX=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --build-arg image=myapp:latest \
  --build-arg report=report.json \
  --build-arg pkg-types=os,library \
  --build-arg library-patch-level=minor \
  --build-context report=./build-context \
  --output type=image,name=myapp:latest-patched \
  -f /dev/null \
  ./build-context

# Clean up report
rm build-context/report.json
rmdir build-context
```

:::note Library Patching

- The `pkg-types` option accepts comma-separated values: `os`, `library`, or `os,library`
- The `library-patch-level` option is only used when `library` is included in `pkg-types`
- Patch levels: `patch` (safest, minimal changes), `minor` (moderate changes), `major` (significant changes)

:::

### SBOM and Provenance Attestations

Since Copa runs as a standard BuildKit frontend, you can leverage BuildKit's native support for generating SBOM (Software Bill of Materials) and SLSA provenance attestations on patched images:

```bash
# Patch with SBOM and provenance attestations
docker buildx build \
  --build-arg BUILDKIT_SYNTAX=ghcr.io/project-copacetic/copacetic-frontend:latest \
  --build-arg image=docker.io/library/nginx:1.21.6 \
  --build-arg report=report.json \
  --build-context report=./build-context \
  --sbom=true \
  --provenance=true \
  --output type=image,name=nginx:1.21.6-patched,push=true \
  ./build-context
```

The patched image will include:

- **SPDX SBOM** (`https://spdx.dev/Document`) - A Software Bill of Materials listing all packages in the patched image
- **SLSA Provenance** (`https://slsa.dev/provenance/v0.2`) - Build attestation documenting how the image was produced

You can inspect the attestations using:

```bash
# View attestation manifest
docker buildx imagetools inspect <image> --raw | jq '.manifests'

# Or use cosign to verify
cosign verify-attestation --type slsaprovenance <image>
```

:::tip
SBOM and provenance attestations are generated by BuildKit, not by Copa itself. This means you get the same attestation capabilities as any other BuildKit-based build, with no additional configuration required from Copa.
:::

## Frontend vs CLI Comparison

| Aspect                 | BuildKit Frontend                      | Copa CLI                                                |
| ---------------------- | -------------------------------------- | ------------------------------------------------------- |
| **Installation**       | No local installation required         | Requires Copa binary installation                       |
| **Context Handling**   | Native BuildKit context support        | Manual file management                                  |
| **CI/CD Integration**  | Seamless with BuildKit-based workflows | Requires container or binary setup                      |
| **Progress Tracking**  | Native BuildKit progress reporting     | CLI output only                                         |
| **Caching**            | Leverages BuildKit's caching layers    | Limited caching support                                 |
| **Multi-platform**     | Automatic platform detection           | Automatic when using report directory, manual otherwise |
| **Resource Isolation** | Runs in isolated BuildKit containers   | Uses local system resources                             |

### When to Use Each Approach

**Use BuildKit Frontend when:**

- Integrating with CI/CD pipelines
- Building containerized applications
- Working with multi-platform images
- Want native BuildKit progress and caching
- Prefer not installing additional CLI tools

**Use Copa CLI when:**

- Interactive development and debugging
- Simple one-off patching tasks
- Need fine-grained control over the process
- Working outside containerized environments

## Troubleshooting

### Common Issues

**Frontend image not found:**

```bash
# Error: failed to resolve frontend image
# Solution: Verify frontend image reference
# For Docker Buildx:
--build-arg BUILDKIT_SYNTAX=ghcr.io/project-copacetic/copacetic-frontend:latest
# For buildctl:
--opt source=ghcr.io/project-copacetic/copacetic-frontend:latest
```

**Context not found:**

```bash
# Error: failed to read report from context
# Solution: Ensure report context is properly mounted
# For Docker Buildx:
--build-arg report=report.json \
--build-context report=./build-context
# For buildctl:
--local report=./reports \
--opt context:report=local:report
```

**Platform mismatch:**

```bash
# Error: no report found for platform
# Solution: Check platform-specific report file naming
# Expected: linux-amd64.json for linux/amd64 platform
```

**Duplicate platform reports:**

```bash
# Error: reports <a> and <b> both describe platform linux/amd64
# Solution: Keep one report per platform in the report directory
```

**BuildKit connection issues:**

```bash
# Error: failed to dial buildkit daemon
# Solution: Check BuildKit daemon status
docker ps | grep buildkitd
# or
buildctl debug workers
```

## Next Steps

- Learn about [Multi-Platform Patching](multiplatform-patching.md) strategies
- Explore [Custom BuildKit Addresses](custom-address.md) for advanced setups
- Check out the [Copa GitHub Action](github-action.md) for automated workflows
- Review [Output Formats](output.md) for VEX document generation

:::tip
The BuildKit frontend automatically inherits your BuildKit configuration, including registry authentication, network settings, and caching policies. No additional setup is required for most environments.
:::

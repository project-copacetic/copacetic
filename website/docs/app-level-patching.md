---
title: App-Level Patching
---

:::warning Experimental Feature
App-level patching is an experimental feature that requires setting the `COPA_EXPERIMENTAL=1` environment variable to enable. This feature is under active development, and future releases may introduce breaking changes. Feedback is welcome!
:::

Copa supports patching application-level dependencies, such as Python packages, Node.js packages, Go modules/binaries, and .NET NuGet packages, in addition to operating system packages. This feature allows you to update vulnerable libraries and packages in various programming language ecosystems.

:::caution Private registry limitation
App-level patching currently expects public source and package registries. Docker/BuildKit registry authentication can authenticate image pulls and pushes, but Copa does not yet pass credentials to git source clones or package-manager downloads for private Go, npm, PyPI, or NuGet sources.
:::

## Overview

App-level patching works by scanning and updating application dependencies found in your container images. Unlike OS-level patching which updates system packages, app-level patching focuses on:

- Python packages (`pip` is the supported package manager)
- Node.js packages (`npm` is the supported package manager, for both user applications and globally-installed packages)
- Go modules and binaries (`go.mod` files, vendor directories, and Go binary rebuilds are supported)
- .NET packages (runtime DLL and `*.deps.json` patching)

Please note that app-level patching requires scanner results that identify vulnerabilities in application libraries.

## Package Type Filtering

Copa supports filtering between different types of packages using the `--pkg-types` flag:

```bash
# Patch only OS packages (default)
copa patch -i $IMAGE --pkg-types os ...

# Patch only library/app-level packages
copa patch -i $IMAGE --pkg-types library ...

# Patch both OS and library packages
copa patch -i $IMAGE --pkg-types os,library ...
```

### Package Type Options

- `os`: Operating system packages (APT, YUM, APK, etc.). This is the default behavior if no `--pkg-types` flag is specified.
- `library`: Application-level packages (Python, Node.js, Go, etc.)
- `os,library`: Both types

This filtering is particularly useful when you want to:

- Apply different patch policies to OS vs. application dependencies
- Separate OS security updates from application updates
- Reduce the scope of changes in production environments

## Patch Level Control

Copa allows you to control how aggressively application-level packages are updated based on their versioning. This is particularly useful for managing compatibility and stability in your applications. The `--library-patch-level` flag determines the maximum version bump allowed for library updates:

```bash
# Only apply patch-level updates (e.g., 2.6.0 → 2.6.1)
copa patch -i $IMAGE --pkg-types library --library-patch-level patch ...

# Allow minor version updates (e.g., 2.6.0 → 2.7.0, prefer 2.6.1)
copa patch -i $IMAGE --pkg-types library --library-patch-level minor ...

# Allow major version updates (e.g., 2.6.0 → 3.0.0, prefer 2.6.1)
copa patch -i $IMAGE --pkg-types library --library-patch-level major ...
```

Please note that the `--library-patch-level` flag requires the `--pkg-types library` option to be set. Default behavior is `patch` level if not specified.

With a [scanner plugin](./scanner-plugins.md) report, Copa applies the patch level only when you set `--library-patch-level`. Otherwise it installs the fixed versions the plugin reports, and uses `patch` only for a package whose fixed version lists several versions (such as `2.6.1, 2.7.0`).

### Patch Level Behavior

Copa chooses the lowest allowed version that fixes the most reported advisories. A scanner can list alternative fixes on several release lines for one advisory. Copa checks each advisory against the fix on the selected version’s closest release line.

For pre-1.0 packages, changing the minor version (for example, `0.37.4` → `0.59.1`) or changing a `0.0.z` version requires `--library-patch-level major`. This includes Go modules such as `golang.org/x/crypto` when the fix crosses minor versions. A patch within a stable minor line such as `0.37.4` → `0.37.7` remains eligible at `patch`.

#### `patch` Level (Recommended)

- **Allows**: `2.6.0` → `2.6.1`, `2.6.2`, etc.
- **Blocks**: `2.6.0` → `2.7.0` or `3.0.0`
- **Use case**: Conservative updates, minimal risk of breaking changes

#### `minor` Level

- **Allows**: `2.6.0` → `2.6.1` (preferred) or `2.7.0`
- **Blocks**: `2.6.0` → `3.0.0`
- **Preference**: If both versions fix the same advisories, Copa chooses `2.6.1`. If only `2.7.0` covers another advisory too, Copa chooses `2.7.0`.
- **Use case**: Moderate updates, some new features acceptable

#### `major` Level

- **Allows**: Any version update
- **Preference**: Maximize advisory coverage, then prefer the smallest version change.
- **Example**: If both `2.6.1` and `2.7.0` fix the same advisories, Copa chooses `2.6.1`.
- **Use case**: Maximize advisory coverage when you can test broader compatibility changes

:::warning
Please note that `copa` does not guarantee compatibility with all versions. The patch level only controls the maximum version bump allowed. Always test your application after patching.
:::

### Special Package Handling

Some packages have special handling due to their nature:

- **certifi**: Always updated to the latest version regardless of patch level setting

## Usage Examples

To use app-level patching, you need to have a scanner result file that contains vulnerabilities for application-level packages. Below is an example of how to scan a Python image and then apply patches using Copa.

```bash
export COPA_EXPERIMENTAL=1
export IMAGE=python:3.11.0

# Scan for Python package vulnerabilities
trivy image --vuln-type os,library --ignore-unfixed -f json -o python-scan.json $IMAGE
```

### Basic Usage

```bash
# Apply patch-level Python package updates only
copa patch \
    -i $IMAGE \
    -r python-scan.json \
    --pkg-types os,library \
    --library-patch-level patch
```

### Ignoring Errors

Sometimes, certain packages may not be compatible with the patching process or may not have available updates. In such cases, you can use the `--ignore-errors` flag to allow Copa to continue patching other packages even if some fail. This is useful in environments where you want to apply as many updates as possible without failing the entire patching process.

```bash
# Apply patch-level Python package updates, ignoring errors
copa patch \
    -i $IMAGE \
    -r python-scan.json \
    --pkg-types os,library \
    --library-patch-level major \
    --ignore-errors
```

## Limitations

Due to the nature of app-level patching, it may not be as comprehensive as OS-level patching. Some known limitations are:

### Python

#### Dependency Resolution

Copa installs the selected versions without automatically upgrading their dependencies. It checks runtime requirements before accepting the result. For an explicit system site-packages directory, if some updates require missing or incompatible dependencies, Copa retries the remaining updates once from the original image and reports the excluded packages as skipped. If validation still fails, Copa discards the candidate.

#### Python Version Compatibility

Copa compares installed package inventories before and after an update. It rejects unexpected additions, removals, version changes and downgrades. When it stages wheels in a separate tooling image, Copa checks their platform tags against the target architecture and libc. If it cannot establish native compatibility, it rejects the batch. Pure-Python wheels do not require a libc match. These checks do not prove that a package will import or behave correctly at runtime.

#### Testing and Validation

Due to the nature of app-level patching, it is _highly recommended_ to thoroughly test your application after applying updates. Copa does not perform any automated testing or validation of the patched application, so you should ensure that your application functions correctly with the updated dependencies.

#### Non Existent Versions

Trivy provides vulnerability data for Python dependencies using [GitHub Security Advisories](https://github.com/advisories) (GHSA). However, it does not check whether the patched version exists in the [Python Package Index](https://pypi.org) (PyPI). For example, [`GHSA-3749-ghw9-m3mg`](https://github.com/advisories/GHSA-3749-ghw9-m3mg) contains a vulnerability for torch package, but the patched version `2.0.2.7.1-rc1` does not exist in PyPI at the time of this writing.

#### Virtual Environment and Package Manager Support

When the target interpreter owns the reported system package directory, Copa uses its pip to regenerate console commands. If the tooling fallback encounters a package that supplies console commands, it rejects the update because the correct launcher path cannot be guaranteed.

Copa supports packages managed by `pip`, including virtual environments identified by the report. It does not manage environments through Conda or Poetry. With `--ignore-errors`, Copa retains the prior state for a failed batch and reports its packages as unpatched.

#### Replacing PyPI

Copa does not support replacing the default [Python Package Index](https://pypi.org) (PyPI) with a custom index or mirror at this time. This means that all package updates are fetched from the official PyPI repository, which may not be suitable for all environments, especially those with strict network policies or private package registries.

### Node.js

Copa supports patching Node.js applications and globally-installed npm packages. When scanning an image for vulnerabilities, Copa will:

1. **User Applications**: Detect and patch packages defined in `package.json` files.
2. **Global Packages**: Detect and patch globally-installed npm packages (e.g., `eslint`, `typescript`, etc.).

#### Usage Example

```bash
export COPA_EXPERIMENTAL=1
export IMAGE=node:18

# Scan for Node.js package vulnerabilities
trivy image --vuln-type os,library --ignore-unfixed -f json -o nodejs-scan.json $IMAGE

# Apply patch-level Node.js package updates
copa patch \
    -i $IMAGE \
    -r nodejs-scan.json \
    --pkg-types os,library \
    --library-patch-level patch
```

#### Node.js Limitations

Copa uses each dependency’s `pkgPath` to locate it under `node_modules`. A missing or unusable path stops patching by default. With `--ignore-errors`, Copa reports the affected package as unpatched and continues.

A `package.json` outside `node_modules` identifies the application itself. Copa reports the application as unpatched and continues patching its dependencies. To update the application itself, use an image with a fixed application version.

##### Node.js Dependency Resolution

Copa stages replacement tarballs together and checks the dependency tree before applying them. A replacement that would break the tree is reported as unpatched. When the image lacks npm, Copa uses a tooling container to stage the same checks and copies only the verified package directories back into the image.

##### Patching Core Tooling (npm, corepack)

Attempting to patch the `npm` package manager itself is an unsupported edge case. The `npm` project has internal dependencies that are not available on the public registry, which causes the `npm install` process to fail. To ensure stability and prevent hangs, Copa's patching logic is configured to automatically **skip patching `npm` and `corepack`** when they are detected as globally-installed packages.

##### Node.js Package Manager Support

Currently, only `npm` is supported. Other Node.js package managers like `yarn` or `pnpm` are not supported at this time.

##### Incompatible Project Setups

The patching process is designed for standard `npm`-based projects. Images built with other package managers or non-standard project structures will likely fail to patch. Known incompatibilities include:

- **Projects using `yarn` or `pnpm`:** These package managers have different dependency resolution mechanisms and file structures (e.g., `yarn.lock`, `.pnp.cjs`).
- **Projects using `patch:` protocol:** Some projects apply custom patches to their dependencies using a `patch:` directive. The `npm` version in most containers does not support this protocol, causing an `EUNSUPPORTEDPROTOCOL` error.
- **Non-standard project structures:** Some frameworks, like Meteor, bundle dependencies in a way that doesn't follow the standard single `package.json` at the project root. This can confuse the application detection logic.

##### Node.js Native Modules

Copa does not run package installation scripts to rebuild native bindings. It rejects a replacement if it would remove an existing package-owned `.node` file, including a symlink to a binding. Copa also rejects package-owned directory symlinks because it cannot verify the bindings behind them. Nested `node_modules` directories belong to separate packages and are excluded from this check. A matching filename does not guarantee ABI compatibility. Test native modules in the patched image.

###### Node.js Testing and Validation

As with Python packages, it is *highly recommended* to thoroughly test your Node.js application after applying updates. Copa does not perform automated testing or validation of the patched application.

### Go

Copa supports patching Go module dependencies defined in `go.mod` files. When scanning an image for vulnerabilities, Copa will:

1. **Go Modules**: Detect and patch module dependencies defined in `go.mod` files
2. **Workspaces**: Support Go 1.18+ multi-module workspaces (`go.work` files)
3. **Vendor Directories**: Automatically update `vendor/` directories when present

#### Usage Example

```bash
export COPA_EXPERIMENTAL=1
export IMAGE=golang:1.23

# Scan for Go module vulnerabilities
trivy image --vuln-type os,library --ignore-unfixed -f json -o go-scan.json $IMAGE

# Apply patch-level Go module updates
copa patch \
    -i $IMAGE \
    -r go-scan.json \
    --pkg-types os,library \
    --library-patch-level patch
```

#### Go Limitations

##### Compiled Binary Limitations

**Source module reports**: A `gomod` finding updates source metadata only. To patch an executable, include a `gobinary` finding with its path (see [Go binary rebuilding](#experimental-go-binary-rebuilding)). For module-only reports:

- **What Copa Does**: Updates `go.mod` and `go.sum` with fixed dependency versions
- **What Copa Doesn't Do**: Rebuild compiled binaries to include the fixed dependencies
- **Impact**: If your image contains a compiled Go binary, the binary will still contain vulnerable code even after Copa updates the module files

**Workflow for Compiled Binaries**:
1. Use Copa to update `go.mod` and `go.sum`
2. Extract the updated files from the patched image
3. Rebuild your Go application with the updated dependencies
4. Create a new image with the rebuilt binary

**Example**:
```bash
# Step 1: Patch the image (updates go.mod/go.sum only)
copa patch -i myapp:1.0 -r scan.json --pkg-types library -t myapp:1.0-patched

# Step 2: Extract updated module files
docker run --rm myapp:1.0-patched cat /app/go.mod > go.mod
docker run --rm myapp:1.0-patched cat /app/go.sum > go.sum

# Step 3: Rebuild your application
go build -o myapp ./cmd/myapp

# Step 4: Create new image with rebuilt binary
docker build -t myapp:1.0-fully-patched .
```

##### Go Module Detection

Copa searches for `go.mod` files in common Go project locations:
- `/app`
- `/go/src`
- `/usr/src/app`
- `/workspace`
- `/src`
- `/opt/app`

If your Go modules are in non-standard locations, Copa may not detect them automatically.

##### Dependency Resolution

Copa does not perform full dependency resolution for Go modules. It relies on `go get` and `go mod tidy` to handle dependency resolution, which may result in:

- Updated transitive dependencies beyond the explicitly patched modules
- Potential version conflicts if modules have strict version requirements
- Changes to `go.sum` that include dependencies not directly related to the vulnerability fixes

##### Go Version Compatibility

Copa does not check whether the updated Go modules are compatible with the Go version in the image. Module updates that require a newer Go version may fail to build or cause errors.

##### Replace Directives

Copa preserves existing `replace` directives in `go.mod` files during patching. However:

- New `replace` directives are not added automatically
- Conflicts between `replace` directives and vulnerability fixes are not automatically resolved
- Manual intervention may be required if a `replace` directive points to a vulnerable version

##### Tooling Container Strategy

When the Go toolchain is not present in the target image (e.g., distroless images):

- Copa uses a `golang:X.Y-alpine` tooling container to perform updates
- The Go version is detected from the image or defaults to Go 1.23
- Module files are copied to the tooling container, updated, and copied back
- This strategy only updates module files, not compiled binaries

##### Testing and Validation

Due to the limitations with compiled binaries and dependency resolution, it is **highly recommended** to:

1. Thoroughly test your application after applying updates
2. Verify that the updated modules are compatible with your Go version
3. Check that `go.sum` changes are expected and legitimate
4. Rebuild and test compiled binaries before deploying to production

Copa does not perform automated testing or validation of the patched application.

#### Experimental: Go Binary Rebuilding

:::warning Advanced Experimental Feature
Go binary rebuilding is an experimental feature that requires `COPA_EXPERIMENTAL=1`. This feature attempts to automatically rebuild Go binaries with updated dependencies using information from SLSA provenance and/or embedded build info (VCS metadata).
:::

Copa has experimental support for automatically rebuilding Go binaries with patched dependencies. This feature addresses the main limitation of Go module patching by rebuilding the actual compiled binary, not just updating module files.

##### Enabling Binary Rebuild

```bash
export COPA_EXPERIMENTAL=1

# Patch Go binaries with dependency updates
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library

# Also fix Go stdlib vulnerabilities by upgrading the Go compiler
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library \
    --toolchain-patch-level

# Provide source repo for stripped binaries (no embedded VCS info)
# Note: --go-vcs-url is experimental and requires COPA_EXPERIMENTAL=1
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library \
    --go-vcs-url https://github.com/org/repo@v1.2.3
```

##### The `--toolchain-patch-level` Flag

By default, Copa only updates third-party Go module dependencies. The `--toolchain-patch-level` flag additionally rebuilds binaries using a newer Go compiler to fix vulnerabilities in the Go standard library (`stdlib`).

When specified without a value, `--toolchain-patch-level` defaults to `patch`, meaning Copa will upgrade the Go compiler to the latest patch release within the same minor version (e.g., Go 1.23.0 -> 1.23.10). You can also specify `minor` or `major` for broader upgrades.

The toolchain policy is independent of `--library-patch-level`. For example, a `stdlib` fix requiring Go 1.24.1 on Go 1.23.0 is skipped at `patch` even if `--library-patch-level minor` is set. Use `--toolchain-patch-level=minor` to allow that fix without widening the library policy. With an explicit toolchain level, Copa checks the compiler version in the rebuilt executable and rejects an out-of-policy build.

```bash
# Fix both dependency and stdlib vulnerabilities (defaults to patch level)
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library \
    --toolchain-patch-level

# Explicitly specify the patch level
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library \
    --toolchain-patch-level=minor
```

##### How Binary Rebuilding Works

Copa analyzes Go binaries in the image and rebuilds them using embedded build metadata:

1. **Binary detection**: Runs `go version -m` on each reported executable to extract embedded build metadata (module path, dependency versions, build flags, VCS info)
2. **Source derivation**: Derives the source repository URL from the module path (e.g., `github.com/example/repo`), with built-in mappings for vanity imports (`k8s.io`, `golang.org/x`, `cloud.google.com/go`, `go.uber.org`, `go.etcd.io`, `go.opentelemetry.io`, `google.golang.org/grpc`, `google.golang.org/protobuf`)
3. **Source resolution**: Resolves the git ref to clone using a 4-step fallback chain (see [Source Resolution Chain](#source-resolution-chain) below)
4. **Build reconstruction**: Reconstructs build flags from the embedded build settings (`-ldflags`, `-tags`, `CGO_ENABLED`, etc.)
5. **Dependency update**: Sets the requested module versions for that executable together and runs `go mod tidy -e`
6. **Main package discovery**: Locates the main package in the cloned source using multiple strategies (explicit path, `cmd/` directory, binary name matching)
7. **Rebuild and verify**: Re-reads the executable at the original path. Copa checks the requested module and compiler versions, rejects dependency downgrades, and compares observed build settings including `GOOS`, `GOARCH`, CGO, build tags, build mode and architecture options. When `--go-vcs-url` supplies missing build metadata, Copa cannot compare the original flags. It still requires the reported path to resolve to an existing regular file in the input image and verifies versions after rebuilding. A stale report cannot use this fallback to create a new executable.

**FIPS settings**: When original build metadata is available, Copa preserves the recorded `GOFIPS140` selection and rejects a rebuild if that setting or the `fips140` default in `DefaultGODEBUG` changes. An omitted value counts as `off`. If the selected compiler lacks the requested snapshot, the rebuild fails rather than silently switching modes. Changes to other existing `DefaultGODEBUG` settings produce warnings. These checks compare embedded settings, not runtime overrides or certification status.

For Go binaries, the library patch level also applies to indirect dependencies whose versions Copa can compare before and after the rebuild. For example, if a gRPC update pulls `google.golang.org/api` from `v0.136.0` to `v0.264.0`, Copa rejects that binary at `minor` even when the report lists only gRPC. A narrower `patch` plan may still fix other dependencies without pulling in that change.

##### Source Resolution Chain

Copa resolves where to clone source code using a 4-step fallback chain. Each step is tried in order; the first success wins:

| Priority | Method | When it fires |
|---|---|---|
| 1 | `--go-vcs-url` override | User explicitly provides `repo@ref` (requires `COPA_EXPERIMENTAL=1`) |
| 2 | VCS commit from binary | Binary has embedded `vcs.revision` |
| 3 | OCI source label | Image has `org.opencontainers.image.source` label pointing at a trusted host, combined with a semver-like image tag |
| 4 | Image tag heuristic | No VCS info and no usable label, but image has a semver-like tag (e.g., `v1.2.3`) |

**Step 1: `--go-vcs-url` override** — Highest priority. The user provides the source repository and git ref directly. Useful for stripped binaries where neither VCS metadata nor tag heuristic works (e.g., the Docker Hub image name doesn't match the GitHub org). This flag is gated behind `COPA_EXPERIMENTAL=1` along with the rest of the library/application patching workflow.

```bash
# Format: repo@ref
copa patch -i calico/node:v3.31.4 --pkg-types library \
    --go-vcs-url https://github.com/projectcalico/calico@v3.31.4
```

**Step 2: VCS commit from binary** — If the binary has `vcs.revision` embedded (the default since Go 1.18 when `.git` is present at build time), Copa clones the source at the exact commit. This is the most precise method.

**Step 3: OCI source label** — If the image carries an `org.opencontainers.image.source` annotation pointing at a trusted source host, Copa uses the label URL as the repository and the image's semver-like tag as the git ref. Images without a semver-like tag, or with a label URL on an untrusted host, fall through to step 4.

**Step 4: Image tag heuristic** — When VCS info is missing, Copa extracts the tag from the image reference (e.g., `prometheus:v3.9.1` → `v3.9.1`) and tries it as a git ref. This works for the common convention where image tags match git tags.

If all four steps fail, Copa falls back to generating a synthetic `go.mod` from the binary's embedded dependency list, which may produce a partial rebuild.

##### Recommended: Embed VCS Metadata

While Copa now has fallbacks for stripped binaries, embedding VCS metadata remains the recommended approach for the most reliable rebuilds. The Go toolchain automatically embeds VCS metadata when building inside a git repository (default since Go 1.18).

**Use a multi-stage build with `.git` in the builder stage.** The `.git` directory is only needed during compilation and never ends up in the final image:

```dockerfile
# GOOD: Multi-stage build preserves VCS metadata at zero cost
FROM golang:1.23 AS builder
COPY .git /src/.git
COPY . /src
WORKDIR /src
RUN go build -o /app ./cmd/myapp

FROM gcr.io/distroless/static
COPY --from=builder /app /app
# Final image has no .git, but the binary has VCS info embedded
```

You can verify whether a binary has VCS info embedded:

```bash
go version -m /path/to/binary | grep vcs
# Expected output:
#   build   vcs=git
#   build   vcs.revision=abc123...
#   build   vcs.time=2024-01-01T00:00:00Z
```

##### Binary Rebuild Requirements

- **Source resolution**: At least one of: `--go-vcs-url` override, embedded `vcs.revision`, or a semver-like image tag that matches a git tag
- **Public source repository**: Source code must be accessible on GitHub at the resolved commit/tag
- **Standard Go build**: The binary must be buildable with the standard Go toolchain

##### Binary Rebuild Limitations

1. **Source resolution failure**: If the binary has no VCS metadata, the image has no usable tag, and no `--go-vcs-url` is provided, Copa falls back to a synthetic `go.mod` which may produce incomplete rebuilds.

2. **Private repositories**: Currently only public GitHub repositories are supported for source cloning.

3. **Complex builds**: Multi-stage Dockerfiles, custom build scripts, and CGO-dependent builds may not rebuild correctly. Copa checks recorded `CGO_CFLAGS`, `CGO_CPPFLAGS`, `CGO_CXXFLAGS` and `CGO_LDFLAGS` rather than passing them to the build. It rejects the rebuilt binary if those flags change or disappear.

4. **Monorepo builds**: Images containing multiple binaries from the same repository may have binaries at non-standard source locations. Copa uses a multi-strategy discovery approach but may not find all main packages.

5. **Vanity import resolution**: While Copa handles common vanity imports (`k8s.io`, `golang.org/x`, `cloud.google.com/go`, `go.uber.org`, `go.etcd.io`, `go.opentelemetry.io`, `google.golang.org/grpc`, `google.golang.org/protobuf`), other custom vanity import paths may not resolve correctly. Use `--go-vcs-url` as a workaround.

6. **Build reproducibility**: Rebuilt binaries may differ from originals due to timestamps, Go version differences, or non-deterministic build steps.

7. **Multi-binary images**: Copa can keep a successful rebuild even when another executable cannot be rebuilt. Two paths can point to the same file through a symlink. In that case, Copa rechecks the earlier path and discards the later rebuild if it would invalidate a verified fix. OpenVEX uses the versions verified in the accepted image.

##### Example with Binary Rebuild

```bash
export COPA_EXPERIMENTAL=1

# Scan for vulnerabilities
export IMAGE=ghcr.io/kubereboot/kured:v1.13.1
trivy image --vuln-type library --ignore-unfixed -f json -o scan.json $IMAGE

# Patch with binary rebuilding + stdlib upgrade
copa patch \
    -i $IMAGE \
    -r scan.json \
    --pkg-types library \
    --toolchain-patch-level \
    -t patched

# Verify the patched binary
trivy image patched --vuln-type library
```

##### Rebuild Strategy Logging

Copa logs detailed information for each binary during patching:

```text
INFO Using rebuild strategy: heuristic
INFO   Build info: Go 1.22.0, module: github.com/example/repo, CGO: false
INFO   Source: github.com/example/repo @ abc123
INFO   Will update golang.org/x/net to v0.33.0
```

When using the image tag heuristic (no VCS metadata):

```text
INFO Cloning source using image tag fallback https://github.com/example/repo @ v1.2.3
```

When using `--go-vcs-url`:

```text
INFO Using --go-vcs-url override: https://github.com/org/repo @ v1.2.3
```

When all resolution methods fail:

```text
WARN   Binary /usr/bin/mybinary has no VCS commit info (likely built without .git directory).
       Source clone will not be possible; rebuild may fail.
```

#### Tolerance for broken upstream go.mod

When patching Go binaries, copa runs `go mod tidy -e` (rather than the
stricter `go mod tidy`) after applying the requested module version
bumps. The `-e` flag instructs the Go toolchain to continue past
errors loading packages that are unrelated to the CVE patch — a common
situation when upstream projects ship a `go.mod` that does not survive
a fresh tidy under a modern Go toolchain. Copa checks the resulting binary metadata. Rescan and run application tests before deploying the image.

### .NET

Copa supports patching .NET applications by replacing vulnerable DLLs in-place. This approach works for both SDK-based images and runtime-only images using the same flags as noted above.

#### How .NET Patching Works

##### Application Discovery

Copa uses the reported `*.deps.json` path to identify each application independently. For multi-application images, supply the manifest path for every update. A nonempty path to a DLL or another unsupported file fails validation, even when the image contains only one application.

When a report omits the path, Copa requires exactly one application manifest after excluding SDK tools, the NuGet cache and temporary files. With `--ignore-errors`, unresolved targets remain unpatched and receive no fixed VEX claim.

##### Patching Process

1. Copa locates the application manifest and extracts the framework version (for example, `8.0.11`).
2. **SDK Container**: Creates temporary SDK container with matching framework version, with a default of `8.0` (e.g., `mcr.microsoft.com/dotnet/sdk:8.0.11`)
3. **Build Fixed Packages**: Creates temp project with `PackageReference` entries for fixed versions, runs `dotnet publish` to download and compile
4. **DLL Replacement**: Copies patched DLLs to app directory, only replacing files that already exist (won't add new DLLs)
5. **Metadata Update**: Uses `jq` to merge package entries from the generated `deps.json` into the original, preserving correct `sha512`, `hashPath`, `assemblyVersion`, and `fileVersion` metadata
6. **Layer Optimization**: Diffs from original image to capture only actual changes, then squashes into a single patch layer

##### Why DLL Replacement Works

NuGet packages contain pre-compiled IL bytecode (not native code). The .NET runtime JIT-compiles at load time, so DLLs can be swapped without recompilation.

##### deps.json Metadata

The `deps.json` file contains critical metadata for each package:
- **sha512**: Hash of the package for integrity verification
- **hashPath**: Path to the `.nupkg.sha512` file
- **assemblyVersion**: CLR assembly version
- **fileVersion**: File version for native image binding

Copa generates correct metadata by using `dotnet publish` in an SDK container and extracting the package entries with `jq`.

#### Important Considerations

**Patch Level**: Many .NET security fixes involve major version changes (e.g., `12.0.1 → 13.0.1`). Use `--library-patch-level major` to allow these updates.

**Validation**: Copa verifies that patched DLLs are successfully copied to the app directory. The updated `deps.json` is verified to contain the new package versions. However, runtime compatibility is not tested.

**Package alignment**: Within each application manifest, Copa checks `System.IdentityModel.Tokens.Jwt` and `Microsoft.IdentityModel.*` siblings on both the installed and target major versions. For example, with `--library-patch-level major`, upgrading JWT from 7.7.1 to 8.0.2 also moves its 7.x siblings to 8.0.2. A sibling at 8.0.1 moves to 8.0.2 too, but one at 8.0.3 blocks the update to prevent a downgrade. Copa respects each application’s exclusions during planning and after restore. It never adds the independently versioned `Microsoft.IdentityModel.Clients.ActiveDirectory` for alignment.

Copa rejects the batch if alignment requires a downgrade, conflicting target versions, or a change beyond the allowed patch level. For example, `patch` cannot align a 7.1.0 sibling with a 7.4.1 target.

**Ignore Errors**: Use `--ignore-errors` to continue patching even if some packages fail. This is useful when:
- Some packages have dependency conflicts
- A package version is unavailable on NuGet
- You want to patch as many vulnerabilities as possible

:::danger DLL Replacement Bypasses Compilation
API incompatibilities won't surface until runtime. Always test in staging before production.
:::

#### .NET Limitations

##### Automatically Skipped Packages

Copa automatically filters out certain .NET packages that cannot be patched via NuGet `PackageReference`:

**Microsoft.Build.\* packages** — These are SDK/build-time dependencies that:
- Are not part of the runtime application
- Often have version constraints incompatible with patching
- Don't represent actual security vulnerabilities in the deployed application

**.NET Runtime/Platform packages** — These include packages like:
- `Microsoft.AspNetCore.App.Runtime.<rid>` (e.g., `Microsoft.AspNetCore.App.Runtime.linux-x64`)
- `Microsoft.NETCore.App.Runtime.<rid>`
- `Microsoft.WindowsDesktop.App.Runtime.<rid>`
- `Microsoft.AspNetCore.App.Ref`, `Microsoft.NETCore.App.Ref`
- `Microsoft.NETCore.App.Host.<rid>`

These are `DotnetPlatform` NuGet package types that are part of the .NET shared framework. They cannot be added as regular `PackageReference` entries (NuGet fails with error `NU1213`). 

##### Dependency Resolution

Copa validates the merged `*.deps.json` dependency constraints but does not perform full dependency resolution. If updating a package still causes dependency conflicts, you may need to:
- Use `--ignore-errors` to continue patching other packages
- Manually resolve version conflicts in your `.csproj` file

## Previewing a Patch Plan with `--dry-run`

Use `--dry-run` with `-r/--report` to inspect which packages Copa plans to update or skip—along with any advisory-driven behavioral change warnings—without starting BuildKit or modifying an image:

```bash
export COPA_EXPERIMENTAL=1

# Interactive terminal output (styled summary + behavioral notes)
copa patch -i $IMAGE -r trivy.json --pkg-types os,library --dry-run

# Machine-readable JSON output when stdout is piped or redirected
copa patch -i $IMAGE -r trivy.json --pkg-types os,library --dry-run > patch-plan.json
```

**Reading and saving the plan**

In a terminal, Copa shows a summary. When you pipe or redirect stdout, Copa writes JSON. A single report file produces one object. A report directory produces an array of per-platform objects, even for one report. Redirect stdout to save the plan, as above. `--output` is for [VEX](./output.md), not the plan. A dry run does not write a VEX document.

**Inputs**

- Supply `-r/--report` and an image reference (`-i`) or a [local OCI layout](./oci-layouts.md). With `--input-oci-layout`, Copa still requires `--oci-dir` and checks the layout’s platforms, but does not export an image.
- For a report directory, supply the architecture in each report and only one report per platform. The reports select the platforms, not `--platform`.
- OS-only previews do not require `COPA_EXPERIMENTAL=1`. Enable it to include libraries with `--pkg-types`. You cannot combine `--dry-run` with `--config` (bulk mode) or `--chart`.
- An OS fix requires a supported distribution and version. If no selected OS package has a fix, a Linux library report can name an unsupported distribution such as Wolfi, even with `--pkg-types os,library`. Scratch reports may omit the OS family.

**What the preview cannot verify**

`planned` means the report and selected policy allow an attempt. Copa does not pull a remote image, confirm its platforms or installed packages, or check release availability. For example, a reported executable may be missing, or .NET alignment may add installed siblings. A [scanner plugin](./scanner-plugins.md) still runs to parse its report and may need network access.

`skipped` means Copa does not plan that update. Examples include vendored Python packages, Node application manifests and Go targets at or below the installed version. Skipped targets do not generate behavior warnings.

**Example JSON output:**

```json
{
  "image": "example.io/app:1.0",
  "platform": "linux/amd64",
  "entries": [
    {
      "class": "lang-pkgs",
      "type": "python-pkg",
      "name": "urllib3",
      "pkgPath": "usr/local/lib/python3.11/site-packages/urllib3-1.26.16.dist-info/METADATA",
      "installedVersion": "1.26.16",
      "targetVersion": "1.26.17",
      "status": "planned",
      "advisories": [
        "CVE-2023-43804"
      ],
      "behaviorWarnings": [
        {
          "evidence": "advisory_summary",
          "advisoryId": "CVE-2023-43804",
          "summary": "urllib3: Cookie request header isn't stripped during cross-origin redirects",
          "rolloutHint": "Watch 401/403 auth or downstream integration errors after redirects/forwards.",
          "upstreamReference": "https://avd.aquasec.com/nvd/cve-2023-43804"
        }
      ]
    },
    {
      "class": "os-pkgs",
      "type": "debian",
      "name": "openssl",
      "installedVersion": "3.0.11-1",
      "targetVersion": "3.0.13-1",
      "status": "planned",
      "advisories": [
        "CVE-2024-0001"
      ]
    }
  ]
}
```

## Safely Rolling Out App-Level Patches (Breaking Changes in Patch Releases)

`--library-patch-level patch` limits how far a version moves, **not** whether the upstream release is behaviorally compatible. Community packages occasionally ship breaking behavioral changes inside patch releases (for example, stricter HTTP/URL/JWT parsing or tighter default payload limits where the security fix *is* the behavior change).

During patching, Copa makes best-effort, version-specific public registry checks. It warns about yanked PyPI releases, deprecated npm versions and unlisted NuGet versions. Neither a registry response nor a lookup failure changes the selected version. The preview does not make these requests.

Advisory titles and CWE-based hints in `behaviorWarnings` can help you choose regression tests. An empty warning list is not proof of compatibility. Rescan the candidate and test the same application contract before and after patching.

### Test the candidate digest in CI

This example assumes `trivy.json` was generated for `BASE_IMAGE` and `run-contract-tests.sh` is your own test suite. Configure the scanner exit policy for your release criteria.

```bash
set -euo pipefail

export COPA_EXPERIMENTAL=1
export BASE_IMAGE="ghcr.io/org/app@sha256:<original-digest>"
# Use a unique write-once tag per CI run/attempt so concurrent pipelines never
# overwrite the candidate tag before digest resolution.
export CANDIDATE_TAG="1.2.3-copa-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"

# 1. Inspect the patch plan (including behaviorWarnings) before mutating anything
copa patch -i "$BASE_IMAGE" -r trivy.json --pkg-types os,library --dry-run > patch-plan.json

# 2. Patch to a unique candidate tag (never overwrite a live production tag in-place)
copa patch -i "$BASE_IMAGE" -r trivy.json -t "$CANDIDATE_TAG" \
  --pkg-types os,library --library-patch-level patch \
  --output vex.json --push

CANDIDATE_DIGEST=$(crane digest "ghcr.io/org/app:$CANDIDATE_TAG")
CANDIDATE_REF="ghcr.io/org/app@$CANDIDATE_DIGEST"

# 3. Rescan the exact candidate digest
trivy image --pkg-types os,library --exit-code 1 --severity CRITICAL "$CANDIDATE_REF"

# 4. Run the SAME representative application contract test against original vs. candidate
#    Assert real request/response behavior (status, headers, serialized body), not only process startup.
./scripts/run-contract-tests.sh "$BASE_IMAGE" > orig.out
./scripts/run-contract-tests.sh "$CANDIDATE_REF" > cand.out
diff -u orig.out cand.out

# 5. Canary and promote THAT EXACT candidate digest (retaining BASE_IMAGE for rollback)
```

### Handling a Known-Bad Patch Release

If contract tests or canary traffic reveal that a specific community patch release breaks your workload:

- **Keep the original base digest in production** (never overwrite live tags in-place). To temporarily skip the offending package while shipping other fixes, exclude **all** advisories targeting that package/path (and any lockstep-family siblings that would otherwise pull it along) in your scanner report (for example, via `.trivyignore` or a filtered scan report), then re-run contract tests on the new candidate digest before promotion.
- **Never silently report a skipped package as fixed:** Unpatched or skipped packages are omitted from Copa's OpenVEX `fixed` statements so your vulnerability tracking stays accurate until an upstream fix or application change lands.

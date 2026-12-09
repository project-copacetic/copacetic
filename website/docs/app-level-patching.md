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

The patch level determines the maximum version bump allowed for library updates:

#### `patch` Level (Recommended)

- **Allows**: `2.6.0` → `2.6.1`, `2.6.2`, etc.
- **Blocks**: `2.6.0` → `2.7.0` or `3.0.0`
- **Use case**: Conservative updates, minimal risk of breaking changes

#### `minor` Level

- **Allows**: `2.6.0` → `2.6.1` (preferred) or `2.7.0`
- **Blocks**: `2.6.0` → `3.0.0`
- **Preference**: If both `2.6.1` and `2.7.0` are available, it will choose `2.6.1` (patch) over `2.7.0` (minor)
- **Use case**: Moderate updates, some new features acceptable

#### `major` Level

- **Allows**: Any version update
- **Preference**: Maximizes the number of covered advisories first, breaking ties by least-disruptive upgrade rank (Patch > Minor > Major) and then lowest version. When all advisories are single linear fixes (no comma-separated branches), higher major versions supersede earlier fixes so all CVEs are covered together.
- **Example**: If one CVE requires `7.1.0` and another offers `7.0.5, 6.0.6`, `major` picks `7.1.0` to cover both; if two versions cover the same set of CVEs, it prefers the lower upgrade rank (e.g., `2.6.1` over `2.7.0`).
- **Use case**: Aggressive updates, maximizing vulnerability coverage regardless of compatibility risk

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

Copa does not perform dependency resolution for application-level packages. It applies updates based on the scanner results without checking for compatibility with other packages in the environment. This means that while Copa can update vulnerable packages, it may not resolve all dependency conflicts that arise from those updates.

For example, if a package has a strict version requirement that conflicts with the updated version, you may encounter errors like:

```shell
#8 8.971 ERROR: Cannot install azure-cli and paramiko==3.4.0 because these package versions have conflicting dependencies.
#8 8.971
#8 8.971 The conflict is caused by:
#8 8.971     The user requested paramiko==3.4.0
#8 8.971     azure-cli-core 2.40.0 depends on paramiko<3.0.0 and >=2.0.8
#8 8.971
#8 8.971 To fix this you could try to:
#8 8.971 1. loosen the range of package versions you've specified
#8 8.971 2. remove package versions to allow pip attempt to solve the dependency conflict
```

#### Python Version Compatibility

Copa does not check whether the updated Python packages are compatible with the Python version in the image. For example, if you update a package that requires Python 3.12 to a version that is not compatible with Python 3.11, you may encounter runtime or dependency resolution errors.

#### Testing and Validation

Due to the nature of app-level patching, it is _highly recommended_ to thoroughly test your application after applying updates. Copa does not perform any automated testing or validation of the patched application, so you should ensure that your application functions correctly with the updated dependencies.

#### Non Existent Versions

Trivy provides vulnerability data for Python dependencies using [GitHub Security Advisories](https://github.com/advisories) (GHSA). However, it does not check whether the patched version exists in the [Python Package Index](https://pypi.org) (PyPI). For example, [`GHSA-3749-ghw9-m3mg`](https://github.com/advisories/GHSA-3749-ghw9-m3mg) contains a vulnerability for torch package, but the patched version `2.0.2.7.1-rc1` does not exist in PyPI at the time of this writing.

#### Virtual Environment and Package Manager Support

Currently, only Python packages managed by `pip` are supported. We have not evaluated or implemented support for virtual environments, or other Python package managers like `conda` or `poetry` and others. This might break compatibility with applications that use these package managers.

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

##### Node.js Dependency Resolution

Like Python, Copa does not perform full dependency resolution. It applies updates based on scanner results without checking for compatibility conflicts.

More importantly, the `npm overrides` strategy is only capable of patching **transitive dependencies** (dependencies of your dependencies). It **cannot** patch a package that is listed as a **direct dependency** in your application's `package.json`. Attempting to do so will result in an `EOVERRIDE` error from `npm`, and the patch for that package will be skipped.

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

Copa uses the `--ignore-scripts` flag when installing Node.js packages to avoid issues with native module compilation (node-gyp). This means:

- Packages with native dependencies may not build their native components.
- Most security patches work without native rebuilds.
- In rare cases, functionality relying on native modules might be affected.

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

**Critical Limitation**: Copa updates `go.mod` and `go.sum` files but **does not automatically rebuild compiled Go binaries**. This is the most important limitation to understand:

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

When enabled, Copa compares each binary's embedded Go version against the fixed version reported by the vulnerability scanner. Only binaries whose Go version is older than the fix version are rebuilt with the newer compiler.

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
    --toolchain-patch-level minor
```

##### How Binary Rebuilding Works

Copa analyzes Go binaries in the image and rebuilds them using embedded build metadata:

1. **Binary detection**: Runs `go version -m` on each binary in the image to extract embedded build metadata (module path, dependency versions, build flags, VCS info)
2. **Source derivation**: Derives the source repository URL from the module path (e.g., `github.com/example/repo`), with built-in mappings for vanity imports (`k8s.io`, `golang.org/x`, `cloud.google.com/go`, `go.uber.org`, `go.etcd.io`, `go.opentelemetry.io`, `google.golang.org/grpc`, `google.golang.org/protobuf`)
3. **Source resolution**: Resolves the git ref to clone using a 4-step fallback chain (see [Source Resolution Chain](#source-resolution-chain) below)
4. **Build reconstruction**: Reconstructs build flags from the embedded build settings (`-ldflags`, `-tags`, `CGO_ENABLED`, etc.)
5. **Dependency update**: Applies `go get module@version` for each vulnerable dependency, runs `go mod tidy`
6. **Main package discovery**: Locates the main package in the cloned source using multiple strategies (explicit path, `cmd/` directory, binary name matching)
7. **Rebuild and replace**: Rebuilds the binary with updated dependencies and copies it back to its original location in the image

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

3. **Complex builds**: Multi-stage Dockerfiles, custom build scripts, and CGO-dependent builds may not rebuild correctly.

4. **Monorepo builds**: Images containing multiple binaries from the same repository may have binaries at non-standard source locations. Copa uses a multi-strategy discovery approach but may not find all main packages.

5. **Vanity import resolution**: While Copa handles common vanity imports (`k8s.io`, `golang.org/x`, `cloud.google.com/go`, `go.uber.org`, `go.etcd.io`, `go.opentelemetry.io`, `google.golang.org/grpc`, `google.golang.org/protobuf`), other custom vanity import paths may not resolve correctly. Use `--go-vcs-url` as a workaround.

6. **Build reproducibility**: Rebuilt binaries may differ from originals due to timestamps, Go version differences, or non-deterministic build steps.

7. **Multi-binary images**: If an image contains multiple Go binaries and some lack VCS metadata, Copa will rebuild the ones it can and skip the rest. The skipped binaries remain unchanged in the patched image.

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
a fresh tidy under a modern Go toolchain. The patched binary is still
rebuilt and rescanned end-to-end, so any real regression is caught by
the post-patch vulnerability scan rather than masked.

### .NET

Copa supports patching .NET applications by replacing vulnerable DLLs in-place. This approach works for both SDK-based images and runtime-only images using the same flags as noted above.

#### How .NET Patching Works

##### Application Discovery

Copa automatically locates your application by searching for `*.deps.json` files across the entire filesystem, excluding system paths that contain SDK tooling and cached packages:

```
find / -name "*.deps.json" | grep -v "^/usr/share/" | grep -v "^/usr/local/share/" | grep -v "^/root/.nuget" | grep -v "^/tmp/"
```

This approach:
- Works for any deployment location (including custom `-o` output paths)
- Automatically handles images where apps are deployed to `/app`, `/home`, `/opt`, or any other directory
- Excludes SDK tools, NuGet cache, and temporary files from discovery

##### Patching Process

1. **Discovery**: Searches filesystem for `*.deps.json`, extracts framework version (e.g., `8.0.11`)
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

**Multi-Application Containers**: Only the first discovered application is patched. Split multi-app containers for proper patching.

**Non-Vulnerable Packages**: Packages that are not in the vulnerability report remain unchanged. Only vulnerable packages are updated.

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

Copa does not perform full dependency resolution. It applies updates based on scanner results, expands curated lockstep families (such as `Microsoft.IdentityModel.*` on the same major line) so sibling assemblies stay aligned, and validates the merged `*.deps.json` dependency constraints before exporting the patched image. If updating a package still causes dependency conflicts, you may need to:
- Use `--ignore-errors` to continue patching other packages
- Manually resolve version conflicts in your `.csproj` file

## Previewing a Patch Plan with `--dry-run`

Use `--dry-run` with `-r/--report` to inspect which packages Copa plans to update or skip—along with any advisory-driven behavioral change warnings—without starting BuildKit or modifying an image:

```bash
# Interactive terminal output (styled summary + behavioral notes)
copa patch -i $IMAGE -r trivy.json --pkg-types os,library --dry-run

# Machine-readable JSON output when stdout is piped or redirected
copa patch -i $IMAGE -r trivy.json --pkg-types os,library --dry-run > patch-plan.json
```

**Output behavior and constraints:**
- **Single report file** emits a single JSON object on non-TTY stdout; a **report directory** (multi-platform) emits a JSON array of per-platform plan objects.
- Works for both OS patching (no `COPA_EXPERIMENTAL=1` needed) and app-level patching (`COPA_EXPERIMENTAL=1` with `--pkg-types`).
- Requires `-r/--report` and cannot be combined with `--config` (bulk mode) or `--chart`.
- `--dry-run` is an offline preview derived from the scanner report; live PyPI/npm release-health advancement and `.NET` lockstep sibling expansion run during patching itself, so final installed versions can differ from the preview.

**Example JSON output:**

```json
{
  "image": "example.io/app:1.0",
  "platform": "linux/amd64",
  "entries": [
    {
      "class": "os-pkgs",
      "type": "debian",
      "name": "openssl",
      "installedVersion": "3.0.11-1",
      "targetVersion": "3.0.13-1",
      "status": "planned",
      "advisories": ["CVE-2024-0001"]
    },
    {
      "class": "lang-pkgs",
      "type": "python-pkg",
      "name": "urllib3",
      "pkgPath": "usr/local/lib/python3.11/site-packages/urllib3-1.26.16.dist-info/METADATA",
      "installedVersion": "1.26.16",
      "targetVersion": "1.26.17",
      "status": "planned",
      "advisories": ["CVE-2023-43804"],
      "behaviorWarnings": [
        {
          "advisoryID": "CVE-2023-43804",
          "cwe": "CWE-200",
          "evidence": "advisory_title",
          "summary": "urllib3: Cookie request header isn't stripped during cross-origin redirects",
          "rolloutHint": "Review authentication, cookie, and cross-origin redirect flows before rollout.",
          "upstreamReference": "https://avd.aquasec.com/nvd/cve-2023-43804"
        }
      ]
    }
  ]
}
```

## Safely Rolling Out App-Level Patches (Breaking Changes in Patch Releases)

`--library-patch-level patch` limits how far a version moves, **not** whether the upstream release is behaviorally compatible. Community packages occasionally ship breaking behavioral changes inside patch releases (for example, stricter HTTP/URL/JWT parsing or tighter default payload limits where the security fix *is* the behavior change).

Copa separates two responsibilities:
1. **Mutation, provenance truth & built-in guardrails (Copa):**
   - Scope updates to exact reported package paths and enforce before/after inventory checks (Python site-packages and Go `go.mod`) plus `.NET` lockstep alignment (`Microsoft.IdentityModel.*` on the same major line).
   - Check upstream registry release health (best-effort): when registry metadata is reachable, advance PyPI yanked and npm deprecated minimum patches onto a healthy same-`major.minor` patch, and also advance healthy PyPI/npm targets onto a newer same-`major.minor` patch once it has baked ≥ 7 days (retaining the requested target if no replacement exists or the lookup fails/times out), and warn when a NuGet target is unlisted.
   - Verify rebuilt Go binaries for critical build settings (`CGO_ENABLED`, `-tags`, `-buildmode`, `-ldflags`, `GOEXPERIMENT`, `GOAMD64`/`GOARM`/`GOARM64`) and warn on `DefaultGODEBUG` behavioral drift.
   - Surface advisory-driven `behaviorWarnings` (and CWE-class rollout hints) in `--dry-run` plans. Note that `--dry-run` is an offline report preview — live PyPI/npm release-health advancement and `.NET` lockstep sibling expansion run during patching itself, so final installed versions or lockstep siblings can differ from the preview.
   - Only emit OpenVEX `fixed` statements for positively verified advisories.
2. **Behavioral compatibility (your CI/release pipeline):** Prove the patched candidate image still satisfies your application's contract before promoting it.

### Recommended CI Recipe (Candidate Digest + Differential Contract Test)

```bash
set -euo pipefail

export COPA_EXPERIMENTAL=1
export BASE_IMAGE="ghcr.io/org/app@sha256:<original-digest>"
# Use a unique write-once tag per CI run/attempt so concurrent pipelines never
# overwrite the candidate tag before digest resolution.
export CANDIDATE_TAG="1.2.3-copa-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"

# 1. Inspect the patch plan (including behaviorWarnings) before mutating anything
copa patch -i "$BASE_IMAGE" -r trivy.json --pkg-types os,library --dry-run > patch-plan.json

# 2. Patch to an immutable candidate tag (never overwrite a live production tag in-place)
copa patch -i "$BASE_IMAGE" -r trivy.json -t "$CANDIDATE_TAG" \
  --pkg-types os,library --library-patch-level patch \
  --output vex.json --push

CANDIDATE_DIGEST=$(crane digest "ghcr.io/org/app:$CANDIDATE_TAG")
CANDIDATE_REF="ghcr.io/org/app@$CANDIDATE_DIGEST"

# 3. Rescan the exact candidate digest
trivy image --pkg-types os,library "$CANDIDATE_REF"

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

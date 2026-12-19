---
title: Software lifecycle checks
---

`copa patch` checks whether the operating system, runtimes and packages in the **input image** are still supported. This is independent of vulnerability scanning. A clean report can still describe an application built with an unsupported runtime. Updating its base image does not rebuild that application.

## Release notes for CI users

- **New default network activity:** report-driven patches, including empty reports, now contact [endoflife.date](https://endoflife.date/docs/api/v1/) just like comprehensive patches. Copa also looks up known runtime releases and downloads a package catalog when needed. To prevent lifecycle traffic, use `--lifecycle-providers none`. For isolated environments, use a mirror or select only an internal plugin.
- **New failure condition:** `-r report.json --exit-on-eol` now fails when any selected platform has a confirmed EOL operating system, even if there are no fixes. Previously the flag only applied without a report. Remove the flag to warn instead. `--ignore-errors` does not override this policy, including in bulk and chart mode. A chart that references a blocked image is not published. Runtime and package findings are advisory.

```sh
# Save the lifecycle assessment, separate from any VEX document.
copa patch -i myapp:1 -r trivy.json -t patched \
  --lifecycle-output lifecycle.json -o fixes.json --format openvex

# Require a supported OS according to the selected sources, using a mirror.
copa patch -i myapp:1 --exit-on-eol \
  --eol-api-url https://mirror.example.org/products

# Choose a scanner and a lifecycle plugin independently.
copa patch -i myapp:1 -r report.json --scanner grype --lifecycle-providers contoso

# Opt in to package deprecation checks in addition to lifecycle dates.
copa patch -i myapp:1 --lifecycle-providers endoflife,depsdev
```

## Choosing providers

Repeat `--lifecycle-providers` or separate names with commas. An explicit list replaces the default; duplicate names run once. `none` must appear alone. `--exit-on-eol` requires `endoflife` or a custom provider. Missing evidence, an unavailable provider or an inconclusive OS check produces a warning, not a policy failure. If one provider confirms OS EOL and another disagrees, Copa blocks that image when the flag is set, before patching, loading or exporting any selected platform.

- **`endoflife` (default)** sends known product and release cycles, not package names, image names or local paths. The products base defaults to `https://endoflife.date/api/v1/products`. `--eol-api-url` changes only this provider. A mirror should support `PRODUCT/releases/CYCLE` under the base. Copa tries legacy OS routes first on mirrors and only tries a canonical alias on HTTP 404. Redirects must stay under the same origin and base path. Copa matches package URLs (PURLs) locally against `full` under that same base. If the mirror lacks `full`, package coverage is unknown; OS checks still work. There is no fallback to the public service.
- **`depsdev` (opt-in)** sends eligible package names and versions to Google's [deps.dev batch API](https://docs.deps.dev/api/v3alpha/#getversionbatch). It skips known local or private references, but cannot identify every private module or scoped package. Use an internal provider if inventory must stay local. An absence of deprecation does not establish support.
- **Custom names** select trusted executables on your `PATH`. Copa never runs a lifecycle plugin merely because it is installed. See the contract below.

## Coverage and limitations

Copa checks selected Linux platforms in registry, daemon and OCI layout inputs. Bulk and chart runs include only image jobs that reach patching. The BuildKit frontend is unchanged. Copa inspects the supplied filesystem, including previous patches, without executing target programs. Scanning may read additional layers even for an empty vulnerability report.

Release binaries and `make build` include Linux amd64 and arm64 inventory readers. Even from macOS, Copa sends the reader for the BuildKit worker's architecture, not the image's. It scans a read-only mount without network access or a helper image. Look for `Read lifecycle inventory from BuildKit worker` with `--debug`.

A plain `go build` does not bundle readers. A static Linux build can use its own executable. If no compatible reader is available or the worker cannot run it, Copa uses bounded gateway reads instead. This can be slower on images with many files.

Copa looks for OS release data, dpkg, RPM, APK and Chisel records, Go build information and modules, .NET shared and bundled runtimes and NuGet manifests, Python interpreters, virtual environments and distributions, and Node.js and npm installations. It searches hidden directories and files without execute permission. Framework references, orphaned Python package directories and `NODE_VERSION` alone are not proof of an installed runtime. Native AOT, stripped metadata and unidentified executables may leave gaps. An ordinary executable owned by a confirmed installed OS package does not by itself make the scan partial. Copa does not rewrite bundles or perform major upgrades based on these findings.

Trivy's optional `Results[].Packages` can add versioned PURLs from other ecosystems, including Maven. Copa checks the platform and image configuration digest before accepting the inventory. Unverified entries are skipped. Lifecycle findings never select updates, contribute to vulnerability counts or establish VEX remediation.

If the filesystem is unavailable, Copa uses report OS metadata only when it can verify the platform and configuration digest. Otherwise the OS check is inconclusive.

After preparing the layers needed for patching, all platforms share a lifecycle budget of 10% of the patch timeout, capped at 30 seconds, including retries. For an empty report, Copa keeps the filesystem check within that budget and reserves time to check verified OS metadata when `--exit-on-eol` is set. The filesystem walk stops early to leave time to return the inventory and check the components already found. A failed lifecycle check does not suppress a patch error or turn an otherwise successful empty report into a failure.

## Reading the report

`--lifecycle-output PATH` writes one `v1alpha1` JSON document with a `results` array, sorted by image and platform, even on a no-update or OS policy exit. Keep it separate from `-o` (VEX), the scan report or report directory, the bulk configuration, `--working-folder` and both OCI layouts. The file contains local paths and may disclose private inventory.

Each entry describes `state: input` and includes `image`, `platform`, an optional `digest`, `components`, `findings`, `gaps` and `errors`. Join findings and provider errors to components using `id` **within that entry**. `inspection` is `complete`, `partial` (discovery gaps), `not-inspected` (filesystem unavailable) or `disabled`. A complete inspection can have unknown support status. Provider errors include a source, ID and reason; they are separate from discovery gaps.

`eol` means the source confirms support ended for that scope. `supported` requires an explicit policy. `deprecated` is a publisher notice, not necessarily an end date. `unknown` means the provider cannot establish status. For OS packages and distribution-owned runtimes and libraries, upstream EOL is informational: a distribution may backport fixes. A separate bundled copy can still warrant a warning. The summary counts an installation once per status and platform, even when several providers agree.

## Lifecycle plugin contract

For `--lifecycle-providers contoso`, install an executable named `copa-lifecycle-contoso`. Names must match `^[a-zA-Z0-9][a-zA-Z0-9_-]*$`; `endoflife`, `depsdev` and `none` are reserved. Plugins manage their own credentials and configuration. Copa invokes the executable once per uncached batch, with OS checks first. Read one JSON object on stdin, write only JSON to stdout and send diagnostics to stderr. Requests contain one OCI platform, an optional distribution and components without local paths:

```json
{
  "apiVersion": "v1alpha1",
  "platform": "linux/amd64",
  "distribution": {"id": "ubuntu", "version": "22.04"},
  "components": [
    {"id": "c2", "type": "runtime", "name": "python", "version": "3.10", "owner": "distribution"},
    {"id": "c3", "type": "library", "ecosystem": "pypi", "name": "django", "version": "4.2.1", "purl": "pkg:pypi/django@4.2.1"}
  ]
}
```

The other component types are `os` (Copa distribution ID and release) and `os-package` (`deb`, `rpm` or `apk`, with the installed distribution version). Treat IDs as opaque. Return `upstream`, `distribution` or `vendor` scope, an optional `YYYY-MM-DD` date, and a reason. Use `unknown` for inferred abandonment. Exit zero for a partial response:

```json
{
  "apiVersion": "v1alpha1",
  "findings": [{"id": "c2", "status": "supported", "scope": "distribution", "reason": "Covered by the distribution policy."}],
  "errors": [{"id": "c3", "reason": "Catalog unavailable."}]
}
```

Copa assigns the provider name as the source. Missing answers and component errors mean unknown for that provider. Invalid or contradictory findings do not invalidate unrelated IDs or scopes. A nonzero exit, timeout, malformed JSON or incompatible API version fails that batch only.

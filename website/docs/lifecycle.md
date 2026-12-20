---
title: Software lifecycle checks
---

Copa checks OS support by default only when patching without a scanner report. With a report, it makes no lifecycle requests unless you opt in.

- `--exit-on-eol` alone checks **only the OS**, even with a clean report. Confirmed EOL on any selected Linux platform blocks the image before patching, loading, pushing or exporting. `--ignore-errors` cannot override it, including in bulk and chart mode. Unknown support is a warning.
- `--lifecycle` opts into advisory package checks on the **input image**. `--lifecycle-output PATH` also opts in and writes a separate JSON report. Package findings never block patching, count as fixes or affect VEX.

```sh
# Check only the OS, using a mirror.
copa patch -i myapp:1 -r trivy.json --exit-on-eol --eol-api-url https://mirror.example.org/products

# Include inventory and save the assessment separately from VEX.
copa patch -i myapp:1 -r trivy.json -t patched \
  --lifecycle-output lifecycle.json -o fixes.json --format openvex
```

## Network access

Copa sends known product and release cycles, not package names, image names or local paths. The products base defaults to `https://endoflife.date/api/v1/products`. `--eol-api-url` changes only this provider. A mirror should support `PRODUCT/releases/CYCLE` under the base. Copa tries legacy OS routes first on mirrors and only tries a canonical alias on HTTP 404. Redirects must preserve the origin and exact request path. Copa matches package URLs (PURLs) locally against `full` under that same base. If the mirror lacks `full`, package coverage is unknown; OS checks still work. There is no fallback to the public service.

## Coverage and limitations

The scanner-only check does not inspect the filesystem for applications or prove which files belong to a distribution. A missing inventory is a coverage gap, not evidence of support.

When patching a mixed-platform image, Copa lists preserved unsupported platforms as `not-inspected` with a coverage gap. The lifecycle check does not pull their layers or query providers for them. Supported platforms outside the patch selection are omitted.

Trivy's optional `Results[].Packages` can add versioned PURLs from other ecosystems, including Maven. Copa checks the platform and image configuration digest before accepting the inventory. Unverified entries are skipped. A versioned PURL is enough when Trivy omits the package name. If Trivy also supplies a name or version, it must agree with the PURL. For Go modules, Copa preserves the case of the full module path from Trivy’s `Name` when it agrees with the lowercased PURL. Lifecycle findings never select updates, contribute to vulnerability counts or establish VEX remediation.

If the filesystem is unavailable, Copa uses report OS metadata only when it can verify the platform and configuration digest. Otherwise the OS check is inconclusive. If BuildKit fails and the report cannot be verified, lifecycle output records a coverage gap without using the report’s packages or OS. The patch error is preserved.

If Copa cannot capture the source image or determine a registry child’s platform, it records `platform: unknown` and a coverage gap. It includes a child digest only if it already identified that child. It does not use scanner metadata to fill the gap.

Platform checks run concurrently. After any required pull, each check has up to 10% of the patch timeout, capped at 30 seconds, including retries. For an empty report, Copa keeps the filesystem check within that budget and reserves time to check verified OS metadata when `--exit-on-eol` is set. A failed lifecycle check does not suppress a patch error or turn an otherwise successful empty report into a failure.

## Reading the report

`--lifecycle-output PATH` writes one `v1alpha1` JSON document with a `results` array, sorted by image and platform, even on a no-update or OS policy exit. Keep it separate from `-o` (VEX), the scan report or report directory, the bulk configuration, `--working-folder` and both OCI layouts. The file contains local paths and may disclose private inventory.

Each entry describes `state: input` and includes `image`, `platform`, an optional `digest`, `components`, `findings`, `gaps` and `errors`. Join findings and provider errors to components using `id` **within that entry**. `inspection` is `not-inspected` for scanner-only inventory. Provider errors include a source, ID and reason; they are separate from discovery gaps.

`eol` means the source confirms support ended for that scope. `supported` requires an explicit policy. `deprecated` is a publisher notice, not necessarily an end date. `unknown` means the provider cannot establish status. For OS packages and distribution-owned runtimes and libraries, upstream EOL is informational: a distribution may backport fixes. A separate bundled copy can still warrant a warning. The summary counts an installation once per status and platform, even when several providers agree.

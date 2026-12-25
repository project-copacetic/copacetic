---
title: VEX Output
---

:::caution

Experimental: This feature might change without preserving backwards compatibility.

:::

Copa optionally outputs a Vulnerability Exploitability eXchange (VEX) file as a result of the patching process to surface the vulnerabilities and packages that were patched.

Currently, Copa supports the [OpenVEX](https://github.com/openvex) format, but it can be extended to support other formats.

## OpenVEX

OpenVEX is an implementation of Vulnerability Exploitability eXchange (VEX) format. For more information, see [OpenVEX specification](https://github.com/openvex/spec/).

:::tip

- Use `COPA_VEX_AUTHOR` environment variable to set the author of the VEX document. If it's not set, the author will default to `Project Copacetic`.

- A VEX document must contain at least one VEX statement. If there are no fixed vulnerabilities, Copa will not generate a VEX document.

:::

In a multi-platform run, `--output` receives one VEX document covering every platform Copa patched. Each patched platform image is its own product (`pkg:oci/<name@digest>`). A vulnerability fixed on more than one platform is one statement with one product per patched platform image. Platforms that were preserved unchanged, or that were already up-to-date, are not included.

To generate a VEX document using OpenVEX, use `--format="openvex"` flag, and use `--output` to specify a file path. For example:

```bash
copa patch -i mcr.microsoft.com/azure-cli:2.50.0 -r report.json -t 2.50.0-patched --format="openvex" --output "vex.json"
```

This will generate a VEX Document that looks like:

```json
{
  "@context": "https://openvex.dev/ns",
  "@id": "https://openvex.dev/docs/public/vex-e635674468f708838b7bd1b61b1c39bcf98639318eebfb510db519d947a5c204",
  "author": "Project Copacetic",
  "timestamp": "2025-09-10T16:52:53.988017858Z",
  "version": 1,
  "tooling": "Project Copacetic",
  "statements": [
    {
      "vulnerability": {
        "@id": "CVE-2024-0727",
        "name": "CVE-2024-0727"
      },
      "products": [
        {
          "@id": "pkg:oci/azure-cli@sha256:b40133b2ab18d506f54e4d42083cb95f814d8397d7ef95abe28e897c18e3091d",
          "subcomponents": [
            {
              "@id": "pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64\u0026distro=3.18.4"
            },
            {
              "@id": "pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64\u0026distro=3.18.4"
            },
            {
              "@id": "pkg:apk/alpine/openssl@3.1.4-r5?arch=x86_64\u0026distro=3.18.4"
            },
            {
              "@id": "pkg:apk/alpine/openssl-dev@3.1.4-r5?arch=x86_64\u0026distro=3.18.4"
            },
            {
              "@id": "pkg:pypi/cryptography@41.0.6"
            }
          ]
        }
      ],
      "status": "fixed"
    }
  ]
}
```

Each subcomponent is the vulnerable package as it was in the unpatched image, identified by the package URL from the Trivy report, so that a consumer can match it with a scan or SBOM of that image. For reports without package URLs, Copa builds them in the same form and uses the image's architecture for every OS package.

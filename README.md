# Syft vs Trivy for a container SBOM

Which software bill of materials can answer your release question? Build one Linux/amd64 Orders image, inspect it twice and follow a dependency through a CycloneDX import. You do not need a cluster, a registry login or a vulnerability database.

[Nextrazen walkthrough · What Syft and Trivy found in the same container image](https://www.nextrazen.com/blog/syft-vs-trivy-for-your-first-container-sbom)

The [Dockerfile](Dockerfile) builds a receipt for order XLII. The build stage uses roman to convert XLII to 42 and tomli-w to write a file. The final stage copies that file and the two application libraries. It renders `Order #42` using Jinja2 and checks the result without network access. The Python base already includes pip and its bundled libraries.

<p align="center"><img src="docs/compare-sboms.png" width="510" alt="Check two exports of the same image against known runtime packages, then verify the records after import."></p>

## Reproduce the test

Use an isolated Linux/amd64 or WSL runner with Bash, Docker Buildx, Python 3.10+, jq, sha256sum and three verified CLIs on PATH. The image build downloads a pinned official Python base and hash-checked binary wheels from PyPI. Use a disposable builder for this exercise. We tested the following releases on 14 December 2026.

- [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2)
- [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0)
- [CycloneDX CLI 0.33.1](https://github.com/CycloneDX/cyclonedx-cli/releases/tag/v0.33.1) with executable name `cyclonedx`
- Buildx 0.38.1 with BuildKit 0.35.2

In a fresh checkout, use a unique name. Stop if a command fails. Run the cleanup steps only for a builder you created.

```bash
export BUILDX_BUILDER="orders-sbom-$$"
docker buildx create --name "$BUILDX_BUILDER" --driver docker-container \
  --driver-opt image=moby/buildkit:buildx-stable-1@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
docker buildx inspect "$BUILDX_BUILDER" --bootstrap
bash build.sh
bash generate.sh
bash import.sh
python3 -B verify.py
python3 -B test_verify.py
```

[build.sh](build.sh) writes `out/orders.tar`, a separate manifest digest and an archive checksum. It refuses to overwrite an existing tarball. No image is pushed or loaded into the host Docker image store. Timestamps can change the digest between builds. [generate.sh](generate.sh) checks the archive before and after the paired exports. To see the generator flags in isolation, the essential commands run from inside `out`.

```bash
syft scan docker-archive:orders.tar -o cyclonedx-json=syft.json
trivy image --input orders.tar --format cyclonedx --offline-scan --output trivy.json
```

[import.sh](import.sh) validates each source JSON at its declared schema version, converts to XML, imports the XML back to JSON and validates the new JSON. [verify.py](verify.py) checks the fields that matter for this example and writes `out/summary.json`. Run it again after changing a generator. An unexpected result is a reason to inspect the differences. [test_verify.py](test_verify.py) exercises the missing package, extra build dependency, graph and re-import checks.

## What we measured

| Same archive, CycloneDX 1.7 | Syft | Trivy |
| --- | ---: | ---: |
| Top-level component rows | 2,761 | 109 |
| Rows of type file | 2,663 | 0 |
| Debian name, version and architecture tuples matching dpkg | 87 | 87 |
| Python package URLs | 3 | 21 |
| Jinja2 → MarkupSafe | present | empty Jinja2 dependency list |
| Build-only roman | absent | absent |

The test matches each export to the installed Debian rows in `/var/lib/dpkg/status`. It keeps the full version including any epoch, uses the PURL architecture and retains the original package URLs. A literal intersection yielded just 26 PURLs across all ecosystems. A generic PURL string diff can mistake different qualifiers for missing software.

All 18 additional PyPI entries matched the [pip 26.3 vendor list](https://github.com/pypa/pip/blob/26.3/src/pip/_vendor/vendor.txt). In particular, `pip/_vendor/tomli_w/_writer.py` was already in the base. Checking for a top-level import alone would have missed that copy. The lab checks the actual file's layer against the Trivy property. It also checks the Jinja2 declaration and resolves per-document `bom-ref` values before testing the relationship. Neither export answers both questions on its own.

This is an inventory comparison, with no vulnerability analysis. The verifier is deliberately limited to this fixture's flat components, known package metadata, Debian layout and tracked paths. It refuses whiteouts in those paths. Use a proper merged filesystem for arbitrary images. The comparison checks selected fields and a single dependency, not global SBOM completeness or every field of a specific management platform.

## Clean up

After reviewing the evidence, remove only the builder created above and its cache from the same shell.

```bash
docker buildx rm "$BUILDX_BUILDER"
unset BUILDX_BUILDER
```

Keep the original JSON and its image manifest digest if you want to compare later runs. Delete only the generated `out/` folder in this checkout when finished. Docker may keep a shared BuildKit driver image. Do not prune other builders.

The original lab code and diagram use the [MIT license](LICENSE). Upstream tools, base image and packages retain their own licenses.

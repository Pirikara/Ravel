<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="Ravel — SBOMs that show their work." width="1120">
</p>

<p align="center">
  <a href="https://github.com/Pirikara/Ravel/releases"><img src="https://img.shields.io/github/v/release/Pirikara/Ravel?style=flat-square&amp;label=release&amp;color=168779" alt="Latest release"></a>
  <a href="https://github.com/Pirikara/Ravel/actions/workflows/ci.yml"><img src="https://github.com/Pirikara/Ravel/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-64748b?style=flat-square" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#inputs">Inputs</a> ·
  <a href="#inspect-the-evidence">Evidence</a> ·
  <a href="#documentation">Documentation</a>
</p>

Ravel is a command-line SBOM generator for repositories, package archives, installed systems, and container images. Export CycloneDX or SPDX, then inspect the packages, dependency relationships, and source evidence behind the inventory.

## Quickstart

Install with Homebrew on macOS or Linux, then scan a repository:

```sh
brew install pirikara/tap/ravel

ravel scan . --all --recursive \
  --output sbom.cdx.json --report coverage.json
```

This writes a CycloneDX SBOM and a coverage report. Local scans are offline and static by default; network access and package-manager resolution are explicit options.

**Other ways to install:** [macOS, Linux, and Windows binaries](https://github.com/Pirikara/Ravel/releases) · [Container image](docs/install.md#use-the-container-image) · [Build from source](docs/install.md#build-from-source).

## Why Ravel

- **Follow the source.** Keep recorded registries, distribution URLs, and [upstream repositories](docs/development-repositories.md), with their evidence and status.
- **Keep the context.** Inspect package occurrences, dependency scopes, platform conditions, and [license declarations](docs/licenses.md), with their input evidence.
- **See the gaps.** Coverage reports surface unresolved information and details lost in export. Use `--strict` when those issues should fail a CI job.

## Inputs

Point Ravel at the input you have:

```sh
# A lockfile
ravel scan ./app/uv.lock --output python.cdx.json

# A package archive
ravel scan ./app.jar --output artifact.cdx.json

# A container image from a registry
ravel scan alpine:3.23 --output image.cdx.json

# Images declared by rendered Kubernetes manifests
ravel scan ./rendered.yaml --manager kubernetes \
  --network allow --platform linux/amd64 --output deployment.cdx.json
```

For a remote Git repository, choose a revision explicitly:

```sh
ravel scan https://github.com/OWNER/PROJECT.git \
  --git-ref refs/heads/main --network allow --all --recursive \
  --output repository.cdx.json --report repository.coverage.json
```

Git scans record the resolved commit; image scans record the selected manifest digest in Ravel JSON. Add `--image-source docker` for an image in your local Docker daemon. Saved Docker/OCI archives and OCI layouts are also supported.

| Ecosystem | Selected inputs |
| --- | --- |
| JavaScript & TypeScript | npm, pnpm, Yarn, Bun, Deno |
| Python | uv, Poetry, PDM, Pipenv, pylock, requirements, installed metadata |
| JVM & .NET | Maven, Gradle, sbt, JAR/WAR, NuGet |
| Go, Rust & native packages | Go modules and binaries, Cargo, SwiftPM, CocoaPods, Conan |
| More language ecosystems | Bundler, RubyGems, Composer, Dart Pub, Julia, Mix/Rebar, R, Conda |
| Systems & applications | Debian, Alpine, RPM, container images, WordPress plugins |
| Kubernetes deployments | Rendered YAML/JSON, workload and container identities, image SBOMs |
| [AWS workloads](docs/aws.md) | Running ECS tasks and EKS Pods, Lambda versions and layers, and EC2 Systems Manager Inventory across enabled regions |

See the [full input matrix](docs/supported-inputs.md) for supported formats, versions, and layouts, and [known limits](docs/limitations.md) for their boundaries.

## Inspect the evidence

Keep a native scan to explore its evidence and dependency graph:

```sh
ravel scan . --all --recursive --format ravel-json --output scan.ravel.json

ravel explain package-name --input scan.ravel.json
ravel graph --input scan.ravel.json --format html --output dependencies.html
```

Replace `package-name` with a package name or component ID from the scan. Open `dependencies.html` to explore the recorded graph offline; use `graph --focus` to narrow it to a component.

Native JSON retains conditional relationships, source records, runtime declarations, and coverage details. Registry and distribution sources stay separate from development repositories. The [evidence model](docs/concepts.md) explains what each record establishes.

## Check dependencies against advisories

Check npm and PyPI packages in a repository, image, or saved Ravel inventory.
Ravel reads published advisories directly from each identified upstream GitHub
repository, including advisories awaiting a CVE ID. It also matches structured
package and version records from the CVE List.

```sh
ravel vuln . --network allow
ravel vuln --input scan.ravel.json --network allow --save-snapshot advisories.json
ravel vuln --input scan.ravel.json --snapshot advisories.json
```

The report includes the matching version range, source evidence, and any gaps
in coverage. See the [CLI guide](docs/cli.md#known-vulnerabilities) for data
download sizes, offline use, and CI exit codes.

## Output

| Format | Use it for |
| --- | --- |
| **CycloneDX 1.7** · `cyclonedx-json` | Default output for downstream SBOM tooling |
| **SPDX 2.3** · `spdx-json` | SPDX-compatible inventory workflows |
| **Ravel JSON** · `ravel-json` | Evidence inspection, conditional relationships, diffing, and merging |

Choose a format with `--format` and save coverage separately with `--report`. Standard exports carry the relationships Ravel can assert unconditionally; native JSON retains the conditional graph.

Recorded source URLs describe declarations or installation metadata. Inferred package identities and unresolved provenance remain distinguishable. See [source identity and provenance limits](docs/limitations.md) before treating a registry URL as proof of acquisition.

## Documentation

| Guide | What you will find |
| --- | --- |
| [Installation](docs/install.md) | Release binaries, Homebrew, containers, and source builds |
| [CLI reference](docs/cli.md) | Scanning, resolution, enrichment, graphs, diff/merge, updates, and OpenVEX correlation |
| [Supported inputs](docs/supported-inputs.md) | Formats, versions, installed metadata, and image lockfile correlation |
| [SBOM quality](docs/quality.md) | Authors, suppliers, metadata declarations, and document validation |
| [Evidence & provenance](docs/concepts.md) | Package identity, source status, conditional edges, and coverage |
| [Compatibility](docs/compatibility.md) | CLI and JSON compatibility guarantees |

Contributions and bug reports are welcome. Start with [contributing](CONTRIBUTING.md) and the [development guide](docs/development.md). The [benchmark guide](docs/benchmark.md) describes reproducible evaluation against shared, pinned inputs.

Ravel is licensed under [Apache 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md).

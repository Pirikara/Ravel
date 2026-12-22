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
  <a href="docs/README.md">Documentation</a>
</p>

Ravel is a command-line SBOM generator for repositories, package archives, installed systems, and container images. Export CycloneDX or SPDX, then inspect the packages, dependency relationships, and source evidence behind the inventory.

## Quickstart

Install the latest stable release on macOS or Linux.

```sh
(set -o pipefail && curl -fsSL https://raw.githubusercontent.com/Pirikara/Ravel/main/install.sh | bash)
```

The [installer](docs/install.md#shell-installer) verifies the release checksum and writes `ravel` to `~/.local/bin`. If that directory is missing from your `PATH`, run `export PATH="$HOME/.local/bin:$PATH"`. You can also install with `brew install pirikara/tap/ravel`.

Scan a repository from its root directory.

```sh
ravel scan . --all --recursive \
  --output sbom.cdx.json --report coverage.json
```

This writes a CycloneDX SBOM and a coverage report. Local SBOM generation is offline and static by default; network access and package-manager resolution are explicit options.

**Other ways to install:** [macOS, Linux, and Windows binaries](https://github.com/Pirikara/Ravel/releases) · [Container image](docs/install.md#use-the-container-image) · [Build from source](docs/install.md#build-from-source).

## Why Ravel

- **Follow the source.** Keep recorded registries, distribution URLs, and [upstream repositories](docs/reference/upstream-repositories.md), with their evidence and status.
- **Keep the context.** Inspect package occurrences, dependency scopes, platform conditions, and [license declarations](docs/reference/licenses.md), with their input evidence.
- **See the gaps.** Coverage reports surface unresolved information and details lost in export. Use `--strict` when those issues should fail a CI job.

## Review a pull request

```sh
ravel diff https://github.com/OWNER/PROJECT/pull/123
ravel diff --pr 123                  # GitHub origin of the current repository
ravel diff main...HEAD --format json # Local commits, offline
```

Ravel compares the merge base with the proposed head. It scans both snapshots in temporary directories, leaving your working tree untouched. [See what the diff includes](docs/guides/inspect.md#review-a-pull-request).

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
  --allow-network --platform linux/amd64 --output deployment.cdx.json
```

For a remote Git repository, choose a revision explicitly. `--allow-network` also enables public package metadata lookups. Add `--max-requests 0` to fetch the repository without those lookups.

```sh
ravel scan https://github.com/OWNER/PROJECT.git \
  --git-ref refs/heads/main --allow-network --all --recursive \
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
| [AWS workloads](docs/guides/aws.md) | Running ECS tasks and EKS Pods, Lambda versions and layers, and EC2 Systems Manager Inventory across enabled regions |

See the [full input matrix](docs/reference/supported-inputs.md) for supported formats, versions, and layouts, and [known limits](docs/reference/limitations.md) for their boundaries.

## Inspect the evidence

Keep a native scan to explore its evidence and dependency graph:

```sh
ravel scan . --all --recursive --format ravel-json --output scan.ravel.json

ravel explain package-name --input scan.ravel.json
ravel graph --input scan.ravel.json --format html --output dependencies.html
```

Replace `package-name` with a package name or component ID from the scan. Open `dependencies.html` to explore the recorded graph offline; use `graph --focus` to narrow it to a component.

Native JSON retains conditional relationships, source records, runtime declarations, and coverage details. Registry and distribution sources stay separate from development repositories. The [evidence model](docs/reference/evidence.md) explains what each record establishes.

Local scans read repository declarations and infer GitHub URLs from Go module paths offline. To look up missing [development repositories](docs/guides/resolution.md#enrich-upstream-repository-evidence) across 14 ecosystems, add `--allow-network` to a scan or run the following on a saved inventory. These lookups send eligible package names and versions to public registry services. If the input omits the source, Ravel can query the ecosystem default and label the result as inferred. Review private inventories before enabling lookups.

```sh
ravel enrich scan.ravel.json --ecosystem all --allow-network --output enriched.ravel.json
```

## Check dependencies against advisories

Check language dependencies in a repository and both application and OS packages in a container image or saved Ravel inventory.
Ravel reads published advisories directly from each identified upstream GitHub
repository, including advisories awaiting a CVE ID. It also checks the CVE
List, OSV.dev and supported Linux distributions’ security updates.

```sh
ravel vuln .
ravel vuln myorg/myapp:1.2.3 --platform linux/amd64
ravel vuln --input scan.ravel.json --save-snapshot advisories.json
ravel vuln --input scan.ravel.json --snapshot advisories.json
```

The command refreshes advisories online by default. Use `--network deny` for a cached scan.
The report includes the matching version range, source evidence, and any gaps
in coverage. See the [advisory guide](docs/guides/advisories.md) for data
download sizes, offline use, and CI exit codes.

## Output

| Format | Use it for |
| --- | --- |
| **CycloneDX 1.7** · `cyclonedx-json` | Default output for downstream SBOM tooling |
| **SPDX 2.3** · `spdx-json` | SPDX-compatible inventory workflows |
| **Ravel JSON** · `ravel-json` | Evidence inspection, conditional relationships, diffing, and merging |

Choose a format with `--format` and save coverage separately with `--report`. Both standard exports preserve conditional links as [Ravel annotations](docs/reference/output.md#conditional-relationships). Tools that only read `dependsOn` or `DEPENDS_ON` see the unconditional graph.

Recorded source URLs describe declarations or installation metadata. Inferred package identities and unresolved provenance remain distinguishable. See [source identity and provenance limits](docs/reference/limitations.md#package-identity-and-sources) before treating a registry URL as proof of acquisition.

## Documentation

Read the [Ravel documentation](docs/README.md) for scanning guides, CLI commands, output formats, and coverage. See [contributing](CONTRIBUTING.md) to report an issue or propose a change, and the [benchmark guide](docs/benchmarks/README.md) to reproduce an evaluation.

Ravel is licensed under [Apache 2.0](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md).

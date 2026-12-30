# Ravel documentation

[Install Ravel](install.md), then run this from the root of a project:

```sh
ravel scan . --all --recursive --output sbom.cdx.json --report coverage.json
```

`sbom.cdx.json` contains the CycloneDX inventory. Open `coverage.json` to see which dependencies or sources the scan could establish and which details the export omitted. To explore individual packages and their evidence with Ravel, use `--format ravel-json`. The [CLI guide](cli.md) lists the available commands.

These pages follow `main`. To read the documentation for an installed release, run `ravel version` and select the matching Git tag.

## Generate an SBOM

| Your input | Guide |
| --- | --- |
| A local project, lockfile, monorepo, or remote Git revision | [Scan repositories and project files](guides/repositories.md) and [read runtime declarations from mise and other version files](guides/repositories.md#repository-runtime-versions) |
| A container image, package archive, or installed root filesystem | [Scan images, archives, and installed systems](guides/images.md) |
| Rendered Kubernetes manifests before deployment | [Scan the images declared by workloads](guides/kubernetes.md) |
| An AWS account with ECS, EKS, Lambda, or EC2 workloads | [Inventory AWS workloads](guides/aws.md) |

For a particular ecosystem, look up its [supported formats and versions](reference/supported-inputs.md) and [known limits](reference/limitations.md).
For npm, see [how a sibling manifest affects dependency resolution](reference/supported-inputs.md#npm-lockfiles-and-root-overrides).

## Work with the result

| Task | Guide |
| --- | --- |
| Trace a dependency, view a graph, or compare two builds | [Inspect, compare, and merge inventories](guides/inspect.md) |
| Resolve a dependency graph or look up an upstream repository | [Resolution and enrichment](guides/resolution.md) |
| Check project and image packages against published advisories | [Vulnerability matching and offline replay](guides/advisories.md) |
| Match an issuer's OpenVEX statements to packages | [OpenVEX correlation](guides/advisories.md#openvex-correlation) |
| Add generation metadata or validate a document | [SBOM metadata and quality](reference/quality.md) |

## Reference

- [Output formats and coverage](reference/output.md) explains the differences between CycloneDX, SPDX, and Ravel JSON, including how to read a coverage report.
- [Evidence and provenance](reference/evidence.md) defines a package occurrence, an edge, and an origin. See [upstream repositories](reference/upstream-repositories.md) and [declared licenses](reference/licenses.md) for field-level evidence.
- [Compatibility](reference/compatibility.md) covers CLI exit codes, schema versions, and update channels.

## Evaluation and maintenance

Start with the [SBOM quality assurance strategy](quality/strategy.md) to see what each check establishes. The [assurance matrix](quality/assurance-matrix.md) maps individual claims to their tests, proofs and remaining limits.

Use the [benchmark guide](benchmarks/README.md) to score Ravel against a pinned corpus, compare tools, or investigate a regression. For a code change, start with [contributing](../CONTRIBUTING.md) and the [development guide](maintainers/development.md). Maintainers can follow the [release procedure](maintainers/releasing.md). See the [release notes in this repository](releases/) or find published versions and binaries in [GitHub Releases](https://github.com/Pirikara/Ravel/releases).

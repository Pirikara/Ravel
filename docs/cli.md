# CLI guide

Run `ravel --help` for the command overview. Use `ravel help scan` or `ravel scan --help` for command options and examples. Use `ravel version` or `ravel --version` to display the installed version. Release binaries report their tag. Source builds use the embedded module version when available and otherwise report `dev`.

## Scan workflows

`ravel scan` writes CycloneDX JSON to standard output by default. Use `--output FILE` to save the SBOM and `--report FILE` to save coverage. Progress and errors go to standard error.

| Input | Example or guide |
| --- | --- |
| <a id="local-paths-and-remote-repositories"></a>Project or lockfile | [Local inputs and remote Git revisions](guides/repositories.md) |
| <a id="one-project-or-a-polyglot-tree"></a>Multiple projects | [Discovery with `--all --recursive`](guides/repositories.md#one-project-or-a-polyglot-tree) |
| <a id="repository-runtime-versions"></a>Runtime declarations | [Read versions and constraints from a repository](guides/repositories.md#repository-runtime-versions) |
| <a id="a-package-archive-or-installed-system"></a>Package archive or installed system | [Scan JARs, wheels, OS package databases, and other artifacts](guides/images.md#a-package-archive-or-installed-system) |
| <a id="a-container-image"></a>Container image | [Scan a registry reference, Docker image, or saved archive](guides/images.md#container-images) |
| <a id="image-analysis-cache"></a>Repeated image scans | [Choose or disable the image analysis cache](guides/images.md#image-analysis-cache) |
| <a id="images-declared-by-kubernetes-workloads"></a>Kubernetes manifests | [Select a platform and scan workload images](guides/kubernetes.md) |
| <a id="aws-workloads"></a>AWS workloads | [Use `ravel aws` with an SDK profile or workload role](guides/aws.md) |

## Commands for an existing inventory

Save a native inventory with `ravel scan . --all --recursive --format ravel-json --output scan.ravel.json`.

| Command | Purpose |
| --- | --- |
| <a id="inspect-compare-and-combine"></a>`explain`, `graph` | [Inspect a package or visualize its dependencies](guides/inspect.md#explain-a-package-and-view-its-graph) |
| `diff`, `merge` | [Compare two inventories](guides/inspect.md#compare-two-inventories) or [merge multiple inputs](guides/inspect.md#merge-inventories). |
| <a id="optional-resolution-and-enrichment"></a>`enrich` | [Look up upstream repositories in registry metadata](guides/resolution.md#enrich-upstream-repository-evidence). Use [`scan --resolve`](guides/resolution.md#resolve-a-dependency-graph) for dependency resolution. |
| <a id="known-vulnerabilities"></a>`vuln` | [Match language and OS package versions to advisories](guides/advisories.md) from a saved inventory or scan target. |
| <a id="openvex-correlation"></a>`vex` | [Correlate an issuer's OpenVEX document with a native inventory](guides/advisories.md#openvex-correlation). |
| `validate` | [Check a Ravel, CycloneDX, or SPDX document](reference/quality.md#validate-a-document). |

## Coverage and output formats

Pass `cyclonedx-json`, `spdx-json`, or `ravel-json` to `--format`. See [output formats and coverage](reference/output.md) for the fields each format retains and a <a id="coverage-report-example"></a>[sample coverage report](reference/output.md#coverage-report-example).

`scan`, `merge`, and `enrich` accept author, organization, and component metadata. The [metadata guide](reference/quality.md) documents `--author`, `--author-email`, `--organization`, and `--metadata`. For CI, consult the [exit codes](reference/compatibility.md#cli-and-exit-codes).

## Update Ravel

Use `ravel update --check` to check your installation. See [installation and updates](install.md#update-ravel) for release channels and the update behavior for each installation method.

# Resolve dependencies and enrich an SBOM

## Resolve a dependency graph

A normal `scan` does not execute a package manager. For **Go modules, Cargo, Maven, Gradle, or SwiftPM**, resolution is opt-in:

```sh
ravel scan path/to/cargo/project --manager cargo \
  --resolve --allow-exec
ravel scan path/to/gradle/project --manager gradle \
  --resolve --allow-exec --configuration runtimeClasspath
```

Resolver commands default to offline mode. Package manager offline flags do **not** isolate build scripts or plugins at the operating system level. Use `--allow-network` to permit resolver downloads and public package metadata lookups. Add `--max-requests 0` to allow only the resolver downloads.

For **Deno**, remote graph resolution reads source as data and does not execute Deno or project code. It needs network access but no `--allow-exec`:

```sh
ravel scan path/to/deno/project --manager deno \
  --resolve --allow-network --format ravel-json --output deno.ravel.json
```

Ravel fetches HTTPS modules reached from local imports or previously verified remote imports, checks their SHA-256 against `deno.lock`, then records their import edges with source evidence. Verified remote imports of locked JSR or npm packages also include those packages and their lockfile dependency closure. Unreached lock entries stay unknown rather than being listed as active dependencies. Failed downloads, mismatched hashes, computed imports, and imports absent from the lockfile remain coverage issues. This mode has a two-minute deadline and size limits; the static scan remains offline.

## Enrich upstream repository evidence

Local scans use repository declarations and infer GitHub URLs from Go module paths without network access. For example, `github.com/acme/leaf/v2` yields `https://github.com/acme/leaf` with status `inferred_from_module_path`. Add `--allow-network` to look up missing repositories in public registries.

```sh
ravel scan . --all --recursive --allow-network --output project.cdx.json
ravel scan ./Cargo.lock --allow-network --output packages.cdx.json
ravel scan image.tar --manager oci --allow-network --output image.cdx.json
```

To enrich an existing Ravel JSON document, select all supported ecosystems or a single ecosystem.

```sh
ravel enrich scan.ravel.json --ecosystem all --allow-network --output enriched.ravel.json
jq '.development[]? | {occurrence, safeUrl, directory, status, evidence}' enriched.ravel.json
```

**What leaves the machine?** Enrichment can send package names and versions to public registry services. Ravel first uses local repository evidence. If a package records a supported public registry or download URL, Ravel uses that registry's metadata service. If the source is missing, Ravel can query the [ecosystem default](../reference/upstream-repositories.md#optional-public-lookups). These SBOM lookups never fall back to deps.dev.

For example, a NuGet lockfile often omits feed information. If nuget.org supplies a repository link for the package and version, the resulting `development` entry has `status: inferred_from_default_registry`. The original `origins`, PURL and coverage limits remain unchanged.

**Private projects.** Ravel skips recorded private registries, ambiguous sources, local dependencies, Go replacements, patched packages and scoped npm names in automatic lookups. It also checks for selected project overrides, including local npm and Yarn registry settings, NuGet package sources and source mapping. A saved SBOM only carries the evidence available when it was generated. Private names can still be sent when the source is absent and a custom registry was configured elsewhere. For local inputs, omit `--allow-network` and remove the legacy combination `--network allow --enrich` to keep those names local. For remote Git, Kubernetes and AWS, use `--allow-network --max-requests 0` to fetch inputs without public metadata lookups.

`--max-requests N` sets a shared budget (default 1,000, up to 10,000). A zero budget disables public lookups on scans. The standalone `enrich` command requires at least one request in its budget. Requests use HTTPS, bounded responses and deadlines, without redirects or credentials. Unavailable results, mismatches and exhausted budgets appear in coverage. Use `--strict` to return exit code 3 on coverage issues.

For compatibility, `ravel enrich` defaults to `--ecosystem rubygems`. The `rubygems`, `npm` and `pypi` selectors also accept `--registry HTTPS_URL` and `--include-tools`. An explicit registry override restricts package requests to matching recorded sources, including matching scoped npm tarballs. It disables default-registry inference for packages.

### Look up pinned tools

```sh
ravel scan ./mise.lock --format ravel-json --output scan.ravel.json
ravel enrich scan.ravel.json --allow-network --ecosystem npm --include-tools \
  --output enriched.ravel.json
jq '.tools[]? | {name, purl, sources}' enriched.ravel.json
```

`--include-tools` also sends eligible tool names and exact versions to the selected registry. This can include a backend's inferred default registry. Review the [source records](repositories.md#tool-versions) before enabling it for private projects. Tools share the package request limit. The command skips unqualified names, unknown versions and registries that differ from the selected API.

| Tool repository status | Evidence |
| --- | --- |
| `recorded_provenance` | The lockfile records a build repository. Ravel has not checked its attestation. |
| `registry_metadata` | The npm release matches the name, version and recorded tarball URL. Both URLs must be complete. A redacted URL can yield only a candidate. |
| `registry_metadata_candidate` | npm, PyPI or RubyGems supplied repository metadata for the named release. The tool artifact is unverified. |

Registry results include the API URL, response digest, observation time and source field. The records stay on the declaration and do not create installed components.

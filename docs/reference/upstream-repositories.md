# Development repositories

Ravel records upstream development repository candidates separately from package
registries, distribution URLs, and VCS installation sources. A repository link
does not establish which artifact was downloaded or which revision built it.
Collection uses the supplied metadata without contacting those repositories.

| Input | Repository information |
| --- | --- |
| npm installed packages and archives | `package.json` `repository`, as a string or object; object `directory` for a monorepo subdirectory |
| npm, Bun, pnpm, Yarn projects | The adjacent named root application's `package.json`; Yarn Berry workspace package manifests |
| Python installed distributions, setuptools bundled metadata, and wheels | Source-labelled `Project-URL` entries; repository-shaped `Homepage` / legacy `Home-page` fallback |
| Python projects scanned through uv (excluding independent script locks), Poetry, PDM, pylock, Pipenv, requirements, or standalone PEP 621 manifests | Adjacent `pyproject.toml`: source-labelled `project.urls`, or legacy `tool.poetry.repository`; repository-shaped homepage fallback |
| Ruby source/installed gemspecs | Literal `metadata["source_code_uri"]` assignments or metadata hash entries; a direct reference to a uniquely declared literal `homepage`; repository-shaped literal `homepage` fallback |
| Ruby gem archives | `metadata.source_code_uri`; repository-shaped `homepage` fallback |
| Cargo | Literal root `package.repository`; root and dependency `repository` values from explicit Cargo resolver output |
| Maven | The root POM's `scm.url`, `scm.connection`, and `scm.developerConnection` |
| Installed R packages and renv snapshots | Repository-shaped links in the DESCRIPTION or lock record's `URL` field |
| Existing VCS metadata | VCS origin records also supply development candidates, including Composer and supported lockfile Git sources |

npm repository strings support full URLs, SCP-style Git URLs, and explicit
GitHub, GitLab, Bitbucket, or gist shorthand. Bare `owner/repo` follows npm's
GitHub shorthand convention. Package names alone never supply a repository.
Credentials and URL query parameters are removed before storage.

Python source labels follow the well-known `source`, `repository`, `sourcecode`,
and `github` labels, with case, ASCII punctuation, and whitespace normalized.
Documentation and issue-tracker labels are not source declarations.

Python project metadata belongs to the application, not its installed or locked
dependencies. uv metadata is attached to its existing application component;
other manifest readers retain the named root identity. A mismatched uv application
name or static version is reported instead of attaching the URL to another
identity. PEP 621 metadata takes precedence over legacy Poetry fields. Dynamic
URL and version fields are not evaluated.

Ruby readers accept ordinary quoted strings and bounded non-interpolating `%q`
strings. An unrelated computed value in a metadata hash does not discard a
literal source URL. Computed source URLs remain unresolved, and a source URL
referencing `spec.homepage` is declared only when that homepage has one literal
assignment. Source gemspec constructors may be assigned to a local variable.

When no usable explicit source is available, Python and Ruby can retain a
homepage as a candidate if it has the two-segment repository shape of GitHub,
GitLab, Bitbucket, or Codeberg. R uses the same conservative shape check for its
project URLs. Other project websites and issue-tracker paths are not relabelled
as code repositories. These candidates remain inferred.

## Output and evidence

Native JSON uses the `development` array. Each record has a component occurrence,
`safeUrl`, `status`, optional `directory`, and input evidence. Statuses distinguish
explicit `declared` metadata, `inferred_from_homepage`,
`inferred_from_project_url`, `inferred_from_vcs_source`, `inferred_from_module_path` for offline Go module inference, and image correlations.

CycloneDX includes standard `vcs` external references and retains the complete
record in `ravel:developmentRepositoryEvidence`, alongside the existing
`ravel:developmentRepository` URL property. SPDX 2.3 retains the record as JSON
in the package `comment`. Root application declarations are exported on the root
application too, and remain scoped when multiple scans are merged.

The repository's monorepo directory participates in `ravel diff`. Source path,
digest, or evidence-only changes do not change the repository's semantic identity.

## Optional public lookups

[`scan --allow-network` and `enrich --ecosystem all`](../guides/resolution.md#enrich-upstream-repository-evidence) preserve existing development records and skip occurrences that already have one. Both modes require `--allow-network`.

| Ecosystem selector | Source of repository evidence |
| --- | --- |
| `npm`, `pypi`, `rubygems` | npm, PyPI and RubyGems metadata with tarball URL, artifact digest or platform checks where applicable. A contradictory registry response stops the lookup. |
| `go` | GitHub module paths are interpreted locally. Other eligible releases use the public Go proxy's version-specific `.info` file and its Git origin. |
| `cargo` | crates.io release repository |
| `nuget` | nuget.org package manifest (`.nuspec`) repository |
| `maven` | Maven Central POM SCM URL or Git connection. When SCM is absent, Ravel checks up to two parents with the same group and version. Inherited candidates carry the parent POM URL and the method `maven-parent-scm`. |
| `composer` | Packagist release source URL |
| `pub` | pub.dev release pubspec repository |
| `hex` | Hex package source links after checking the release list |
| `julia` | General registry repository by name and UUID, without verifying a release |
| `hackage` | Release Cabal file's head source repository |
| `cran` | Matching current or archived package DESCRIPTION |
| `cocoapods` | Release podspec Git URL from the public Specs index |

When the input identifies a package and version but omits its registry, Ravel can use the corresponding public service in the table. A successful lookup carries `inferred_from_default_registry` and the response evidence. The development URL is a candidate. A same-name private package may exist, and a matching public release does not establish where the observed package came from. A recorded private or conflicting source blocks fallback.

Repository scans flag relevant npm and NuGet overrides with `registryAmbiguous: true`. Ravel checks the default registry in `.npmrc` and `.yarnrc.yml`, sources and mapping in NuGet configuration files, and restore sources in `project.assets.json`. It checks project files up to the scan root. It does not evaluate every package manager setting, environment variable, user configuration or build-time override. Scanning an image or a saved inventory cannot reconstruct configuration omitted from that input. See [enrichment and privacy](../guides/resolution.md#enrich-upstream-repository-evidence).

`registry_metadata` identifies the original registry checks. `registry_metadata_candidate` marks a public association that does not verify the installed artifact. The evidence records the metadata URL, field, digest and observation time. `inferred_from_module_path` reuses local evidence. GitHub tree URLs under main or master can identify a monorepo directory. Missing links and unsupported repository URL shapes can leave a package without a candidate.

## Limits

Ruby code is not evaluated. Computed metadata values and unsupported Ruby syntax
remain unresolved. Python build hooks and dynamic metadata are not executed. Static
Cargo workspace inheritance and inherited Maven parent SCM values are not
resolved by these manifest readers. The static readers use local metadata only. An explicit PyPI registry override requires a declared index and a matching release artifact SHA-256 for package lookups.

All links describe declarations or candidates. They do not certify that the
repository is authoritative, that the installed bytes came from it, or that a
particular commit corresponds to the package release. Adding a development
repository never changes the package's distribution origin or source-qualified
PURL.

See the metadata definitions for [npm](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/#repository),
[Python](https://packaging.python.org/en/latest/specifications/well-known-project-urls/),
and [RubyGems](https://guides.rubygems.org/specification-reference/#metadata).

For tool declarations, see [tool source evidence](../guides/repositories.md#tool-versions) and [optional registry lookups](../guides/resolution.md#look-up-pinned-tools). These records belong to `tools[].sources` or `runtimes[].sources`. The top-level `development` array refers to component occurrences.

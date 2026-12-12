# CLI guide

The examples below assume `ravel` is on your `PATH`; see [installation](install.md).

`scan` accepts a supported file, project directory, Git repository URL, or container image reference. CycloneDX JSON goes to
stdout unless `--output` is set; progress and errors go to stderr. Run `ravel`
without arguments for command syntax.

`ravel version` (or `ravel --version`) prints the build version. Local source
builds report Go's embedded module or commit version when available, falling
back to `dev`. Release binaries and versioned `go install` builds report their
tagged version. See the [compatibility policy](compatibility.md) for CLI and JSON guarantees.

`scan`, `merge`, and `enrich` accept `--author NAME`, `--author-email EMAIL`,
`--organization NAME`, and `--metadata FILE` for explicit document and component
organization declarations. Tool version, UTC creation time, and collection
lifecycle are recorded automatically. Use `ravel validate FILE --format json`
for a separate offline quality report. See [SBOM metadata and quality](quality.md)
for file syntax, format mappings, profile rules, and reproducible timestamps.

## AWS workloads

Use `ravel aws` to inventory workloads across the account's enabled regions
with AWS SDK credentials or a named role profile. Add `--region REGION` to
scan a single region. See [AWS workload SBOMs](aws.md) for permissions and coverage.

```sh
ravel aws --profile production-readonly --network allow \
  --output workloads.cdx.json --report coverage.json
```

## Update Ravel

The `update` command contacts the public GitHub Releases API:

```sh
ravel update --check
ravel update
ravel update --channel stable
```

`--check` reports the newest published version without changing files. By default, a beta build considers beta and stable releases, so it can graduate to the stable release of the same version; a stable build follows stable releases. `--channel stable|beta` overrides that choice. Directly installed macOS and Linux release binaries download the matching archive, verify its GitHub asset SHA-256 digest and the release's `SHA256SUMS`, check the new binary's version, then replace the executable. A failed download or version check leaves the old executable in place. A Homebrew installation runs `brew upgrade pirikara/tap/ravel` and verifies the installed version. Go/source builds print a versioned `go install` command; container builds print a versioned `docker pull` command. Windows builds show the verified archive URL for manual installation. `update` needs network access and does not run during `scan`.

## Local paths and remote repositories

`ravel scan` accepts one local path. Point it at a lockfile, package archive,
installed root filesystem, saved container image, or project directory:

```sh
ravel scan ./project/poetry.lock --output poetry.cdx.json --report poetry.coverage.json
ravel scan ./project --output project.cdx.json --report project.coverage.json
```

Scan a WordPress plugin's main PHP file or its source directory with `--manager wordpress`. Use `--all --recursive` on a WordPress installation to discover conventional plugin directories and collect Composer/npm inputs alongside them:

```sh
ravel scan ./my-plugin --manager wordpress --output plugin.cdx.json
ravel scan ./wordpress --all --recursive --output wordpress.cdx.json
```

WordPress plugin headers are also detected in OCI images. The scan records files present in the input; activation and distribution origin remain unverified. See [known limits](limitations.md) for supported layouts and evidence scope.

For a remote Git repository, specify a branch, tag, or full commit explicitly:

```sh
ravel scan https://github.com/OWNER/PROJECT.git \
  --git-ref refs/heads/main --network allow --all --recursive \
  --output project.cdx.json --report project.coverage.json
ravel scan https://github.com/OWNER/PROJECT.git \
  --git-ref 0123456789abcdef0123456789abcdef01234567 --network allow \
  --all --recursive --format ravel-json --output project.ravel.json
ravel scan ssh://git@github.com/OWNER/PRIVATE.git \
  --git-ref refs/heads/main --network allow --all --recursive \
  --output private.cdx.json
ravel scan https://github.com/OWNER/PROJECT.git \
  --git-ref refs/heads/main --network allow --all --recursive \
  --git-submodules --format ravel-json --output with-submodules.ravel.json
```

Short branch or tag names are accepted when unambiguous; use `refs/heads/NAME`
or `refs/tags/NAME` to choose explicitly. HTTPS and `ssh://` scans require
`--network allow`. HTTPS uses Git's configured credential helper; SSH uses an
already configured key or agent and requires the host key to be in SSH's
`known_hosts`. SSH runs in batch mode with strict host-key checking and a
15-second connection timeout. SSH URL usernames are allowed, but passwords,
queries, fragments, and shell metacharacters in the repository path are not.
The scp-like `git@host:owner/repo.git` form is not accepted; use `ssh://`.
Interactive Git prompts are disabled. `file://` URLs work without network access.
Ravel fetches one shallow revision into a temporary checkout and removes it
after the scan. Each Git command has a three-minute timeout; the checkout is
limited to 512 MiB and 100,000 filesystem entries. Remote scans are static:
package-manager execution and `--resolve` are unavailable. Submodules are
skipped by default and a `.gitmodules` file produces a coverage issue.
`--git-submodules` requires `--all --recursive` and fetches at most three levels
and 32 submodules in total, each at the commit recorded by its immediate parent.
At every level, URLs must use the parent's transport, host, and SSH username;
relative URLs are resolved against the immediate parent repository. Local file
submodules must stay in their parent repository's directory. Git's tree listing
is capped at 32 MiB per inspected repository; the checkout's 512 MiB and
100,000-entry limits include all fetched children. A gitlink beyond the depth
limit produces a coverage issue. Each fetched submodule gets its own Git
provenance entry and stable source paths. An escaping symlink causes the scan
to fail. Use a local checkout when
these limits or URL rules do not fit. `--all --recursive` scans supported static inputs in nested
projects; manifests without static dependency data are reported as skipped.

Ravel JSON records the resolved commit, requested URL/ref, and a clean worktree
state. Its source and evidence paths use the stable URL and commit instead of
the temporary directory. Local checkout scans record the current commit,
whether the worktree is dirty, and the scanned path within that worktree;
single-file and nested-repository scans use their own Git root. Exported source
trees have no Git claim. CycloneDX carries `ravel:gitProvenance` on the root
component, and SPDX adds the commit and worktree state to its root comment.

Local Git provenance accepts filesystem aliases, including letter-case variants
on case-insensitive volumes. A different `PWD` spelling does not require a shell
workaround. Distinct directories on case-sensitive volumes remain separate.

## Scan workflows

### One project or a polyglot tree

```sh
ravel scan path/to/project --output sbom.cdx.json --report coverage.json
ravel scan path/to/polyglot-project --all --recursive --output combined.cdx.json
```

`--all` combines static inputs in one directory. `--recursive` also scans subprojects while skipping generated directories and test fixtures such as `.git`, `node_modules`, `vendor`, `tmp`, and `fixtures`. Archives are not automatically discovered. If multiple JavaScript lockfiles coexist, Ravel uses `package.json`'s `packageManager` field; otherwise select a manager explicitly.

Add `--include-archives` to `--all --recursive` to inspect checked-in Debian `.deb`/`.udeb`/`.ddeb`, RPM `.rpm`, JAR/WAR, wheel, npm `.tgz`, NuGet `.nupkg`, and Ruby `.gem` files in the selected trees. Use `--include-test-and-vendor` too when test fixtures or vendored archives are relevant. Invalid archives and `.tgz` files without identifiable npm package metadata are reported as skipped coverage issues. Each archive is an observed artifact; its presence does not establish that it is installed or required by the project. Archive discovery stops after 10,000 candidates. Container image tar files are scanned by direct path instead.

For repository comparisons that include checked-in fixtures, temporary test projects, or vendored source trees, add `--include-test-and-vendor` to `--all --recursive`. It descends into `tmp`, `fixtures`, `testdata`, and `vendor`; installed package stores such as `node_modules` remain excluded. Invalid lockfiles found in these extra trees are listed as `collector_skipped_invalid_input` coverage issues, and `--strict` fails. The default scan keeps its smaller source scope. Bundler variants such as `Gemfile.next.lock` are distinct inputs with `--all`; point at one file for a single variant.

Add `--include-binaries` to inspect executable Go ELF and Mach-O files in the selected repository trees. It reads embedded module and toolchain versions from the binary, keeps the executable's SHA-256, and marks the unrecoverable module-to-module graph and package origin as incomplete. Executables larger than 256 MiB and generated directories such as `build`, `dist`, and `node_modules` are outside this scan. The option streams each executable and does not invoke it.

Recursive scans also read source `.gemspec` files and GitHub Actions workflows under `.github/workflows`. A source gemspec is parsed as Ruby text without execution: literal package names and versions, plus a single literal `VERSION` assignment in a required version file, can be recorded. Other version expressions and gem dependency resolution remain coverage issues. Workflow scans record direct remote `uses` references and report local, Docker, or dynamic references as unresolved. Point at one `.gemspec` or workflow file to scan it alone.

Recursive discovery stops after 500,000 filesystem entries to bound the scan. Scan larger trees in smaller scopes.

### Repository runtime versions

Repository scans also read explicit runtime declarations. For example:

```sh
ravel scan path/to/repository --all --recursive \
  --format ravel-json --output repository.ravel.json
```

The `runtimes` array records the requested version or range, its meaning (`selection`, `minimum`, `suggested`, or `compatibility`), scope, and source-file evidence. Supported declarations include `.nvmrc`, `.node-version`, `.python-version`, `.ruby-version`, `.tool-versions`, `package.json` `engines.node`, `pyproject.toml` `requires-python`, Go module/workspace directives, Cargo `rust-version`, rustup toolchain files, `.NET` `global.json` SDK selection, `Package.swift` tools version, and Dart/Flutter `pubspec.yaml` constraints. A repository containing only version declarations can also be scanned; its package graph and origin remain `unknown`. Static PEP 621/735 `pyproject.toml` scans retain direct and optional/group declarations, with exact pins or unknown versions and their constraints; the graph stays partial. Existing Python lock or requirements inputs take precedence in automatic directory scans; scan the manifest directly or use `--manager pyproject` to inspect it separately. Static `go.mod` scans list declared modules and direct requirements; the selected build list and transitive graph remain unverified. Cargo, Gradle, and SwiftPM manifests without lock data are reported as skipped. Use `--resolve --allow-exec` separately to verify selected Go modules or obtain other package-manager data.

These values describe repository requirements, not the runtime actually installed on a machine or in an image. For example, a Go checkout can carry a `.tool-versions` selection and a `go.mod` minimum, which may differ. CycloneDX puts them in root-component `ravel:runtimeRequirement` properties; SPDX puts them in the root package comment. Ravel JSON retains the source evidence. The Go main module is a separate application component with no version unless the checkout provides evidence for one.

### A package archive or installed system

```sh
ravel scan path/to/app.jar --output app.cdx.json
ravel scan path/to/package.whl --output wheel.cdx.json
ravel scan path/to/package.nupkg --output nuget.cdx.json
ravel scan path/to/package.deb --output debian-package.cdx.json
ravel scan path/to/package.rpm --output rpm-package.cdx.json
ravel scan path/to/debian-rootfs --manager dpkg --output debian.cdx.json
ravel scan path/to/alpine-rootfs --manager apk --output alpine.cdx.json
ravel scan path/to/fedora-rootfs --manager rpm --output fedora.cdx.json
```

`.war`, `.gem`, npm `.tgz`, Debian `.udeb`/`.ddeb`, and other supported archives are also accepted. Debian and RPM package names, versions, and architectures come from package metadata, not filenames. An archive proves the bytes Ravel read; it does not by itself prove which registry supplied them.

### A container image

```sh
ravel scan ghcr.io/owner/image:tag --platform linux/amd64 \
  --output image.cdx.json --report image.coverage.json
ravel scan image:tag --image-source docker --output local-image.cdx.json
docker save --output image.docker.tar image:tag
ravel scan image.docker.tar --platform linux/amd64 \
  --output image.cdx.json --report image.coverage.json
```

An image reference uses the registry by default, with Docker credential configuration when authentication is required. `--image-source docker` reads only the local Docker daemon. Registry scans select `linux` on the host architecture by default; set `--platform os/architecture[/variant]` for another platform. Ravel records the selected manifest digest as the image source in Ravel JSON. A registry scan requires network access; an explicit `--network deny` is rejected. You can also scan an OCI layout directory, a `.oci.tar` archive, or a gzip-compressed `.docker.tar.gz` / `.oci.tar.gz` archive. For a generic `.tar` or `.tar.gz` file, specify `--manager oci`.

Final-layer lockfiles are correlated automatically with detected installed packages. This can supplement PURLs, declared source URLs and conditional dependency information; lock-only dependencies are excluded. Correlations remain labeled as unverified installation provenance in all output formats. See [matching rules and supported lockfiles](supported-inputs.md#image-lockfile-correlation).

### Image analysis cache

Image scans cache the native analysis automatically, so repeat scans can skip layer decompression and package analysis while preserving evidence, origins, licenses, dependency information, and coverage. Output formatting and strict-mode checks still run on every invocation.

```sh
ravel scan image:tag --cache-dir .ravel-cache --output image.cdx.json
ravel scan image:tag --no-cache --output fresh-image.cdx.json
ravel scan image.docker.tar --cache-dir .ravel-cache --format spdx-json
```

`--cache-dir` takes precedence over `RAVEL_CACHE_DIR`. Otherwise Ravel uses its `ravel` directory under the operating system's user cache directory (for example, `$XDG_CACHE_HOME/ravel` or `$HOME/.cache/ravel` on Linux, and `$HOME/Library/Caches/ravel` on macOS). Persist that directory between CI jobs to reuse analyses with the same binary. These options apply to OCI images, including saved archives and layout directories.

Registry references are resolved and authenticated each time; a cache hit avoids downloading layers, but still requires access to the registry. Local Docker references still run `docker image save` to obtain the daemon's current image. Saved archives are hashed in full, and local layouts still verify their selected blobs. Reusing a tag, filename, size, or modification time alone does not reuse an analysis. The selected content, platform, source, project, cache format, and running binary identify an entry, so a new build invalidates previous analyses even when its version string is unchanged.

The cache stores compressed package metadata in `images-v1`, using private file permissions. Entries larger than 64 MiB before compression are skipped. Older entries are removed as new entries are saved to keep a best-effort 512 MiB disk budget across binary versions; concurrent writes can temporarily exceed that budget. Missing, incomplete, or incompatible entries are reanalyzed. An unavailable cache directory does not prevent scanning. `--no-cache` disables both reads and writes. To clear cached analyses, remove only the `images-v1` subdirectory of your chosen Ravel cache directory. Cache metadata can include information from private images; choose CI cache sharing accordingly.

### Images declared by Kubernetes workloads

```sh
ravel scan ./rendered.yaml --manager kubernetes \
  --network allow --platform linux/amd64 \
  --output deployment.cdx.json --report deployment.coverage.json
```

Supply rendered Kubernetes YAML/JSON, a directory (optionally `--recursive`), or
stdin (`-`). Ravel scans declared container images sequentially and preserves
workload/container membership, selected manifest digests, and image-specific
package occurrences. Network access and a target platform are required. See
[Kubernetes image collections](kubernetes.md) for supported workloads, streamed
input, deployment pinning, and diagnostics.

### Inspect, compare, and combine

```sh
ravel scan path/to/project --format ravel-json --output project.ravel.json
ravel explain 'package-name' --input project.ravel.json
ravel graph --input project.ravel.json --format html --output project.graph.html
ravel graph --input project.ravel.json --format dot --focus package-name --depth 2 --output focused.dot
ravel diff before.ravel.json after.ravel.json --format json
ravel merge --name my-app --format cyclonedx-json \
  --output combined.cdx.json npm.ravel.json cargo.ravel.json
```

`explain` accepts a package name, PURL, or component ID. If multiple occurrences share a name, use the component ID. `graph` reads the same Ravel JSON and produces a self-contained HTML graph, Graphviz DOT, or text. Its arrows run from the depender to its dependency; conditional relationships are dashed and retain their conditions and edge kinds. The HTML lists package identities and recorded origins, marks unlinked components, and shows graph coverage. It works offline and does not resolve additional dependencies. Use `--focus` with a unique name, PURL, component ID, or `root`; `--direction dependents` follows incoming relationships, and `--depth N` limits hops (`0` shows only the focus). A full graph is limited to 1,000 nodes and 5,000 edges; HTML is limited to 300 nodes and 1,500 edges. Use a focused graph or DOT for larger scans. `merge` takes at least two Ravel JSON inputs, preserves distinct occurrences, and rejects duplicate input scopes.

`diff` compares package occurrences, dependency edges, recorded origins, development repositories, the declared root application, and repository runtime requirements. Evidence locations and digests alone do not count as changes. JSON includes `rootChange` with `before`/`after` values when the root is added, removed, renamed, or changes version, plus `addedRuntimes` and `removedRuntimes`. Distinct runtime requirements are compared by name, requirement, relation, scope, and policy; identical declarations from multiple evidence files do not create duplicate changes.

Supplier and manufacturer names, URLs, and assertion bases participate in both
root and package comparisons. Their evidence-only changes are ignored, including
a declaration file's digest changing after reformatting. Organization changes
also appear in the text report.

Merged occurrence IDs depend on the original occurrence and its manager/project/source scope. Adding, removing, or reordering other inputs preserves existing IDs, including when a merged input gains a nested project. Renaming or moving an input scope remains a scope change. The stable ID scheme replaces the position-based IDs used through beta.26: regenerate older merged baselines with the current version before comparing them with newly merged scans.

### Known vulnerabilities

`ravel vuln` matches npm and PyPI package occurrences against advisories.
Supply a local path, image reference, Git URL with an explicit ref, or saved
native Ravel JSON (including an inventory from `ravel aws`). Local project
directories are scanned recursively. A saved inventory lets you check an older
deployment against today's advisories.

```sh
ravel vuln ./package-lock.json --network allow
ravel vuln myorg/myapp:1.2.3 --platform linux/amd64 --network allow
ravel vuln --input scan.ravel.json --network allow \
  --save-snapshot advisories.json --format json --output findings.json
ravel vuln --input scan.ravel.json --snapshot advisories.json --format json
```

**Advisory sources.** Both sources are enabled by default.

| Selection | Data used |
| --- | --- |
| `--sources repository` | Published [repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories#list-repository-security-advisories) from upstream GitHub repositories identified for the package. Ravel rechecks the repository on each online run. Where supported, matching package distribution metadata from npm or PyPI can supply a missing upstream. A GHSA can match before a CVE is assigned. |
| `--sources cve` | The [CVE List V5](https://github.com/CVEProject/cvelistV5) baseline and its cumulative release delta. The index accepts records with an npm/PyPI PURL or an explicit supported registry and package name. The report includes the release revision, record count, and indexed claim count. |
| `--sources repository,cve` | Both sources. Records linked by an explicit CVE ID share one finding per package occurrence. Each publisher's evidence is retained. |

Network access requires `--network allow`. The first online CVE sync downloads
the daily baseline (about 665 MiB on 2026-12-12) and temporarily needs room
for the outer archive, extracted inner archive, and SQLite index. Updates reuse
indexes by asset digest. A new daily baseline requires a new download.
`--sources repository` skips the CVE download. Authenticated repository requests
can use `RAVEL_GITHUB_TOKEN`. The token is sent only to the GitHub API.

Offline runs can use synchronized sources from the user cache
(`--cache-dir DIR` overrides its location). Pass `--cve-list PATH` to use a
local CVE List tree, official ZIP, or single `CVE-*.json` file. For example:

```sh
ravel vuln . --sources cve --cve-list ../cvelistV5/cves
```

For reproducibility, save a snapshot during collection and replay it with the
same inventory. It captures package-to-repository evidence, advisory records
needed for that inventory, CVE revision, and collection issues. The report
includes digests for the inventory and snapshot. The snapshot also reproduces
the original observation times and coverage gaps.

**Reading a report.** `affected` means the package version matches the published
conditions. `needs_review` covers ambiguous package identities or conditions
that Ravel cannot evaluate. `conflicting` means the sources disagree about
applicability. JSON provides the original version constraints, publishers, record digests,
repository check times, and the evidence that identified the upstream for each finding. Advisories that omit a fixed version
leave that field empty. Findings describe the inventory and can include
workload identities when its recorded relationships establish containment.

Consult the coverage issues even when there are zero findings. Other
ecosystems, unavailable upstream repositories, partial inventories, and source
failures can leave packages unassessed. Distro backport assessment and product
reachability are outside this command's scope. The separate `vex` command
correlates issuer statements.

| Exit | Meaning |
| --- | --- |
| 0 | Report written. Findings alone do not change the exit code. |
| 1 | Operational error, including no usable advisory source for an eligible inventory. |
| 2 | Invalid arguments or input rejected by the scanner. |
| 3 | `--strict` was set and coverage is partial. |
| 4 | `--fail-on low\|medium\|high\|critical` matched an affected occurrence at or above that severity. |

When both CI conditions apply, the exit code is 3 and the JSON report sets
both `partial` and `thresholdMet` to true.

### OpenVEX correlation

```sh
ravel scan path/to/project --format ravel-json --output project.ravel.json
ravel vex --input project.ravel.json --vex supplier.openvex.json
ravel vex --input project.ravel.json --vex supplier.openvex.json \
  --format json --output vex-matches.json
```

`vex` reads a local OpenVEX v0.2.0 document. It reports each statement with its issuer, timestamp, vulnerability ID, status, rationale, and products, along with the VEX input's SHA-256 digest. A product matches an SBOM component only when its `@id` PURL or `identifiers.purl` is exactly equal to the component PURL. Source qualifiers are part of that exact match: a public-registry PURL does not match a private package with `repository_url`, `download_url`, or `vcs_url`. All matching component IDs are listed with `matchMethod: exact_purl`; unmatched products remain visible with a reason. The issuer's subcomponent PURLs are shown for context but are not correlated to the SBOM. Product IDs based only on hashes, CPEs, or other identifiers remain unmatched. An issuer's status for a dependency does not establish the status of the application that contains it. Signature verification and issuer authorization are outside the scope of `vex`. Its output leaves the original SBOM and advisory findings intact. The output is a correlation report, not a VEX document authored by Ravel.

## Coverage and output formats

| Output | Use it for | Retained detail |
| --- | --- | --- |
| `cyclonedx-json` (default) | A standard CycloneDX 1.7 SBOM | Packages and unconditional dependencies; some provenance details as supported by the format. |
| `spdx-json` | A standard SPDX 2.3 SBOM | Packages, source-qualified PURLs when established, source information/download locations, and unconditional dependencies. |
| `ravel-json` | Investigation, `explain`, `graph`, `diff`, `merge`, and `enrich` | Evidence, conditional edges, origin and development records, and scan coverage. |
| `--report FILE` | Checking the result of any output format | Scan issues and `outputLosses` for the chosen format. |

`graphState` and `originState` describe the scanned scope:

- `complete_for_scope`: Ravel found no known gap for that dimension **within the input's defined scope**.
- `partial`: Ravel found packages or relationships but also recorded a known gap.
- `unknown`: The input did not establish a graph or origin for that dimension.

`--strict` writes the requested output and then exits with code **3** if any scan coverage issue remains. A normal successful scan exits **0**; scan or input failures exit **1**, and invalid usage exits **2**. `outputLosses` describe conversion to the chosen format and do not by themselves trigger strict mode.

### Coverage report example

The repository includes an RPM database with two test packages:

```sh
ravel scan testdata/fixtures/rpm-sqlite-basic \
  --manager rpm \
  --output rpm.cdx.json \
  --report rpm.coverage.json
```

The report records two packages, their verified dependency, and the remaining origin limit:

```json
{
  "manager": "rpm",
  "graphState": "complete_for_scope",
  "originState": "partial",
  "packages": 2,
  "edges": 3,
  "issues": [
    {"code": "missing_source", "name": "RPM database"}
  ],
  "outputFormat": "cyclonedx-json",
  "outputLosses": [
    {"code": "edge_kinds_omitted", "count": 3},
    {"code": "evidence_records_omitted", "count": 5},
    {"code": "source_paths_omitted", "count": 1},
    {"code": "coverage_issues_omitted", "count": 1}
  ]
}
```

The three Ravel edges include two installed-package edges and one dependency whose RPM version constraint is verified from the installed database's flags and version tags. The dependency is included in CycloneDX.

## Optional resolution and enrichment

A normal `scan` does not execute a package manager. For **Go modules, Cargo, Maven, Gradle, or SwiftPM**, resolution is opt-in:

```sh
ravel scan path/to/cargo/project --manager cargo \
  --resolve --allow-exec --network deny
ravel scan path/to/gradle/project --manager gradle \
  --resolve --allow-exec --configuration runtimeClasspath --network deny
```

`--network deny` is the default for resolver commands. Package manager offline flags do **not** isolate build scripts or plugins at the operating system level. Use `--network allow` only when you intend to permit the resolver to fetch data.

For **Deno**, remote graph resolution reads source as data and does not execute Deno or project code. It needs network access but no `--allow-exec`:

```sh
ravel scan path/to/deno/project --manager deno \
  --resolve --network allow --format ravel-json --output deno.ravel.json
```

Ravel fetches HTTPS modules reached from local imports or previously verified remote imports, checks their SHA-256 against `deno.lock`, then records their import edges with source evidence. Verified remote imports of locked JSR or npm packages also include those packages and their lockfile dependency closure. Unreached lock entries stay unknown rather than being listed as active dependencies. Failed downloads, mismatched hashes, computed imports, and imports absent from the lockfile remain coverage issues. This mode has a two-minute deadline and size limits; the static scan remains offline.

`enrich` is a separate, explicit network operation. It reads Ravel JSON and adds development repository **candidates** from matched registry metadata without changing package identities, distribution origins, or dependency edges:

```sh
ravel enrich scan.ravel.json --ecosystem npm --network allow \
  --output enriched.ravel.json
```

The supported ecosystems are `rubygems`, `npm`, and `pypi`. Ravel checks the package name and version plus the applicable platform, tarball URL, or distribution digest before accepting a repository candidate. `--registry HTTPS_URL` selects an API origin; `--max-requests N` lowers the default 1,000-request limit. Requests use HTTPS, bounded responses and deadlines, and no redirects or credentials. Failed lookups and mismatches appear in coverage.

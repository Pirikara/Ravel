# Scan repositories and project files

`ravel scan` accepts one local path. Point it at a lockfile, package archive,
installed root filesystem, saved container image, or project directory:

```sh
ravel scan ./project/poetry.lock --output poetry.cdx.json --report poetry.coverage.json
ravel scan ./project --output project.cdx.json --report project.coverage.json
```

## One project or a polyglot tree

```sh
ravel scan path/to/project --output sbom.cdx.json --report coverage.json
ravel scan path/to/polyglot-project --all --recursive --output combined.cdx.json
```

`--all` combines static inputs in one directory. `--recursive` also scans subprojects while skipping generated directories and test fixtures such as `.git`, `node_modules`, `vendor`, `tmp`, and `fixtures`. Archives are not automatically discovered. If multiple JavaScript lockfiles coexist, Ravel uses `package.json`'s `packageManager` field; otherwise select a manager explicitly.

Add `--include-archives` to `--all --recursive` to inspect checked-in Debian `.deb`/`.udeb`/`.ddeb`, RPM `.rpm`, JAR/WAR, wheel, zipped Python egg, Python source distribution, npm `.tgz`, NuGet `.nupkg`, and Ruby `.gem` files in the selected trees. Archive discovery includes `dist/` directories. Lockfiles under `dist/` stay outside normal recursive source discovery. Use `--include-test-and-vendor` too when test fixtures or vendored archives are relevant. Invalid archives and `.tgz` files without identifiable npm package metadata are reported as skipped coverage issues. Each archive is an observed artifact; its presence does not establish that it is installed or required by the project. Archive discovery stops after 10,000 candidates. Container image tar files are scanned by direct path instead.

For a Python source distribution, run `ravel scan example_lib-1.2.tar.gz`.
Ravel checks the archive filename and single top-level directory against
`PKG-INFO` under that directory. It reads gzip and legacy bzip2 streams,
records a compression mismatch when the suffix disagrees, and hashes the
original archive. It never runs a build backend. Nested metadata and
`Requires-Dist` entries do not establish additional bundled packages.
An archive without root distribution metadata is ignored during discovery.
The limits are 512 MiB each for compressed and expanded data, 10,000 entries
and 2 MiB for the metadata file.

### Identify Java archives offline

```sh
ravel scan app.jar --format ravel-json
ravel scan image.oci.tar --format cyclonedx-json
```

The default scan needs no database. If an archive lacks Maven properties,
Ravel checks a single embedded Maven POM against its directory and release
filename. It can also match the filename to the main section of
`META-INF/MANIFEST.MF`. Per-entry attributes do not describe the whole JAR.

The identity methods `java-pom-filename` and `java-manifest-filename` mark
these inferences in Ravel JSON evidence, CycloneDX properties and SPDX
comments. A Maven group needs additional evidence, such as a matching
native-image configuration path or a vendor ID with a matching artifact
title. Ravel also recognizes Kotlin and Groovy 3 release conventions when
their archive markers and manifest fields agree. Renaming a JAR can remove
that evidence.

If only the artifact name and version are supported, the component keeps
both fields and its SHA-256. The PURL stays empty and coverage reports
`artifact_identity_unresolved`. A JAR inside a Ruby gem or NuGet package
can have a Maven PURL while its observed location remains local. This
does not establish which repository supplied the bytes.

### Identify Java archives by digest

Use `--java-db FILE` to look up missing Maven coordinates in a local
[Trivy Java DB](https://github.com/aquasecurity/trivy-java-db) v1 SQLite
snapshot. Ravel opens the file read-only and performs the lookup offline.
It never launches Trivy or downloads the index. Without the flag, archive
scans use only the supplied inputs.

If you already have a snapshot, start with the second command. The first
command is an optional way to obtain one using Trivy.

```sh
trivy image --cache-dir "$HOME/.cache/trivy" --download-java-db-only
db="$HOME/.cache/trivy/java-db/trivy-java.db"
ravel scan app.jar --java-db "$db" --format ravel-json
ravel scan . --all --recursive --include-archives --java-db "$db"
ravel scan image.oci.tar --java-db "$db"
```

The lookup covers JARs and WARs, including supported nested JARs, Java
payloads in RubyGems and NuGet packages, and archives in container images.
Image scans bypass the analysis cache when the flag is set. For reproducible
results, keep the same snapshot throughout a scan and across repeat runs.

Ravel preserves the SHA-256 of the archive. Java DB v1 indexes the archive
type and SHA-1. A single matching record supplies a candidate group, artifact
and version. The same bytes can be published under different coordinates, so
a digest alone cannot override a descriptor or establish the distribution
source. A shaded library may supply the only descriptor inside another JAR.
When the digest and exact `artifact-version.jar` filename agree on a different
artifact, Ravel uses that identity and records the foreign descriptor in
`archive_coordinate_conflict`. A matching JRuby declaration and full path
retain precedence. Missing or ambiguous database rows leave any existing
identity intact.
If the filename names the same artifact with a different dotted release
version, Ravel reports the candidate in `java_db_version_conflict` and
discards the database match. The version remains unresolved unless another
accepted source, such as an embedded Maven descriptor, supplies it.
Renamed archives can still match by digest.

Look for `java-db-sha1` in the component's Ravel JSON evidence, the CycloneDX
`ravel:identityMethod` property or the SPDX package comment. Missing or
incompatible database files fail the scan. Check coverage for
`java_db_lookup_failed` and `java_db_ambiguous` if individual lookups fail.

### What an archive contains

In Ravel JSON, a `contains` edge identifies a physical child. In CycloneDX
the child appears under its parent's `components`. SPDX uses `CONTAINS`.
The child can have a separate dependency edge when other evidence supports
it. For example, a JAR in `WEB-INF/lib-provided` is always present in the
WAR, but its runtime relationship is conditional.

| Input | Evidence for a child |
| --- | --- |
| Python source distribution, wheel or zipped egg | Matching `.dist-info/METADATA` under `vendor/` or `_vendor/` plus a sibling `RECORD` listing an actual Python module or extension. This checks presence, without authenticating the file. |
| npm tarball | A package manifest and payload in `package/node_modules/`. Nested packages retain their immediate parent. |
| NuGet or RubyGems | A nested `.nupkg` in NuGet, a nested `.gem` in RubyGems, or a JAR in either payload. Inspection stops at one embedded archive level. |
| JAR or WAR | JAR files under `BOOT-INF/lib/`, `WEB-INF/lib/` and `WEB-INF/lib-provided/`. |

For a JAR inside a gem or NuGet package, Ravel records the member path and
SHA-256. A single Maven identity in `pom.properties` can identify the library.
A literal JRuby `jar` requirement matching the complete Maven path takes
precedence over a conflicting descriptor from a bundled library. Check
`archive_coordinate_conflict` for the conflicting coordinate. With insufficient
evidence, Ravel keeps the file and reports `artifact_identity_unresolved`.
A declaration alone cannot establish that a JAR shipped.

Inspect a component's `archiveReferences` to see what its metadata records.
Each entry includes a member path, ecosystem and name. A `declared` entry
can carry a version requirement and scope. A `locked` entry records a version.
Neither establishes that the package is present or was used in a build.
These records are available as JSON values in CycloneDX
`ravel:archiveReference` properties and in SPDX package comments.

Ravel reads Python `Requires-Dist`, root Cargo manifests and v3/v4 lockfiles
in Python archives, npm dependency sections and root v2/v3 shrinkwrap or
package locks, NuGet dependency groups, gem dependency names and types,
and direct dependencies in matching embedded Maven POMs. This is a static
view and does not evaluate markers, build profiles or platform selection.
For Python, npm, NuGet and gem payloads the additional member buffer is
limited to 2 MiB per member and 16 MiB total. At most 64 nested NuGet or gem
archives are considered. Embedded JARs have a separate 64 MiB total budget
and a limit of 64 paths per outer package. Ravel reserves up to 8 MiB for
expanded Maven metadata across these JARs. When a set of descriptors exceeds
the remaining allowance, Ravel records the JAR as a hashed file.
Check `archive_inventory_partial`
for incomplete evidence or limits.

Recursive scans keep valid inputs when a scan entrypoint beneath `test/` or `tests/` cannot be parsed. A root requirements file that includes a malformed file under a test directory still fails the scan. The report records `collector_skipped_invalid_input` with its path, marks coverage partial, and fails under `--strict`. Selecting the invalid file explicitly still fails.

For repository comparisons that include checked-in fixtures, temporary test projects, or vendored source trees, add `--include-test-and-vendor` to `--all --recursive`. It descends into `tmp`, `fixtures`, `testdata`, and `vendor`; installed package stores such as `node_modules` remain excluded. Invalid lockfiles found in these extra trees are listed as `collector_skipped_invalid_input` coverage issues, and `--strict` fails. The default scan keeps its smaller source scope. Bundler variants such as `Gemfile.next.lock` are distinct inputs with `--all`; point at one file for a single variant.

Add `--include-binaries` to inspect executable Go ELF and Mach-O files in the selected repository trees. It reads embedded module and toolchain versions from the binary, keeps the executable's SHA-256, and marks the unrecoverable module-to-module graph and package origin as incomplete. Executables larger than 256 MiB and generated directories such as `build`, `dist`, and `node_modules` are outside this scan. The option streams each executable and does not invoke it.

Recursive scans also read source `.gemspec` files and GitHub Actions workflows under `.github/workflows`. A source gemspec is parsed as Ruby text without execution: literal package names and versions, plus a single literal `VERSION` assignment in a required version file, can be recorded. Other version expressions and gem dependency resolution remain coverage issues. Workflow scans record direct remote `uses` references and report local, Docker, or dynamic references as unresolved. Point at one `.gemspec` or workflow file to scan it alone.

Recursive discovery stops after 500,000 filesystem entries to bound the scan. Scan larger trees in smaller scopes.

## Remote Git repositories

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

## Repository runtime versions

Repository scans also read explicit runtime declarations. For example:

```sh
ravel scan path/to/repository --all --recursive \
  --format ravel-json --output repository.ravel.json
```

Each `runtimes` entry carries a version, its meaning, and file evidence. For example, a frontend can request Node `>=22` in `package.json` and lock Node `24.4.1` in `pnpm-lock.yaml`. Ravel emits both, with relations `compatibility` and `resolved`. A `recorded` version identifies the release written by a tool such as Bundler or renv. A `selection`, `minimum`, or `suggested` version retains the meaning given by its configuration.

To inspect the evidence for a single input:

```sh
ravel scan ./mise.lock --format ravel-json | jq '.runtimes[] | {name, requirement, relation, policy, evidence}'
```

See the [supported inputs](../reference/supported-inputs.md#repository-discovery-and-runtime-declarations) for the full list. A repository containing only version declarations can also be scanned; its package graph and origin remain `unknown`. Static PEP 621/735 `pyproject.toml` scans retain direct and optional/group declarations, with exact pins or unknown versions and their constraints; the graph stays partial. Existing Python lock or requirements inputs take precedence in automatic directory scans; scan the manifest directly or use `--manager pyproject` to inspect it separately. Static `go.mod` scans list declared modules and direct requirements; the selected build list and transitive graph remain unverified. Cargo, Gradle, and SwiftPM manifests without lock data are reported as skipped. Use `--resolve --allow-exec` separately to verify selected Go modules or obtain other package-manager data.

Ravel reads the `[tools]` section of `mise.toml` and `.mise.toml` alongside a project or lockfile. For example, `go = "1.27"` records a Go selection of `1.27`, and `node = ["22", "lts"]` records both requests. Version and prefix tables can carry an OS filter. Ravel records literal runtime declarations from these files. It skips templates, paths, source references, and unrelated tools.

For example, a Go checkout can carry a `.tool-versions` selection and a different `go.mod` minimum. CycloneDX stores each declaration in a root-component `ravel:runtimeRequirement` property. Its JSON value contains the name, requirement, relation, scope, optional policy, and source evidence from Ravel JSON. The evidence identifies the input path, SHA-256, and source field or line. A local scan can include local checkout paths. SPDX 2.3 summarizes the requirement in the root package comment. To inventory installed runtimes, scan the deployment image. The Go main module is a separate application component with no version unless the checkout provides evidence for one.

## WordPress plugins

Scan a WordPress plugin's main PHP file or its source directory with `--manager wordpress`. Use `--all --recursive` on a WordPress installation to discover conventional plugin directories and collect Composer/npm inputs alongside them:

```sh
ravel scan ./my-plugin --manager wordpress --output plugin.cdx.json
ravel scan ./wordpress --all --recursive --output wordpress.cdx.json
```

WordPress plugin headers are also detected in OCI images. The scan records files present in the input; activation and distribution origin remain unverified. See [known limits](../reference/limitations.md) for supported layouts and evidence scope.

## NuGet project declarations

Run `ravel scan . --all --recursive` from the repository root to include the
nearest `Directory.Build.props` and `Directory.Packages.props` for each project.
A leading, unconditional `GetPathOfFileAbove` import of the same props filename
starting one directory up is recognized for up to eight parent levels.
Discovery stops at the scan root. Scanning an individual project file reads props
only in its own directory. No MSBuild tasks or NuGet restore commands run.

Directory scans prefer `packages.lock.json` and then `project.assets.json`
(including `obj/project.assets.json`). Without either, `--all` includes each
project as well as any separate legacy `packages.config` inventory. A single
directory scan prefers the legacy inventory and otherwise requires an unambiguous
project. Select a project file directly to inspect its declarations.

A `PackageVersion` entry supplies a constraint only for a matching reference.
A `GlobalPackageReference` adds a development dependency. Static analysis
recognizes literal version properties, project opt-out, `VersionOverride` and
`PrivateAssets="all"`. For example, `[1.2.3]` specifies an exact version, while
`1.2.3` sets a minimum. For the latter, the component has an unknown version
and retains `requirement=1.2.3` in its context. Neither form proves installation.

Literal `Exclude`, `Update` and `Remove` apply in declaration order to the
same item type. Dynamic edits may require MSBuild evaluation. Each project
is limited to 8,192 package items across all inputs and 8,192 emitted
components after conditional expansion. Exceeding a limit reports an error.

Conditions are recorded without selecting a target environment. Custom imports,
item transforms, property functions, transitive pinning and project-to-project
resolution require MSBuild evaluation. Declaration coverage is partial and
`--strict` exits with status 3. Use the restored inputs for the resolved graph.

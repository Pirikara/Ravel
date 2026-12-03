# Shared benchmark coverage of Ravel declarations

This audit maps the current [supported inputs](supported-inputs.md) to the shared
corpus. It does not audit Ravel's internal test suite. A missing shared contract
is not evidence of unsupported implementation, and a represented input is not
evidence that all its fields, variants or modes have been tested.

**The shared benchmark alone does not establish release readiness or complete
coverage of Ravel's declared inputs.** The specification inventory is open.

The source hash and case mappings are recorded in [benchmark-scope.json](benchmark-scope.json).
CI requires reassessment when the supported-input declaration changes.

The table maps the tabulated declarations. Repository runtime requirements,
Git acquisition/submodules/LFS, installed/source correlation, standard exports
and the full CLI discovery/opt-in/error matrix also remain unassessed by shared
oracles; they are listed separately in the machine-readable audit.

| Declared capability | Shared assertion scope | Missing inputs or assertions |
| --- | --- | --- |
| Ruby | Bundler GEM records and one unresolved source-gemspec root | GIT/PATH sources, variant filenames and .gem archives; Platform/source association and gemspec dependencies |
| JavaScript | npm v1/v3, pnpm v6/v9, Classic/Berry, Bun text v1, one installed tree | npm v2/v4, Bun v0/v2 and .tgz archive inputs; Workspace/peer/source interactions and occurrence-preserving graphs |
| Deno | Standalone v4 npm/JSR coordinate populations | Lock v2/v3/v5, configuration/import-map/source entrypoints and remote resolution; Reachability, dependency edges and type-only exclusions |
| WordPress plugins | No shared contract | Plugin headers, unknown versions, conventional/MU layouts and plugin links |
| Python | Selected Python locks/declarations and installed metadata | pylock.toml and .whl archives; Group/marker/extras association and installed direct_url.json source evidence |
| .NET | NuGet lock v1, assets v3 and legacy packages.config | .nupkg archives and positive per-package installation source metadata; Framework-specific edge/source association |
| Swift | Package.resolved v1-v3 coordinates and selected origin assertions | Selected resolver graph mode and resolver failure signals; Pin graph-unavailable annotation and complete PURL semantics |
| Java / Scala | Static POM coordinate declarations | Maven tree JSON/resolver, Gradle locks, sbt locks and JAR/WAR inputs; Scope, inheritance, module and plugin boundaries |
| Debian / RPM archives | No shared contract | .deb/.udeb/.ddeb/.rpm archive interpretation and hashes |
| Go | Static go.mod coordinate declarations | vendor/modules.txt and Go ELF/Mach-O/PE inputs; Root/direct/indirect and replace semantics; optional resolver behavior |
| GitHub Actions | No shared contract | uses refs, reusable workflows, subpaths and unresolved local/dynamic references |
| Rust | Cargo.lock v3/v4 coordinates, edges and selected origins | Selected cargo metadata host graph and feature/target association |
| PHP | composer.lock and object-style installed.json | Source/dist assertion completeness, installed v1 arrays and custom vendor layouts |
| C/C++ | No shared contract | Conan 1/2 representation and graph differences |
| Elixir | No shared contract | Hex/Git/path sources, aliases, checksums and uncertainty |
| Erlang | No shared contract | Rebar v1.1/v1.2/empty locks, Git refs and checksum roles |
| Crystal | No shared contract | Shards v1/v2, paired manifest and VCS/local sources |
| Haskell | No shared contract | Cabal freeze/Stack locks, index-only records and hash roles |
| Julia | No shared contract | Manifest v1/v2/versioned filenames, UUID identity and weak dependency conditions |
| R | renv lock coordinate declarations | Explicit source equality and dependency/category/constraint assertions |
| Conda environments | No shared contract | Unified conda-lock v1, Conda/Pip populations and multi-platform links |
| Pixi | No shared contract | Pixi v6/v7, manifests, source variants and selected environment/platform graphs |
| Apple | No shared contract | CocoaPods subspec and target choices |
| Dart/Flutter | No shared contract | Hosted/Git/path/SDK sources and dependency roles |
| Debian rootfs | Installed coordinate populations; one inactive-status exclusion | Dependency/alternative/version-selection oracles |
| Alpine rootfs | Installed coordinates and one text-v2 edge contract | Binary-v3 formats, providers, compression and graph selection |
| RPM rootfs | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Installed Conda in OCI | One authored prefix interpreted through a Docker archive | Recorded-source status, graph, build/platform qualifiers and filename agreement |
| OCI image | Docker-archive scans of fixed images and authored rootfs wrappers | Direct registry references, local daemon, OCI layout, compressed and multi-platform inputs; Controlled whiteout/opaque-layer and origin-correlation interactions |
| Installed Python in OCI | Scoped installed names/versions and a README exclusion | Installed dependency constraints/markers, vendor layouts and origin sidecars |
| Installed Composer in OCI | One installed.json layout plus lock declarations | Composer v1/custom vendor layouts, source/dist and install-path evidence |
| .NET runtime manifests in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Standalone .NET assemblies in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Installed Node in OCI | Global npm and one conventional installed tree | Debian nodejs/pnpm/Yarn layouts and origin/graph oracles |
| Installed R in OCI | Recorded installed R coordinate population | Config-selected roots, category/constraint graphs and source uncertainty |
| Installed Ruby in OCI | Recorded installed/default gem coordinate populations | Gem home/platform/ABI association, activation and conditional links |
| Java archives in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Stripped Debian images | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Java runtime metadata in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Composer PHARs in OCI | Recorded PHAR-bundled package coordinate population | Compression/footer/hash variants, application identity and complete source/graph semantics |
| Go binaries in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Go binaries in repositories | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Rust binaries in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| PostgreSQL server in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Redis server in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Bun runtime in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Deno runtime in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Apache httpd in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| HAProxy in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| Memcached in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| PHP CLI in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |
| PHP FPM in OCI | No dedicated shared assertion for this declared capability | Identity, field, negative and interaction contracts for the declared input/mode |

## Interpret missing graph and origin coverage correctly

A static go.mod provides root requirement annotations, not other modules' full
adjacency. The current Go resolver verifies selected module inventory and explicitly
records `transitive_graph_unavailable`; a module-to-module graph is not already
implemented simply because a resolver exists. In contrast, checking the existing
direct/indirect annotations needs an additional oracle, not a new selected-graph
capability. See [resolver evidence](../internal/collectors/gomod/resolved.go).

Maven dependency-tree JSON can contain adjacency and Ravel reads it, but no
shared case covers that representation. NuGet installation source metadata is
a different representation from configured feed candidates. SwiftPM pin lists
cannot establish dependency adjacency. These are separate applicability and
capability decisions, not an ecosystem-wide zero or a producer accuracy score.

## Gates and next work

Regression replay checks the selected expectations. Release assessment must
also map each declared claim to an appropriate internal/integration/shared test,
verify incomplete-input signals and standard exports, and account for consumer
metric support. Internal evidence remains **unassessed** in this audit.

Before ending proactive fixture work, close the scoped specification inventory:
review revisions/layouts, principal semantics, contextual negatives, available
fields and important interactions. Define new metrics where coordinate sets
cannot express the claim; add expectations to existing fixtures where the input
already supplies the information. Add new fixtures when a representation or
interaction is actually absent. User bug reports supplement this process.

When supported-input declarations change, review the mappings and additional
claims in `benchmark-scope.json` before updating its source hash. Keep absent
shared evidence distinct from unsupported implementation and from internal tests
that have not been audited. The CI guard checks this inventory's consistency;
it does not certify semantic completeness or release readiness.

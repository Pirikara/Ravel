# Run the shared SBOM benchmark

To measure corpus redundancy, stratified outcomes and bounded source-fault
detection, see [benchmark effectiveness](benchmark-effectiveness.md). This is
separate from the full benchmark gate.

The manual [SBOM benchmark workflow](https://github.com/Pirikara/Ravel/actions/workflows/benchmark.yml)
evaluates the selected Ravel revision against data from
[Pirikara/sbom-benchmark](https://github.com/Pirikara/sbom-benchmark).
Ravel owns the scanner invocation, output adapter, scoring, and reports. The
corpus supplies fixed inputs, expectations, and independent evidence; its code
and recorded oracle commands are not executed by this workflow.

## Start a run

Open **Actions → SBOM benchmark → Run workflow**, then select the Ravel branch
or tag to build. The default inputs run all cases from corpus commit
`bc4d98fc480aa24d71e4d14a65b4fc49faa3cbdb`: **629 authored metadata contracts
and 7 observed container images**, with 647 separately scoped populations.
The authored contracts contain small first-party metadata fixtures, not copies
of real projects. Recent research-derived contracts cover standalone PEP 621/735
declarations, requirements entrypoints, and Maven version requirements; each
case cites its fixed research source and format specification.
Origin assertions also cover npm Git/tarball locators, alternate Cargo indexes,
and SwiftPM v1/v2/v3 pins. NuGet cases check package edges and the absence of
unsubstantiated feed attribution; configured feeds alone are not per-package
sources. SwiftPM pin lists do not supply dependency edges. The corpus's
[field inventory](https://github.com/Pirikara/sbom-benchmark/blob/bc4d98fc480aa24d71e4d14a65b4fc49faa3cbdb/docs/coverage.md#scored-fields-by-ecosystem)
shows the asserted fields and remaining gaps by ecosystem. Conan 1/2, Gradle,
Dart Pub, Julia Manifest v1/v2 and Elixir Mix contracts cover previously
unrepresented input families. The adapter accepts native `requires` and
`depends_on` package links, includes versionless manifest modules, and resolves
Hex application aliases through their package PURLs. Root and runtime records
remain outside dependency populations. Artifact populations separately cover
JAR/WAR, Wheel, NuGet, DEB and RPM file identities; CocoaPods, Rebar,
Cabal/Stack and isolated RPM SQLite records have dedicated contracts. JAR/WAR
package inventory is scored without asserting a runtime dependency graph.

Fifteen bounded interaction models contain 514 complete assignments:
48 npm, 36 uv, 72 Maven, 48 NuGet, 72 Go, 48 Cargo, 48 pnpm,
36 Yarn Berry, 24 Yarn Classic, 12 Gradle, 12 Poetry, 18 Bun, 16 Deno, 12 Composer and 12 Bundler. The pnpm/Yarn models add 108 complete
assignments and two focused pnpm v6 record-layout contracts.
Their assertions distinguish prod/dev/optional declarations, peer contexts,
aliases, locked overrides, merged selectors and parent-bound patch descriptors.
`record_dependencies` checks exact logical source-record endpoints for pnpm and
Berry, including equal-coordinate records. It does not assert physical
placements or effective peer/marker resolution. Missing registry URLs remain
unknown. Only the specified axes and values are exhausted; these cases are not
independent random samples for real-world accuracy confidence intervals.

Gradle's `configuration_memberships` metric additionally checks literal
configuration names per coordinate and input file, including coexisting project
and buildscript locks. A separate order/LF/CRLF pair has identical expectations;
an empty locked configuration must not introduce packages. Poetry interactions
check potential base/extra/group roots across classic and PEP 621/735 manifest
syntax and registry/Git sources. These full native assertions are separate from
the common three-producer projection; configuration memberships remain explicitly
unscored in that comparison. No build scripts or marker activation are evaluated.

Bun interactions add text generations 0/1/2, aliases and prod/dev/optional roots;
Deno interactions add generations 2/3/4/5, source-evidenced runtime roots and
chain/cycle graphs. Standalone Deno specifiers do not establish application roots.
Composer and Bundler interactions score explicit sources and package links,
including contradictory numeric pins and valid empty inventories. Installed
Composer capabilities retain the provider package identity rather than inventing
a physical virtual package or comparing the capability constraint to its provider's
unrelated release. Native root scopes additionally cover Composer prod/dev and
Bundler declared roots; Gemfile groups are not inferred from Gemfile.lock.

| Input | Default | Meaning |
| --- | --- | --- |
| `suite` | `all` | `contracts`, `images`, or both. |
| `case_id` | Empty | Optional exact case ID within the selected suite. |
| `timeout_seconds` | `300` | Per-scan limit, from 1 to 1800 seconds. |

For example, with GitHub CLI:

```sh
gh workflow run benchmark.yml --repo Pirikara/Ravel --ref main -f suite=all
gh workflow run benchmark.yml --repo Pirikara/Ravel --ref main \
  -f suite=contracts -f case_id=npm-alias-lock-contract
```

An unknown case, empty selection, modified corpus checkout, invalid hash, or
unsupported data contract fails the run. Advance the pinned corpus revision in
the workflow through a pull request, after reviewing the changed inputs and
expectations. A new revision must retain the version-1 contract understood by
the consumer. The dispatch form selects cases and the Ravel revision, not an
arbitrary external checkout.

## Execution and resources

The workflow builds the exact Ravel source checkout and records its commit and
container image ID. Shared Go caches are disabled for this workflow. It checks
the corpus hash chain before scanning. Project
fixtures are copied outside the corpus Git checkout so the corpus's own project
identity cannot become fixture metadata. Rootfs fixtures are wrapped into a
deterministic single-layer Docker archive without building or executing a target
image.

Observed images are pulled by their recorded platform-specific manifest digest
and exported with `docker image save`. The consumer checks the saved config's
digest and platform against the case. It does not substitute tags or another
architecture when a registry is unavailable. The Ravel scanner runs on the
runner's native architecture and reads target files statically, so the ARM64
image cases do not require emulation on an AMD64 runner.

Scans run sequentially, offline, with a read-only input and root filesystem,
2 CPUs, and a 1 GiB combined RAM/swap cap. Go's memory target is 256 MiB; temporary
extraction uses a writable disk directory. Image acquisition occurs before the
offline scan. A pull or export has a separate 10-minute limit; the scan step has
a 35-minute limit and the job a 45-minute limit. These are resource limits, not
measurements of peak memory or representative performance benchmarks.

## Read the result

The run's summary contains a Japanese report. Download the
`sbom-benchmark-<run-id>-<attempt>` artifact for:

- `results.json`: execution identities, case and population states, metric
  numerators/denominators, missing and extra coordinates, command lines, exit
  codes, timings, and hashes.
- `report.md`: the readable report, including differences and incomplete cases.
- Per-case native `ravel.json`, scanner stderr, and image preparation logs.
- The requested inputs and Ravel build log.

Results are checkpointed after every case. If a later case times out or the job
is interrupted, the artifact retains the latest checkpoint with `running` or
`not_run` cases visible. Setup failures before the consumer starts are reported
in the summary instead. Artifact upload is attempted even after failure and
retains data for 14 days. Image archives and temporary inputs are removed after
each case; benchmark results are not committed to this repository.

The workflow succeeds only if every selected case passes its declared metrics.
`mismatch`, `unsupported`, preparation/scan/adapter errors, and timeouts are
non-passing states. A scanner exit of zero alone is insufficient. Individual
case failures do not prevent the remaining selected cases from being attempted.

## What is scored

The adapter in [scripts/benchmark_corpus.py](../scripts/benchmark_corpus.py)
compares **distinct name/version coordinates** under the
[corpus contract](https://github.com/Pirikara/sbom-benchmark/blob/bc4d98fc480aa24d71e4d14a65b4fc49faa3cbdb/docs/data-contract.md).
It classifies native package records by PURL ecosystem, or collector evidence
when a PURL is absent. Application roots and runtimes are excluded from external
package populations; an explicit `declared-project` population may use a
declared document root. Installed populations require installed-metadata
collectors. Python system and virtual-environment scopes use the recorded oracle
executable and evidence paths; npm global scopes use `/usr/local/lib/node_modules`.
Selection never filters packages by the expected names.

Where a population requests `declared_origins`, the adapter compares explicit
registry URLs, archive URLs, Git refs, and source subdirectories separately from
package versions. Inferred defaults and development/homepage URLs do not satisfy
these assertions. Extra explicit origins fail as well as missing ones. The metric
checks recorded metadata; it does not authenticate downloaded bytes or an actual
installation origin. Consumers without this optional metric must report it as
unsupported.

Installed populations may request `recorded_origins` instead. This compares
locators explicitly recorded in installation metadata, preserving that status
separately from declared lock sources and inferred defaults. It does not attest
that the package was acquired from that endpoint.

The documented PyPI, NuGet, SwiftPM, Composer, and serialization normalization
rules apply. A missing version maps to unknown, while the literal `UNKNOWN`
remains a different version string. Multiple placements of a coordinate count
once. Debian epochs and revisions and npm scopes remain intact.

Only metrics explicitly declared by each population are scored:

- Coordinate recall compares emitted coordinates against the known set.
- Coordinate precision is evaluated only for closed populations. Unclassified
  package records prevent a closed population from passing; they are shown for
  review rather than automatically labeled false positives.
- Dependency edges compare directed `depends_on` pairs between the population's
  coordinates, excluding root edges and other relationship kinds. This does not
  evaluate placement or conditional activation.
- Declared distribution URLs require native `download_url` origins with
  `status: declared`; inferred registries do not satisfy that metric.
- Source records compare a logical input file/record pointer and its own declared
  origins, independently of the distinct-coordinate inventory. Current adapters
  cover npm `packages` and Cargo/uv/Poetry/PDM `package` records. A swapped origin, collapsed
  record or extra record fails even when the coordinate-wide origin union matches.
- Root dependency declarations compare potential project targets under base,
  named extra/group, Maven declaration scopes, or NuGet target records. This metric does not
  evaluate Boolean marker equivalence or current-environment activation.
- Empty inventories explicitly assert no package in a closed population. They
  have no invented precision/recall values; errors and unsupported inputs do not pass.
- Forbidden coordinates are checked within the specified population and
  lifecycle, not across unrelated declarations or installations.

Observed images have open populations: extra coordinates are retained for
review and are not scored as false positives. Authored contracts check specific
metadata interpretations. Neither suite establishes universal inventory
completeness, a tool ranking, or an overall accuracy percentage. The current
runner invokes Ravel only. A separate coordinate comparison below runs Syft and Trivy.

## Replay locally

Use Python 3.11+ and Docker, check out the pinned corpus, and build a Linux Ravel
container from the source revision you want to evaluate. The workflow shows the
minimal scratch-container build. Then run:

```sh
python3 scripts/benchmark_corpus.py \
  --corpus /path/to/sbom-benchmark \
  --ravel-image ravel-benchmark:local \
  --ravel-commit FULL_RAVEL_COMMIT_SHA \
  --output /path/to/new-result-directory --suite all
```

The output directory must be new and outside the corpus. The default pulls each
recorded image digest. `--image-policy cached` is an explicit local replay option
that requires those exact images to exist in Docker already; it does not fall
back to mutable tags. The report records the chosen policy and the supplied
source identity. Local users are responsible for building the specified Ravel
revision; the workflow itself builds and supplies the checked-out revision.

## Reproduce the three-tool coordinate comparison

The manual [SBOM coordinate comparison workflow](https://github.com/Pirikara/Ravel/actions/workflows/benchmark-compare.yml)
runs Ravel, Syft 1.57.2 and Trivy 0.77.0 against the same pinned corpus inputs.
The default `all-contracts` suite selects **all 629 authored contracts** and their
535 closed populations. Multiple ecosystems and lifecycle populations are scored separately within a case.
The seven observed container images remain outside this
comparison. Logical source-record links and named Node scopes are evaluated
by the native Ravel contract; they remain unscored in the common three-tool
projection. `reviewed20` retains the previous 20-case selection from corpus
PRs #10 and #11. Neither selection represents a random project sample or supports
an overall tool ranking.

```sh
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main \
  -f suite=reviewed20
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main \
  -f case_id=jar-bundled-inventory-contract
```

The optional `case_id` selects a contract within the selected suite;
`timeout_seconds` defaults to 300 per scan (1–1800). The job runs natively on
Linux ARM64. Corpus, Syft/Trivy manifests and Trivy's Java DB are pinned by
immutable digests. Ravel is built from the selected workflow revision. Tools
and the approximately 1 GB compressed Java DB are acquired before scanning.
Per-tool execution states and partial results are saved in each case directory;
the aggregate report is refreshed after each case, avoiding repeated rewrites
of the entire suite around each individual scan. The consumer verifies the unpacked DB's SHA-256; it never substitutes a newer
snapshot on failure. Scans run sequentially and offline with a 1 GiB combined
memory/swap limit. The scan step has a 25-minute limit and the whole job a
40-minute limit; increasing a per-scan timeout does not extend those limits.

Syft uses all built-in package catalogers, with bounded nested archive handling
for Wheel and NuGet. Available development-dependency options are enabled;
Trivy's flag applies to npm, yarn and Gradle, not every ecosystem. Trivy uses
CycloneDX output, rootfs mode for package artifacts, and its experimental RPM
archive analyzer. Exact commands, image IDs, tool versions, DB and input hashes
accompany every result. Docker image IDs can use different digest representations
across storage backends; the pinned manifest reference identifies the external
producer image across environments.

### Common coordinate projection

All three adapters convert their output into the same records: identifier,
ecosystem, name, version, role and source evidence. The same set comparison
then selects package records for the population's ecosystem, or project records
for an explicit `declared-project` population. It never selects records by
expected names. Runtime and document-scope nodes are excluded. Declared,
installed and artifact lifecycles are **not independently scored or filtered**
in this cross-tool projection: it compares package coordinates across the
whole isolated fixture. These results are not full lifecycle-contract passes.

The common projection also recognizes explicit uv `editable = "."` or
`virtual = "."` project roots from hashed input records. It matches both the
input path and normalized coordinate, independently of the expected package
set. This rule applies to all three producers; Trivy's uv result graph supplies
the input path that its library nodes omit. An equal-coordinate package from
another input remains package inventory. Merely being a single graph child
does not establish project identity.

Source-specific interpretation is explicit and reviewable. Maven and Hex names
use PURL identity; RPM/DEB epochs and releases are retained. Syft's Rebar and
gemspec `UNKNOWN` sentinels map to unknown versions only with the corresponding
cataloger and missing metadata version. Actual Git revisions remain versions
when a producer reports them that way. Syft POM project metadata, source
package.json records and matching lock roots identify projects. Trivy's explicit
language-result scopes are excluded; POM/go.mod graph links identify project
nodes, and its reserved Go `stdlib` identity is treated as runtime. An RPM
`rpm-sigmd5` digest source can classify a package even when OS identification
and its PURL are absent. Unclassifiable records or missing names remain visible
as `scope_unresolved`; they are never repaired using the expected ecosystem.

Syft Java-POM `UNKNOWN` is normalized only when its native metadata omits a
version and every recorded input path proves an omitted direct version with
no matching local management entry. Those POM bytes are hash-checked. Literal
`UNKNOWN`, unresolved property expressions, and absent input proof retain the
reported value; this rule never reads expected identities or supplies a version.

Ravel's existing lifecycle-specific scorer also runs as an **audit**, recorded
in `native_lifecycle_audit`. A difference between that audit and the common
projection is reported; the audit cannot replace the primary result. Adapter
tests feed equivalent logical records through all three producers and exercise
scope, roots, aliases, unknown versions and incomplete output. These tests make
assumptions inspectable; they do not constitute independent review.

### Read the comparison

The Japanese summary separates execution from coordinate matching. `exact`
means the scoped coordinate sets match. **A green workflow means all three
tools completed and Ravel matched; it does not mean Syft and Trivy matched.**
External-tool differences stay visible without failing the job. Setup,
execution, timeout or adapter failures fail the run; Ravel differences also fail.
Conan 2 scores all recorded candidates; Julia scores a standalone Manifest;
artifact cases score physical inventory. Scope differences need interpretation,
not a blanket claim that a tool lacks an ecosystem.

The report includes per-case differences, exact-case counts, and micro precision,
recall and F1 over population-coordinate observations. A coordinate repeated in another
case or another named population counts again. A case is exact only if every
population matches. Empty populations contribute no coordinates to these averages. A full-suite micro average is unavailable if any selected case
is unfinished or has unresolved classification; such cases are not silently
omitted. Their missing/extra lists are provisional classified-only differences,
not confirmed false-negative/false-positive counts.
PURL correctness, hashes, named root scopes, source-record preservation, Gradle configuration memberships, lifecycle, placement and runtime activation remain
explicitly unscored for all three producers.

Download `sbom-coordinate-comparison-<run-id>-<attempt>` for `results.json`,
converted records with classification evidence, the report, every native output
and stderr log, and setup metadata. Checkpoints occur before and after every
scan. Artifact upload is attempted after failure and retains data for 14 days;
results are never committed. The report also appears in the job log and summary.
Artifact downloads may require GitHub sign-in. Anyone can fork the repository
and rerun this read-only workflow without repository secrets. Reproducibility
is distinct from third-party verification of the expectations.

For local replay, use native Linux ARM64 Docker images (including Docker on
Apple Silicon), Python 3.11+, the pinned corpus checkout, and a Ravel container
whose `version` includes the full source SHA. Pull the pinned producer images
and download the pinned Java DB using the workflow's acquisition step, then:

```sh
python3 scripts/compare_benchmark.py \
  --corpus /path/to/sbom-benchmark --ravel-image ravel-comparison:local \
  --ravel-commit FULL_RAVEL_COMMIT_SHA --java-cache /path/to/java-cache \
  --suite all-contracts --output /path/to/new-comparison-directory
```

Review changes to versions, schemas, normalizations, case selection and DB
snapshots together through a pull request. These define the experiment;
changing them can change results without a scanner regression.

### Secondary dependency relations

Each population that requests `dependency_edges` additionally compares directed
package-coordinate pairs using Ravel depends_on/requires links, Syft's reversed
`dependency-of` relationships, or Trivy CycloneDX dependencies. Containment and
document scopes are excluded. Populations requesting `root_dependencies` also
compare `root_targets`: the distinct potential project-to-package target set.
This secondary metric deliberately drops named scopes; it is not a full
`root_dependencies` contract pass. Native Ravel-only scoring still tests those
Python/Maven scopes separately.

Relation states and population counts are separate from the primary coordinate
case totals. Missing native graph fields are unsupported, and dangling or
ambiguous package endpoints are unresolved, never a successful empty graph.
Input-record graphs, edge conditions, runtime activation, and physical
placement remain unscored in this comparison. A coordinate match can therefore
coexist with missing or extra relation assertions. Each difference is retained
in JSON and the Japanese report; existing raw producer output remains available.

### Status-aware origin comparison

NuGet relation projection recognizes Syft's native `Project` entry type as a
project role, and its `Direct` type supplies a potential outer-root target even
without a separate root artifact. Trivy's `packages.lock.json` language-result
scope is the root endpoint of its emitted package links; it is not package
inventory or an individual referenced-project identity. This rule does not
reinterpret flat `packages.config` entries as known direct references.

Origin population totals are separate from coordinate and relation totals.
The adapter compares sets of coordinate/kind/URL/revision/subdirectory tuples,
keeping declared sources separate from installation-recorded sources. It never
uses expected identities to select output and never fills missing URLs from
registry defaults, PURLs, homepages or a NuGet source configuration.

| Native producer / records | declared_origins | recorded_origins |
| --- | --- | --- |
| Ravel JSON | Native origins with status declared | Native origins with status recorded_in_install_metadata |
| Syft npm package-lock / Cargo lock entries | Explicit resolved/source locators; local paths excluded | Unsupported |
| Other Syft records | Unsupported | Unsupported |
| Current Trivy CycloneDX adapter | Unsupported | Unsupported |

An unsupported result describes this adapter/format combination, not universal
tool capability, and is never counted as a successful empty set. Syft npm v1 Git
URIs in the native version field can supply a source locator, but the reported
coordinate is preserved, so a locator attached to a wrong version still fails.
Unrepresentable supported locators are unresolved. Clean locators strip userinfo,
query and fragment fields while retaining an explicit VCS revision separately.
Recorded/declared sources do not attest actual acquisition or authentic bytes.
Per-input-record source correspondence remains unscored in the cross-tool run.


### Go replacements and Cargo project conditions

The optional `go_replacements` metric compares explicit Go module/local
replacement declarations separately from required coordinates and URL origins.
Module replacements preserve a target path/version; local replacements preserve
a relative path with no module version. Go declared populations intentionally
retain require coordinates rather than treating a fork as the original module's
release. A producer that chooses effective replacement identity can therefore
differ on this declaration contract; that is not a universal precision claim.
Go root scopes score direct require declarations without inventing package edges.

Cargo native root conditions preserve canonical dependency names, aliases,
optional/target declarations and explicit literal workspace-member manifests.
No feature/host selection, inherited workspace version or glob membership is
claimed. `source_records` checks each external lock record separately.
The common coordinate projection classifies source-less Cargo lock records as
projects only when hashed adjacent/member manifests prove their name/version.
The same path-qualified rule applies to all three tools and does not consult
gold names. Equal-coordinate records in another input remain inventory.

Go replacement comparison is currently adapted from Ravel's declared origin
records. Syft/Trivy carriers for this metric are explicitly unsupported; their
capabilities are not inferred from that adapter status. Cross-tool root targets
still do not score named conditions; the native Ravel contract checks those
conditions separately.

Trivy's anonymous virtual Cargo workspace node is classified as a scope only
when a hashed adjacent manifest proves a package-less workspace and its native
graph links exactly to all independently proven member records. Native Cargo
metadata and the anonymous manifest-hash identity shape are also required.
Missing input proof, wrong paths or incomplete/extra child links remain
unclassified. This follows the pinned
[Trivy implementation](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/fanal/analyzer/language/rust/cargo/cargo.go);
it does not repair package names or versions from expectations.

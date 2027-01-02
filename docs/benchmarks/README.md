# Run the shared SBOM benchmark

The manual [SBOM benchmark workflow](https://github.com/Pirikara/Ravel/actions/workflows/benchmark.yml)
evaluates the selected Ravel revision against data from
[Pirikara/sbom-benchmark](https://github.com/Pirikara/sbom-benchmark).
Ravel owns the scanner invocation, output adapter, scoring, and reports. The
corpus supplies fixed inputs, expectations, and independent evidence; its code
and recorded oracle commands are not executed by this workflow.

A full run also checks upstream repository associations separately from the shared
corpus. `TestUpstreamRepositoryBenchmark` exercises the CLI against fixed responses
for 14 ecosystems. It checks the URL, directory, occurrence and evidence, then
repeats with a different release or Julia UUID to detect false associations.
The same inputs with no registry must produce inferred repository candidates
and leave the distribution origins empty. GitHub Packages and private registry
records must produce zero outgoing requests. These checks measure metadata
interpretation. They do not measure public service
availability or whether a repository actually built an artifact.

```sh
go test -count=1 ./cmd/ravel -run '^TestUpstreamRepositoryBenchmark$'
```

| Question | Guide |
| --- | --- |
| Does Ravel satisfy the corpus expectations? | [Run the shared benchmark](#start-a-run) |
| How do Ravel, Syft, and Trivy compare on the same inputs? | [Three-tool comparison](comparison.md) |
| Which cases detect distinct failures? | [Benchmark effectiveness](effectiveness.md) |
| How are results checked against package-manager records? | [Ground-truth checks](ground-truth.md) |
| How often do the formal inventory profiles reach a decision on real inputs? | [Applicability pilot and consumer checks](../../verification/applicability/README.md) |

## Start a run

Open **Actions → SBOM benchmark → Run workflow**, then select the Ravel branch
or tag to build. Manual runs default to all cases on the corpus repository's
`main` branch. Each run resolves the branch once to a full commit SHA and
records that SHA in the request and results.

Release checks use the baseline in [`CORPUS_COMMIT`](../../scripts/benchmark_corpus.py).
The current baseline is `ce1da804bc0c9de6bef38faa6f6a800b47689529`, with
704 authored cases, 16 observed images, and 706 package populations.
Eight archive cases score immediate containment and member-level declarations or lock records separately. Two additional cases compare each embedded JAR by parent, path, SHA-256 and identity, including file-only records. These metrics are part of the Ravel contract run. The cross-tool comparison keeps its existing coordinate and dependency projections.
The workflow also checks the saved package inventory across lifecycles for each
selected authored package case. See [inventory checks](effectiveness.md#graph-checks-and-selection)
for the scope and the `inventory.json` artifact.

The repository cases score 130 runtime declarations. The image cases check ten
executable version records and six exact tool inventories, including absent
compilers or SDKs. For Java and .NET distributions the CycloneDX adapter reads
Ravel's installation context to distinguish an installation from a dependency.
For an individually identified executable or shared library it checks physical
evidence. The rendered Kubernetes case runs a digest-addressed empty registry
on loopback inside the isolated benchmark container.

| Input | Default | Meaning |
| --- | --- | --- |
| `suite` | `all` | `contracts`, `images`, `runtimes`, or `all`. |
| `case_id` | Empty | Optional exact case ID within the selected suite. |
| `timeout_seconds` | `300` | Per-scan limit, from 1 to 1800 seconds. |
| `corpus_revision` | `latest` | Resolve corpus `main`, use `pinned` for the release baseline, or replay an exact commit by passing its full SHA. |

For example, with GitHub CLI:

```sh
gh workflow run benchmark.yml --repo Pirikara/Ravel --ref main -f suite=all
gh workflow run benchmark.yml --repo Pirikara/Ravel --ref main -f suite=runtimes
gh workflow run benchmark.yml --repo Pirikara/Ravel --ref main \
  -f suite=contracts -f case_id=npm-alias-lock-contract
```

An unknown case, empty selection, modified corpus checkout, invalid hash, or
unsupported data contract fails the run. A new revision must retain the
version-1 contract understood by the consumer. To reproduce a run, pass the
recorded corpus SHA and select the measured Ravel revision. Each dispatch or
rerun with `latest` resolves `main` again. Advance the release baseline through
a pull request after reviewing the changed inputs and expectations.

## Execution and resources

The workflow builds the exact Ravel source checkout and records its commit and
container image ID. It caches Go modules and compilation using the module
files as inputs. Builds and export tests use the same CGO and path settings.
Every run scans the selected inputs and scores fresh output. It checks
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

CI runs at most two observed images and two authored fixtures at a time.
Each scan runs offline with a separate working directory, a read-only input
and root filesystem, 2 CPUs, and a 1 GiB combined RAM/swap cap per container.
The containers share the runner's CPU and disk bandwidth. Go's memory target is 256 MiB; temporary
extraction uses a writable disk directory. Image acquisition occurs before the
offline scan. A pull or export has a separate 10-minute limit; the scan step has
a 35-minute limit and the job a 45-minute limit. These are resource limits, not
measurements of peak memory or representative performance benchmarks.

## Read the result

The run's summary contains the benchmark report. Download the
`sbom-benchmark-<run-id>-<attempt>` artifact for:

- `results.json`: execution identities, case and population states, metric
  numerators/denominators, missing and extra coordinates, command lines, exit
  codes, timings, and hashes.
- `report.md`: the readable report, including differences and incomplete cases.
- Per-case native `ravel.json`, scanner stderr, and image preparation logs.
- The requested inputs and Ravel build log.

Parallel workers save each case's state in its own `case-results.json` at
start and completion. The aggregate report preserves catalog order regardless
of completion order. If the scan step is interrupted, the summary step uses
these checkpoints to reconstruct the report with `running` and `not_run`
cases visible. Setup failures before the consumer starts are reported
in the summary instead. Artifact upload is attempted even after failure and
retains data for 14 days. Image archives and temporary inputs are removed after
each case; benchmark results are not committed to this repository.

The workflow succeeds only if every selected case passes its declared metrics.
`mismatch`, `unsupported`, preparation/scan/adapter errors, and timeouts are
non-passing states. A scanner exit of zero alone is insufficient. Individual
case failures do not prevent the remaining selected cases from being attempted.

## Repository runtimes and SDKs

Select `suite=runtimes` to scan the 28 project fixtures with explicit runtime
oracles. The full suite also runs these checks. Each record identifies a runtime
or SDK, its requested or recorded value, what the version means, its scope, the
registered source file and the field or line supporting it. The adapter checks
the input digest against the corpus and reports missing, extra and unlocatable
records. An explicitly empty set tests for false positives. Cases without a
runtime oracle contribute no runtime score.

For example, the Go fixture emits two independent claims from one file. Losing
either the minimum Go version or the suggested toolchain fails the case even
when every package still matches. The pnpm fixture checks the development
runtime requests, the resolver's three selected interpreters and a registry
package named `node`. The report keeps runtime scores separate from package
coordinates and observed image inventories.

## What the pinned corpus covers

The authored contracts contain small first-party metadata fixtures, not copies
of real projects. Recent research-derived contracts cover standalone PEP 621/735
declarations, requirements entrypoints, and Maven version requirements; each
case cites its fixed research source and format specification.
Origin assertions also cover npm Git/tarball locators, alternate Cargo indexes,
and SwiftPM v1/v2/v3 pins. NuGet cases check package edges and the absence of
unsubstantiated feed attribution; configured feeds alone are not per-package
sources. SwiftPM pin lists do not supply dependency edges. The corpus's
[field inventory](https://github.com/Pirikara/sbom-benchmark/blob/ce1da804bc0c9de6bef38faa6f6a800b47689529/docs/coverage.md#scored-fields-by-ecosystem)
shows the asserted fields and remaining gaps by ecosystem. Conan 1/2, Gradle,
Dart Pub, Julia Manifest v1/v2 and Elixir Mix contracts cover previously
unrepresented input families. The adapter accepts native `requires` and
`depends_on` package links, includes versionless manifest modules, and resolves
Hex application aliases through their package PURLs. Root and runtime records
remain outside dependency populations. Artifact populations separately cover
JAR/WAR, Wheel, NuGet, DEB and RPM file identities; CocoaPods, Rebar,
Cabal/Stack and isolated RPM SQLite records have dedicated contracts. JAR/WAR
package inventory is scored without asserting a runtime dependency graph.

The npm tarball and Ruby gem contracts check SHA-256 on the component identified
by the embedded metadata. Declared but unbundled requirements are excluded.
This digest check applies to the Ravel-only suite. The multi-tool comparison
does not score hashes. Local npm lock applications count as dependencies when
referenced by a dependency edge. Workspace membership alone is insufficient.
Separate contracts check Git revisions in Shards, Python and Conda entries in
Pixi and conda-lock, Maven resolver trees, sbt locks, WordPress plugin headers
and GitHub Actions references.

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
and buildscript locks. Three cases cover legacy files, partial migration across
projects and stale records under explicitly empty configurations.
A separate order/LF/CRLF pair has identical expectations.
An empty locked configuration must not introduce packages. Poetry interactions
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
Bundler declared roots. Gemfile groups cannot be inferred from Gemfile.lock.
Two Bundler cases also compare spec lines, their own registry evidence and
same-target links across native variants and generic Ruby fallback.

## Export checks

After a successful run the workflow checks the SHA-256 of each scored Ravel
JSON document and passes it through both exporters. It validates the schemas
and compares unconditional dependency pairs and conditional links by endpoint,
role and condition. It checks PURL presence and the exact value for each native
component against its CycloneDX `bom-ref` and corresponding SPDX package ID.
This catches identifiers swapped between occurrences, including nested components.
For each nonempty component, runtime and tool PURL, the workflow also checks
that `packageurl-go` can parse and serialize it without changing the string.
The check preserves the case of Go module paths because lowercasing can
merge distinct modules. It still normalizes versions and qualifiers.
This syntax check cannot establish that the identifier names the right package.
It does not independently establish that each native declaration is correct.
The image lock correlation format has separate integration tests.

Full runs also build a small Go executable offline from fictional modules.
The compiler records a local replacement in the binary. The check scans the
same bytes in a directory and an OCI image, verifies the embedded dependency
and its local path, and checks that neither export claims the requested
release or a registry PURL. This generated check is counted separately from
the pinned corpus.

To replay the conversion checks against an extracted workflow artifact, run

```sh
RAVEL_BENCHMARK_RESULTS_DIR="$PWD/ravel-benchmark-results" \
  go test -count=1 ./integration -run '^TestBenchmarkExports$'
```

## What is scored

The adapter in [scripts/benchmark_corpus.py](../../scripts/benchmark_corpus.py)
compares **distinct name/version coordinates** under the
[corpus contract](https://github.com/Pirikara/sbom-benchmark/blob/ce1da804bc0c9de6bef38faa6f6a800b47689529/docs/data-contract.md).
It classifies native package records by PURL ecosystem, or collector evidence
when a PURL is absent. Application roots and runtimes are excluded from external
package populations; an explicit `declared-project` population may use a
declared document root. Installed populations require installed-metadata
collectors. Python system and virtual-environment scopes use the recorded oracle
executable and evidence paths; npm global scopes use `/usr/local/lib/node_modules`.
Selection never filters packages by the expected names.

### Package URL checks

The Ravel workflow adds a [PURL check](../../scripts/benchmark_purls.py)
for authored file inputs. It uses the pinned package names, versions, source
records and origins in `expected.json`. Some fixtures also need information
from their inputs, such as a Maven classifier or a Bundler platform. Review
the fixture-specific expectations when updating the corpus pin. The shared
corpus metrics and the cross-tool comparison keep their original scope.

The check identifies each owner by collector evidence, lifecycle, name and
version before looking at its PURL. Where the corpus supplies `source_records`,
it also matches the input path and record pointer. The Bundler platform fixture
uses the two spec lines in its pinned lockfile for the same purpose.
Otherwise the check covers every
occurrence of the expected coordinate and counts the coordinate once.
For example, a scoped npm name must have an encoded scope as in
[`pkg:npm/%40team/lib@1.0.0`](https://github.com/package-url/purl-spec/blob/main/types/npm-definition.json).
An ordinary Yarn record and its patched variant can have identical names and
versions but different expectations.
For PyPI, the default index is checked in declared origins and omitted from
the PURL. An alternate index requires a `repository_url` qualifier.

The report separates required identifiers and required absence. A file
population with a missing PURL rule fails with `undefined_expectation`. A required absence still needs a matching component. Dropping that
component fails the check. Wrong identifiers, including incorrect or missing
source qualifiers, fail the case. NuGet ID case and Composer's optional leading
`v` follow the corpus coordinate rules. The rules for withholding an identifier
are Ravel output policy. They do not imply that the PURL specification
prohibits all other representations.

The check covers native JSON. It makes no assertion about runtime-only cases,
live images or unspecified placements. See `metrics.purls` in `results.json` for
the per-population counts and differences.

The pinned [RPM](https://github.com/package-url/purl-spec/blob/main/types/rpm-definition.json)
and [DEB](https://github.com/package-url/purl-spec/blob/main/types/deb-definition.json)
fixtures without a vendor must omit the PURL. Neither their file names nor
their package formats identify a distribution. For Debian and Alpine rootfs
fixtures, the scorer reads the vendor and release from the hashed
`etc/os-release` and the architecture from the matching installed record.
The local shard and the gemspec
with an unresolved project version also lack evidence for a remote package ID.

For a full Git commit and repository URL, expect a `vcs_url` qualifier.
The [Julia type](https://github.com/package-url/purl-spec/blob/main/types/julia-definition.json)
also requires its UUID. A [CocoaPods subspec](https://github.com/package-url/purl-spec/blob/main/types/cocoapods-definition.json)
retains its subpath. For Git-only renv and Shards entries the Ravel profile
uses [generic](https://github.com/package-url/purl-spec/blob/main/types/generic-definition.json)
with the namespace `r` or `shards`. A commit-only shard has no release version.

### Lifecycle and source evidence

NuGet project references count as declarations even when pinned. Lockfiles,
assets and packages.config supply resolved records. A nested project can
contribute both stages to one scan. The native scorer reports records from
the other stage under `other_lifecycle_components`. Missing lifecycle evidence
fails closed populations. The cross-tool comparison still reports the full
fixture projection for every producer.

The native scorer can read a target framework from a project edge with one
`TargetFramework` equality. Compound MSBuild expressions need explicit
framework evidence. The project collector can supply this for central package
versions selected across literal `TargetFrameworks` by quoted equality or
inequality, `And`, `Or`, and parentheses. It uses literal properties from the
scanned files and retains the original expressions.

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
runner invokes Ravel only. The [three-tool comparison](comparison.md) also runs Syft and Trivy.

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

Local runs are sequential by default. Add `--parallel` to use the CI worker limits.
The output directory must be new and outside the corpus. The default pulls each
recorded image digest. `--image-policy cached` is an explicit local replay option
that requires those exact images to exist in Docker already; it does not fall
back to mutable tags. The report records the chosen policy and the supplied
source identity. Local users are responsible for building the specified Ravel
revision; the workflow itself builds and supplies the checked-out revision.

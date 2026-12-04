# Run the shared SBOM benchmark

The manual [SBOM benchmark workflow](https://github.com/Pirikara/Ravel/actions/workflows/benchmark.yml)
evaluates the selected Ravel revision against data from
[Pirikara/sbom-benchmark](https://github.com/Pirikara/sbom-benchmark).
Ravel owns the scanner invocation, output adapter, scoring, and reports. The
corpus supplies fixed inputs, expectations, and independent evidence; its code
and recorded oracle commands are not executed by this workflow.

## Start a run

Open **Actions → SBOM benchmark → Run workflow**, then select the Ravel branch
or tag to build. The default inputs run all cases from corpus commit
`5d3afef8ab5a2745db3c75e4b34f77102fb26c67`: **81 authored metadata contracts
and 7 observed container images**, with 95 separately scoped populations.
The authored contracts contain small first-party metadata fixtures, not copies
of real projects. Recent research-derived contracts cover standalone PEP 621/735
declarations, requirements entrypoints, and Maven version requirements; each
case cites its fixed research source and format specification.
Origin assertions also cover npm Git/tarball locators, alternate Cargo indexes,
and SwiftPM v1/v2/v3 pins. NuGet cases check package edges and the absence of
unsubstantiated feed attribution; configured feeds alone are not per-package
sources. SwiftPM pin lists do not supply dependency edges. The corpus's
[field inventory](https://github.com/Pirikara/sbom-benchmark/blob/5d3afef8ab5a2745db3c75e4b34f77102fb26c67/docs/coverage.md#scored-fields-by-ecosystem)
shows the asserted fields and remaining gaps by ecosystem. Conan 1/2, Gradle,
Dart Pub, Julia Manifest v1/v2 and Elixir Mix contracts cover previously
unrepresented input families. The adapter accepts native `requires` and
`depends_on` package links, includes versionless manifest modules, and resolves
Hex application aliases through their package PURLs. Root and runtime records
remain outside dependency populations. Artifact populations separately cover
JAR/WAR, Wheel, NuGet, DEB and RPM file identities; CocoaPods, Rebar,
Cabal/Stack and isolated RPM SQLite records have dedicated contracts. JAR/WAR
package inventory is scored without asserting a runtime dependency graph.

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
[corpus contract](https://github.com/Pirikara/sbom-benchmark/blob/5d3afef8ab5a2745db3c75e4b34f77102fb26c67/docs/data-contract.md).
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
runs Ravel, Syft 1.57.2 and Trivy 0.77.0 on the same **20 authored contracts**:
the eight language-format contracts added in corpus PR #10 and twelve
ecosystem/artifact contracts added in PR #11. This is a scoped comparison of
distinct names and versions, not the full 88-case benchmark or a tool ranking.
The corpus remains data-only; execution and adaptation live in Ravel.

```sh
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main \
  -f case_id=jar-bundled-inventory-contract
```

The optional `case_id` selects one of those 20 contracts; `timeout_seconds`
defaults to 300 per scan (1–1800). The job runs natively on Linux ARM64. Corpus,
Syft/Trivy manifests and Trivy's Java DB are pinned by immutable digests.
Ravel is built from the selected workflow revision. Tools and the approximately
1 GB compressed Java DB are acquired before scanning. The consumer verifies
the unpacked DB's SHA-256; it never substitutes a newer snapshot on failure.
Scans run sequentially and offline with the same 1 GiB memory/swap limit.
The scan step has a 25-minute limit and the whole job a 40-minute limit;
raising a per-scan timeout does not extend these batch limits.

Both external tools use development dependencies and broad cataloging options.
Syft uses all built-in package catalogers, with bounded nested archive handling
for Wheel and NuGet. Trivy uses CycloneDX output, rootfs mode for package
artifacts, and its experimental RPM archive analyzer. The exact commands,
image IDs, tool versions, DB hash and input hashes accompany every result.

The [consumer](../scripts/compare_benchmark.py) has explicit schema checks and
normalizations: Maven group/artifact and Hex package aliases use PURL identity;
RPM/DEB epochs and releases are retained. Syft's Rebar `UNKNOWN` sentinel maps
to an unknown version only when that cataloger also lacks a metadata version.
Actual Git revisions are never normalized to release versions or discarded.
Trivy's explicitly marked language-result scope nodes are excluded. When an
isolated RPM database lacks OS identification and package PURLs, its explicit
`rpm-sigmd5` digest provenance still identifies RPM records; expected names or
the expected ecosystem never supply a missing classification.
Unknown output classes produce `scope_unresolved`, not a clean match. Expected
package names never filter the output. Conan 2 scores all recorded candidates;
Julia scores a standalone Manifest; artifact cases score physical inventory.
Differences in these scopes require interpretation, not a blanket claim that
a tool lacks an ecosystem.

The Japanese summary separates `execution_state` from `coordinate_state`.
`exact` means the scoped coordinate sets match. **A green workflow means all
three tools completed and Ravel matched; it does not mean Syft and Trivy matched.**
External-tool differences remain visible without failing the job. Setup,
execution, timeout or adapter failures fail the run; Ravel differences also fail.
Origins, dependency edges, PURL correctness, hashes, placement and runtime
activation are explicitly unscored for all three tools in this comparison.

Download `sbom-coordinate-comparison-<run-id>-<attempt>` for `results.json`,
the report, every native output and stderr log, and setup metadata. Results are
checkpointed before and after every scan. Artifacts are attempted after failure,
retained for 14 days, and never committed. The report also appears in the job
log and summary. Artifact downloads may require GitHub sign-in; anyone can fork
the public repository and rerun this read-only workflow without repository secrets.
Reproducibility does not constitute third-party verification of the expectations.

For local replay, use native Linux ARM64 Docker images (including Docker on
Apple Silicon), Python 3.11+, the pinned corpus checkout, and a Ravel container
whose `version` includes the full source SHA. Pull the pinned producer images
and download the pinned Java DB using the acquisition step in the workflow, then:

```sh
python3 scripts/compare_benchmark.py \
  --corpus /path/to/sbom-benchmark --ravel-image ravel-comparison:local \
  --ravel-commit FULL_RAVEL_COMMIT_SHA --java-cache /path/to/java-cache \
  --output /path/to/new-comparison-directory
```

Review changes to producer versions, schemas, normalizations, cases and DB
snapshots together through a pull request. These settings define the experiment;
changing them can change the result without a scanner regression.

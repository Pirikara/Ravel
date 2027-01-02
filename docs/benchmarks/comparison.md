# Compare Ravel, Syft, and Trivy

The manual [SBOM coordinate comparison workflow](https://github.com/Pirikara/Ravel/actions/workflows/benchmark-compare.yml)
runs Ravel, Syft 1.57.2 and Trivy 0.77.0 against one corpus commit. The default
`corpus_revision=latest` resolves the corpus repository's `main` at the start
of the run. Use `pinned` for the release baseline or pass a full SHA to replay
a specific run. With `suite=auto`, the usual accuracy run uses `all-contracts`,
which selects the authored cases
with package expectations. Runtime-only fixtures are available in the native
runtime suite. The common three-tool projection does not score
repository runtime declarations. Multiple ecosystems and lifecycle populations are scored separately within a case.
Observed container images remain outside this
comparison. Logical source-record links and named Node scopes are evaluated
by the native Ravel contract; they remain unscored in the common three-tool
projection. `reviewed20` retains the previous 20-case selection from corpus
PRs #10 and #11. Neither selection represents a random project sample or supports
an overall tool ranking.

```sh
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main \
  -f measure_time=true
gh workflow run benchmark-compare.yml --repo Pirikara/Ravel --ref main \
  -f case_id=jar-bundled-inventory-contract
```

The optional `case_id` selects a contract within the selected suite;
`timeout_seconds` defaults to 300 per scan (1–1800). The job runs natively on
Linux ARM64. Corpus, Syft/Trivy manifests and Trivy's Java DB are pinned by
immutable digests. Ravel is built from the selected workflow revision. Tools
and the approximately 1 GB compressed Java DB are acquired before scanning.
The consumer verifies the unpacked DB's SHA-256. The accuracy run processes up
to four cases concurrently and scans each case's three tools in order. Every scan is
offline with its own scratch directory and a 1 GiB combined memory/swap limit.
The scan step has a 25-minute limit and the whole job a 40-minute limit.
Increasing a per-scan timeout does not extend those limits.

Syft uses all built-in package catalogers, with bounded nested archive handling
for Wheel, NuGet, npm tarballs and Ruby gems. Available development-dependency options are enabled;
Trivy's flag applies to npm, yarn and Gradle, not every ecosystem. Trivy uses
CycloneDX output, rootfs mode for package artifacts, and its experimental RPM
archive analyzer. Exact commands, image IDs, tool versions, DB and input hashes
accompany every result. Docker image IDs can use different digest representations
across storage backends; the pinned manifest reference identifies the external
producer image across environments.

## Common coordinate projection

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

For npm v2+ locks the same input-path rule uses the explicit root entry in
`packages[""]`. A matching dependency name in the lock blocks this inference.
For an isolated Gemfile.lock, all three adapters split a Ruby platform suffix
only when the exact name and version-with-suffix appear in a spec and the
platform is explicitly listed. The original version remains in the record's
evidence. The benchmark validates these releases with Bundler's lock reader.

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

Syft's Swift and Pipenv `UNKNOWN` values require a matching reader and metadata
type, an unversioned PURL and a unique unversioned reference at every reported
path in the hashed inputs. Swift pins must also agree on revision. The raw
version stays in the evidence. A literal `UNKNOWN` version remains distinct.

Each completed scan also exercises the scorer on copies. Reversing record and
edge order must preserve each population's scores and differences. For an exact
nonempty inventory, changing one expected release to a version absent from the
answer must cause a mismatch. Applicable checks appear in `scoring_checks`.
A failed control is an adapter error. Neither control changes the saved inputs,
native output, or original results.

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

## What the score includes

| Report term | Unit and meaning |
| --- | --- |
| Matched | Distinct name/version coordinates in both the expected and reported sets of a population. |
| Missing | Expected coordinates absent from the reported set. |
| Unexpected | Reported coordinates outside the expected set of a closed population. The JSON field is `extra`. |
| Out of scope | Classified records whose ecosystem or role excludes them from that population. The `out_of_scope` array indexes the population's `records` array from zero, including records without a package coordinate. |
| Unclassified | Records of the selected role whose ecosystem or name cannot be determined. The population remains unscored. |
| Unsupported | A requested relationship or origin metric that the producer's output cannot establish. It has its own count. |

The coverage table counts out-of-scope and unclassified record observations
across completed populations. The same record may be scored in one population
and appear outside another. For example, a JAR in a RubyGem can be out of scope
for the Gem population even when all expected Gem coordinates match. Its
correctness needs a population that actually evaluates Maven records.
The new coverage counts leave the projection, existing `exact` meaning, and
precision and recall denominators intact. In an open-world image inventory,
observations beyond the reference list need their own investigation.
The optional `benchmark_effectiveness.py` analysis breaks down these record
counts by input format and ecosystem in `scope_records_by_population`.

## Read the comparison

The Actions summary puts **Found / Expected** (recall) first, followed by
**Matches / Reported** (precision), exact cases, missed packages and extra
packages. Both rates include their counts and use the same cases for every tool.
It reports the size of that common set and each tool's completion and
classification coverage. Findings on dependency relations and origins appear
in the artifact. Workflow success requires all three scans and their adapters
to complete for each selected input. The [SBOM benchmark](../../.github/workflows/benchmark.yml)
is the Ravel regression gate.

Turn on `measure_time` to compare elapsed time. With `suite=auto`, this runs
`reviewed20`, or the exact case if you supply `case_id`. The time comparison
runs one container at a time on the same runner, rotates the tool order
across cases, and uses the same two-CPU limit. It reports the median per case
and the sum over cases with timings from all three tools. Durations cover
container startup through exit. Each case has one observation per tool.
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
converted records with classification evidence, the full `report.md`, every
native output and stderr log, and setup metadata. Each case is checkpointed
before and after every scan. If the scan step stops early, the summary is
rebuilt from those checkpoints with the original number of selected cases.
Artifact upload is attempted after failure and retains data for 14 days.
Artifact downloads may require GitHub sign-in. Anyone can fork the repository
and rerun this read-only workflow without repository secrets. Reproducibility
is distinct from third-party verification of the expectations.

### Archive a reference run

The [2027-01-01 evidence release](https://github.com/Pirikara/Ravel/releases/tag/benchmark-evidence-53137487536-1)
preserves the original Actions ZIP for run 53137487536, attempt 1, and its
SHA-256. Its replay regenerated the comparison from all 2,292 raw tool
outputs and the pinned corpus and adapter. The release includes complete
instructions for replay without Docker or scanners.

For a new reference run, prepare the archive with GitHub CLI and `jq`.

```sh
scripts/archive_benchmark_comparison.sh RUN_ID ATTEMPT comparison/reference-run
(cd comparison/reference-run && shasum -a 256 -c SHA256SUMS)
```

The script downloads the original ZIP and checks the digest reported by
GitHub Actions. Extract it and run `replay_benchmark_comparison.py` with the
recorded Ravel and corpus checkouts and the extracted `comparison-results`
directory. Confirm the proposed assets are suitable for public distribution.
Publish the bundle as a separate non-version evidence release under
`benchmark-evidence-RUN_ID-ATTEMPT` targeting the recorded Ravel commit.
Upload assets to a draft before publication so the repository's release
immutability applies to the full bundle.

To rerun the scanners, use native Linux ARM64 Docker images (including Docker on
Apple Silicon), Python 3.11+, the pinned corpus checkout, and a Ravel container
whose `version` includes the full source SHA. Pull the pinned producer images
and download the pinned Java DB using the workflow's acquisition step, then:

```sh
python3 scripts/compare_benchmark.py \
  --corpus /path/to/sbom-benchmark --corpus-commit FULL_CORPUS_COMMIT_SHA \
  --ravel-image ravel-comparison:local \
  --ravel-commit FULL_RAVEL_COMMIT_SHA --java-cache /path/to/java-cache \
  --suite all-contracts --jobs 4 --output comparison/new-comparison-directory
```

For serial timing, replace `--jobs 4` with `--measure-time` and select
`--suite reviewed20` or pass an exact case.

Review changes to versions, schemas, normalizations, case selection and DB
snapshots together through a pull request. These define the experiment;
changing them can change results without a scanner regression.

For a versionless Yarn root, Trivy must report exactly one direct child of
the Yarn result scope with the adjacent `package.json` path as its package ID.
Its name must match the hash-verified root manifest, which must omit the
version. Unversioned members cannot qualify under this rule.

## Secondary dependency relations

Each population that requests `dependency_edges` additionally compares directed
package-coordinate pairs using Ravel depends_on/requires links (including locked
optional targets in Node graphs), Syft's reversed
`dependency-of` relationships, or Trivy CycloneDX dependencies. Containment and
document scopes are excluded. Populations requesting `root_dependencies` also
compare `root_targets`: the distinct potential project-to-package target set.
This secondary metric deliberately drops named scopes; it is not a full
`root_dependencies` contract pass. Native Ravel-only scoring still tests those
Python/Maven scopes separately.

Relation states and population counts are separate from the primary coordinate
case totals. Missing native graph fields are unsupported, and dangling or
ambiguous package endpoints are unresolved. An empty set of edges, root targets
or origins can only pass a negative assertion when all expected coordinates
are present. When a coordinate is missing, the coordinate result still shows
the omission and the empty assertion is marked `scope_unresolved`.
Input-record graphs, edge conditions, runtime activation, and physical
placement remain unscored in this comparison. A coordinate match can therefore
coexist with missing or extra relation assertions. Each difference is retained
in JSON and the Japanese report; existing raw producer output remains available.

## Status-aware origin comparison

NuGet relation projection recognizes Syft's native `Project` entry type as a
project role, and its `Direct` type supplies a potential outer-root target even
without a separate root artifact. Trivy's CycloneDX links from a file
scope can also represent containment, including packages with no known parent
([Trivy v0.77.0 encoder](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/sbom/io/encode.go#L555-L578)).
The comparison retains file-to-package links in `scope_links`. When a link
has no corresponding explicit project edge, the direct-target metric is
`scope_unresolved`, including for NuGet. Package-to-package edges remain
independently scoreable.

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


## Go replacements and Cargo project conditions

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

## Compare output formats on a fixed capture

For selected authored cases, reuse `TestBenchmarkExports` to export a saved
Ravel JSON capture, validate both standard schemas, and check PURL ownership,
dependency endpoints and conditions, and containment. Setting
`RAVEL_BENCHMARK_EXPORTS_DIR` also saves the validated exports and the
format-specific counts from Ravel's existing loss report.

```sh
RAVEL_BENCHMARK_RESULTS_DIR="$PWD/artifact/comparison-results" \
RAVEL_BENCHMARK_EXPORTS_DIR="$PWD/format-exports" \
  go test -count=1 ./integration -run '^TestBenchmarkExports$/pnpm-bridge-peer-v1-contract$'

python3 scripts/compare_benchmark_formats.py \
  --corpus /path/to/pinned-corpus --saved artifact/comparison-results \
  --exports format-exports --output comparison/formats \
  --case pnpm-bridge-peer-v1-contract
```

The format comparison uses the pinned Syft converter offline, the saved Trivy
CycloneDX, and the Ravel export of the same native capture. It reports standard
coordinate results, coordinate-level edges where requested, and changes in the
number of records per coordinate. Native Ravel contract results and conversion
losses are reported separately. For the historical capture, Trivy has a
CycloneDX baseline and no native report. The standard comparison does not
establish snapshot identity, alias resolution, conditional equivalence, source
attribution, or containment. The native and export checks cover those claims
only where the corresponding input and format carry the necessary evidence.

## Observed OCI image pilot

The manual [observed image workflow](../../.github/workflows/benchmark-observed-images.yml)
evaluates Debian Bookworm and Python 3.13 arm64 from the corpus. Each tool
scans the same Docker archive saved from the platform-specific digest. The
runner verifies the archive's recorded image config and platform before scans.
A separate artifact records the three raw outputs, commands, hashes and
results. This output stays separate from authored fixture scores.

OS package counts use the observed installed dpkg population. The Python
population asks whether reported coordinates cover the distributions visible
to the recorded interpreter. Separate system and venv observations, when
present in a selected case, have separate rows. A coordinate match alone
establishes neither filesystem placement nor visibility of a specific scanner
record. Physical attribution needs independent location evidence. Additional
records are retained as unadjudicated observations. Recall uses only the
specified observation, so it gives no image-wide recall or false-positive rate.

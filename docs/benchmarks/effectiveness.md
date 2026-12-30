# Evaluate benchmark effectiveness

Run **SBOM benchmark effectiveness** without a comparison ID to measure source
fault detection. That mode resolves corpus `main` by default. Set
`corpus_revision` to `pinned` for the release baseline or use a full SHA for an
exact replay. To analyze cross-tool results and propose a smoke suite, supply
a full coordinate-comparison run ID. The workflow uses the corpus SHA recorded
in that comparison artifact.

```sh
gh workflow run benchmark-effectiveness.yml --repo Pirikara/Ravel --ref main \
  -f source_faults=true
```

The Japanese Actions summary separates three questions. Did unmodified Ravel
pass the selected inputs? Did each test suite detect its intentional edits?
Which edits did the fixed inputs miss after all checks? Counts for
the two suites have different denominators. Expand the tables for individual
formats and edits. The artifact contains the same report in
`analysis/report-ja.md` and the measurements in `analysis/results.json`.

Regular CI reports the smaller graph suite, [OCI image models](#oci-image-models) and Lean table checks separately.
It does not run the source edits.

For cross-tool analysis add `-f comparison_run_id="$RUN_ID"` and leave
`corpus_revision` blank. Use a successful run of `benchmark-compare.yml` whose
output-adapter revision matches the consumer's. The workflow verifies the artifact digest, corpus
hash chain, producer references, scan resources and raw output/log hashes. It
replays every common projection and the native Ravel assertions before analysis.
Artifacts from an expired run or different adapter revision cannot silently
become comparable results. No downloaded code or corpus oracle is executed.

The cross-tool report and machine-readable results include:

- Input-format, ecosystem and metric strata, with explicit unsupported and
  unclassified states. Coordinate averages distinguish population weighting
  from equal weighting of input strata or ecosystems. Input strata distinguish
  format versions and mixed inputs; they are not the corpus's input-family count.
- Groups with byte-identical inputs, identical expectation files, or matching
  observed outcome vectors. Equal outcomes are symptoms, not independent defect
  IDs. Equal expectations under different inputs do not establish redundancy.
- A catalog-order cumulative curve of observed outcomes, factor pairs and source
  seeds. This is a retrospective analysis at fixed tool versions, not a history
  of defects discovered during development.
- An empirical smoke-subset proposal. It retains every case outside a bounded
  interaction model, all defined factor pairs, assertion features/polarities,
  input-stratum outcome signatures and detected source seeds. Greedy selection
  is not a minimum-set proof. The report quantifies lost higher-order coverage.
  Selection can overfit the measured tool versions; full-factorial coverage and
  future fault detection are not preserved guarantees. The proposal is an
  artifact, not a new default suite or a committed comparison result.

## Source-level regression seeds

With `source_faults=true`, the workflow archives the selected Ravel commit into
temporary storage, builds an unmodified baseline, and independently applies sixteen
isolated edits to the scanner:

- Drop the direct requirements of a uv script while keeping all locked packages.
- Strip the Swift Git suffix before trailing slashes, losing the repository PURL.
- Leave NuGet child declarations separate from the parent restore result.
- Ignore Poetry ranges when a name has multiple locked candidates.
- Accept a sole Poetry candidate without checking its range.
- Treat all apk fuzzy constraints as unverified.
- Remove pnpm's development declaration group.
- Remove Yarn Classic's development declaration group.
- Disable Berry's parent-bound patch-descriptor lookup.
- Confuse pnpm snapshot record locations with package metadata locations.
- For each of npm and Bun, drop regular package edges, stop traversal after
  direct dependencies, or suppress unreachable-package diagnostics.

The first ten seeds model historical regressions. The six graph edits are
controlled experiments. Applicability follows input filenames, not expected package
names. All applicable inputs are scanned through the normal CLI, sequentially,
offline, read-only, with two CPUs and a combined 1 GiB memory/swap limit. Inputs
and their package scripts are never executed. Only the scanner source is built.
The checkout itself is not modified, and only image tags created by the runner
are removed afterward.

The baseline must pass. A source pattern that no longer matches exactly once,
a build failure, timeout, scan error or adapter error is an invalid experiment,
not a killed mutant. Successful scans whose asserted results differ are recorded
as detections. A seed with no detections survives; it is not rewritten to force
a passing score. Source/patch/image identities and raw results are retained.

The workflow requires each established edit in `REQUIRED_DETECTIONS` to have
a witness in at least one of the population, diagnostic or inventory checks.
The report lists the evidence in `detected_by` and records any missing IDs
in `missing_required_detections`. A missing required detection fails the
analysis after the reports are written. New edits outside that set are
exploratory. A comparison-only run makes no claim about these checks.
The generated and shared suites overlap on six npm and Bun edits.

## Graph checks and selection

The native assertions check each lifecycle separately. The regular benchmark
and the effectiveness replay also apply the common comparison adapter to
saved Ravel output for authored package cases. This checks distinct names and
versions across stages within each ecosystem and role. An extra versionless
declaration can pass a restore-only assertion and still fail this check.
Identical coordinates count once. This check does not assess occurrence counts.
Observed images and runtime-only cases are excluded. The regular workflow
records differences in `inventory.json` and fails on any mismatch.
An unclassified inventory invalidates the measurement.

Separately, on single-manager
npm and Bun documents, the analyzer follows all emitted edges from the
project root and each Bun workspace application until the set stops growing.
The remaining names, including multiplicities, must match the
`unreachable_graph` diagnostics. Older Bun documents can also carry a
workspace summary warning, which is excluded from this per-package check.
This checks internal consistency. Missing edges can still produce consistent
diagnostics, and equal names can hide a swap between IDs.

The report gives the smallest set of fixed cases detecting every seed caught by
any of these checks. Dynamic programming retains the shortest witness for each attainable
set of seed IDs, breaking ties by case ID. Undetected seeds stay visible. This
minimum only preserves observed detections. The broader smoke suite also preserves
factor pairs and keeps contract, inventory and diagnostic detections separate.

## Generated graph checks

The regular Go tests exercise 4,557 graph inputs across 18 collector modes.
The manual workflow expands this to 541,712 inputs. Both enumerate assignments
within explicit bounds. The same topology can appear in multiple formats. These
counts are separate from the shared corpus and are not statistical samples.

Each input has a root and three distinct, fixed-version packages (four in the
expanded run, except for Go). Edges are directed, with no self-edges or edges
into the root. Counts below are **per format**.

| Input | Graphs admitted | Regular | Expanded |
| --- | --- | ---: | ---: |
| npm v3, Bun v1 | All graphs, including disconnected components | 512 | 65,536 |
| pnpm v9, Yarn Classic, Yarn Berry, uv, Poetry, Composer, Gradle resolution result | All packages reachable from the root | 304 | 46,592 |
| Deno v5 with npm imports | Nonempty explicit imports, including stale lock entries | 448 | 61,440 |
| Cargo v4, NuGet v2, Bundler | Reachable acyclic graphs | 79 | 3,377 |
| Maven dependency tree | Rooted trees | 16 | 125 |
| dpkg status, APK installed, RPM SQLite | All packages installed, arbitrary package edges | 64 | 4,096 |
| Go module selection | All graphs on three local modules | 512 | 512 |

The tests check exact package identities, edge endpoints, direction and kind.
The reachability oracle intersects all root-containing sets closed under the
**input** edges. Each format has a specific interpretation.

- npm and Bun report unreachable names. Deno selects the packages reachable
  from literal imports and reports a graph-wide limitation. Cargo preserves
  uncertainty about features and targets on transitive edges.
- Maven and Gradle consume synthetic resolver output. The tests exercise the
  conversion to an inventory without invoking those build systems.
- Go runs the local toolchain offline with local replacements and Go 1.16
  module semantics to avoid graph pruning. The oracle predicts selected modules.
  Only root declarations supply direct edges. The document must disclose that
  transitive edges are unavailable. The model stays at three modules to bound
  the number of Go processes.
- Installed databases distinguish installation edges from dependency edges.
  The generators use unambiguous package names and ordinary requirements.

### Occurrence identity and export checks

Each graph also goes through both JSON exporters. The tests read the serialized
CycloneDX and SPDX documents and compare packages by occurrence ID. They check
names, versions, PURLs, hashes, declared registries, download URLs and the exact
set of unconditional dependency pairs. Two declarations can share a target.
The tests compare both endpoints, role and condition of each conditional
annotation. A conditional edge alone must never establish an unconditional
dependency.
The checks cover flat, unpatched inventories with at most one download URL per
occurrence. They verify preservation of the specified fields, with platform
checked in CycloneDX. They do not validate every possible export field.

A separate suite generates 129 scenarios in two record orders each. Both orders
must satisfy the same expectations derived from the input factors. IDs, input
digests and evidence line numbers may vary. These tests run in both modes.

| Input | Scenarios | What changes |
| --- | ---: | --- |
| npm | 96 | Two nested copies of one package. Vary version, download host, integrity, alias, optional role and selector (exact, compatible range or conflict). Include contradictory metadata to test evidence retention. |
| NuGet | 8 | Two frameworks. Vary requested version, ID casing and whether the second target contains its dependency. |
| uv | 9 | Cross OS, architecture and Python markers with base, extra and dependency group declarations. Preserve conditions without evaluating them on the host. |
| dpkg | 8 | Vary the epoch of a virtual provide, provider architecture and installed fallback. |
| APK | 8 | Cross four advertised versions (absent, below, equal, above) with a second provider present or absent. |

Eight more inputs distinguish zero dependencies, empty bytes, truncated JSON
and unsupported lock versions in npm and NuGet. Six must return an error.
The 260 successful parses in these focused checks also go through the embedded
Ravel, CycloneDX and SPDX schemas. Native JSON must retain conditional edges,
source records and graph diagnostics.

The manual workflow checks 35 isolated source edits with Go overlays against
the smaller suite. Six exercise lost edges and diagnostics in npm and Bun,
15 misclassify a package dependency as direct, and one removes the Go graph
limitation. Four more change dependency matching or conditions. Nine alter
exported identifiers, hashes, locations, conditional edges, completeness
annotations or deduplication.
Each edit must trigger its expected assertion after a passing baseline. These
checks do not change the sixteen source edits scored against fixed cases.

### Executable graph specifications

[Closure.lean](../../scripts/graphmodel/Closure.lean) relates paths to the least
root-containing set closed under successors. It also proves that an injective
change of occurrence IDs preserves and reflects reachability.

[Oracle.lean](../../scripts/graphmodel/Oracle.lean) implements the finite
calculations. Two results connect their output bits to the specifications.

- `reach_entry_iff` proves that a package bit is set exactly when the input
  mask admits a path from the root to that package. Lean generates 512 and
  65,536 results for the three- and four-package layouts. The Go tests use
  these results for graph selection, expected inventories and orphan reports.
- `export_entry_iff` proves that an endpoint pair is selected exactly when
  the input mask includes at least one unconditional declaration for that pair.
  `export_iff_path` connects this selection to paths under injective IDs.

The dedicated export test uses two occurrences sharing a name, version and
PURL. Each of four ordered pairs has two unconditional roles and one optional
role. All 4,096 assignments run in both declaration orders through CycloneDX
and SPDX. The test reads expected pairs directly from Lean's table. This is
a synthetic document model, independent of any package manager's grammar.
The other export tests continue to check field preservation against the
collected document.

Each table in `scripts/graphmodel/testdata` starts with ordered endpoint pairs
(source digit then target digit, root 0). The hex digit at zero-based offset
`mask` in the remaining text, ignoring line breaks, gives the expected bit set.
In the reachability tables input bit i selects pair i, and output bit 0 denotes
package 1. In the export table the three input bits per pair denote plain,
optional and second plain declarations, in that order. Output bit i denotes
pair i. The proofs cover the bit computations for arbitrary finite layouts.
File serialization, the Go decoder, package format semantics and the actual
collectors and exporters remain subject to executable tests.

Regular CI checks the proofs with Lean 4.25.0, treats warnings as errors and
compares regenerated tables byte for byte. The checked-in tables let Go tests
run offline without Lean. Run these commands from the repository root.

```sh
mise exec -- go test -count=1 ./scripts/graphmodel ./internal/collectors/gradle
RAVEL_GRAPH_EXHAUSTIVE=1 mise exec -- go test -count=1 ./scripts/graphmodel ./internal/collectors/gradle
mise exec -- python3 scripts/check_graph_seeds.py
# With Lean 4.25.0 on PATH, no extra Lean libraries
bash scripts/graphmodel/oracle.sh
# Only after an intentional specification or layout change
bash scripts/graphmodel/oracle.sh generate
```

## OCI image models

Regular CI generates temporary local OCI layouts, runs the image collector and
decodes its CycloneDX and SPDX output. No image pull, Docker daemon or execution
of image contents is needed for these tests.

| Test | Finite inputs | Checks |
| --- | --- | --- |
| `TestOCIModelLayers` | 4,096 assignments × 3 layouts | PURLs, evidence paths, installed edges, npm and Python dependency targets and conditions in native and exported graphs |
| `TestOCIModelOwnership` | 1,296 assignments | Node binary and header agreement, ELF ownership and diagnostics, JAR count and digest, amd64 selection across both manifest orders |
| `TestOCIModelSources` | 729 assignments | Recorded URLs, absent origins and occurrence IDs across two installations each of npm, Python and Composer, including both exports |
| `TestOCIModelControls` | 12 output edits | Each checker must accept the clean baseline and reject the corresponding edit |

Each of the three inventory models also checks export preservation against the
native document. The comparison binds names, versions, context, hashes,
source status and structured evidence to each exported occurrence. It counts
repeated annotations separately. These checks run on the model outputs and
do not increase the number of assignments.

Separate CLI tests compare both formats and the reported loss counts on
local layouts and archives. They include conflicting and deleted lockfiles,
an empty inventory, recorded installation sources and a nested JAR.
The Kubernetes test checks the exact containment endpoints for two images
that install the same package. The mutation test rewires a lock dependency,
exchanges equal-coordinate owners and alters evidence and source claims.
Run these checks with

```sh
go test -count=1 ./integration -run 'TestOCI(Export|ImageLockfile|OtherEcosystem|InstalledSourceRecords)|TestKubernetesManifestImageSBOM'
```

The Go comparisons exercise actual exports. The Lean models cover the
specified input assignments and do not prove the interchange encoders.

The first row places dpkg, npm, Python, RubyGems, Composer and PEAR in the same
image. Each can retain, delete, update or recreate a package under an opaque
directory. The same assignments run with two layers, reversed entries and a
compressed upper layer, and a separately rendered single layer. Several inputs
share the same final state. The counts measure executions within these models.
They do not estimate accuracy on arbitrary images.

[Image.lean](../../scripts/imagemodel/Image.lean) proves that applying changes
from the bottom agrees with looking up the newest applicable change for each
slot, and that unrelated layers and flattening preserve its value.
[Evidence.lean](../../scripts/imagemodel/Evidence.lean) checks the rules for
runtime selection, matching a single owner's digest and looking up a source
by occurrence. CI regenerates the tables with Lean 4.25.0 and compares their
bytes. Mapping real paths to slots, parsing archives, choosing evidence and
projecting a graph into each format are tested in Go. The proofs cover the
abstract rules only.

Run the models locally with the checked-in tables. On failure the summary
shows the layout and zero-based assignment index. The index identifies a row
in the corresponding table under `scripts/imagemodel/testdata`. The control
test reports the name of the edit instead.

```sh
go test -count=1 -v ./integration -run '^TestOCIModel'
# Optional, with Lean 4.25.0 on PATH
bash scripts/imagemodel/oracle.sh
```

## Local replay

Python 3.12+ is sufficient for analysis. Source replay also needs Go and Docker
with Linux ARM64 support. On a development checkout configured with mise:

```sh
mise exec -- python3 scripts/benchmark_faults.py \
  --corpus ../sbom-benchmark --output /tmp/ravel-source-faults
python3 scripts/benchmark_effectiveness.py \
  --corpus ../sbom-benchmark \
  --source-faults /tmp/ravel-source-faults --output /tmp/ravel-effectiveness
```

Output directories must be new and outside the corpus. Add
`--comparison /path/to/comparison-artifact.zip` for cross-tool analysis.
With a comparison, omit `--source-faults`
for descriptive analysis only; the report marks source mutation as not run.
`--artifact-metadata` optionally verifies a ZIP against trusted GitHub artifact
API metadata. Reusing comparison data does not rerun the three scanners.
Historical scan-time sums exclude setup and reporting and are not a speedup
measurement for the proposed subset.

The separate Berry formatting regression also keeps compact YAML (without blank
record separators or quoted keys) semantically equivalent in Ravel. Byte hashes
and line numbers are expected to change; identities, logical records and graph
must remain unchanged.

# Evaluate benchmark effectiveness

Run **SBOM benchmark effectiveness** without a comparison ID to measure source
fault detection on the pinned corpus. Supply a full coordinate-comparison run
ID to also analyze cross-tool results and propose a smoke suite. Both modes
leave the full benchmark gate and shared data unchanged.

```sh
gh workflow run benchmark-effectiveness.yml --repo Pirikara/Ravel --ref main \
  -f source_faults=true
```

For cross-tool analysis add `-f comparison_run_id="$RUN_ID"`. Use a successful
run of `benchmark-compare.yml` for the consumer's current corpus
and output-adapter revision. The workflow verifies the artifact digest, corpus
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
temporary storage, builds an unmodified baseline, and independently applies ten
single-expression edits to production collectors:

- Remove pnpm's development declaration group.
- Remove Yarn Classic's development declaration group.
- Disable Berry's parent-bound patch-descriptor lookup.
- Confuse pnpm snapshot record locations with package metadata locations.
- For each of npm and Bun, drop regular package edges, stop traversal after
  direct dependencies, or suppress unreachable-package diagnostics.

The first four seeds model historical regressions. The six graph edits are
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

## Graph checks and selection

The shared assertions score the declared metrics. Separately, on single-manager
npm and Bun documents, the analyzer expands the root along all emitted edges
until stable. The remaining names, including multiplicities, must match the
`unreachable_graph` diagnostics. Bun's separate workspace warning is excluded.
This checks internal consistency. Missing edges can still produce consistent
diagnostics, and equal names can hide a swap between IDs.

The report gives the smallest set of fixed cases detecting every seed caught by
either check. Dynamic programming retains the shortest witness for each attainable
set of seed IDs, breaking ties by case ID. Undetected seeds stay visible. This
minimum only preserves observed detections. The broader smoke suite also preserves
factor pairs and keeps contract and diagnostic detections separate.

An independent Go test writes npm v3 and Bun v1 locks for every directed graph
on a root and three distinct, fixed-version packages. Only ordinary dependencies
are modeled, with no self-edges or edges into the root. It checks package identity,
edge endpoints, direction and kind, and the exact unreachable names. The oracle
intersects all root-containing sets closed under the **input** edges. The manual
workflow also checks four packages (65,536 graphs per manager) and replays all
six graph edits against the smaller suite with Go overlays. These synthetic
checks are separate from the shared corpus totals.

`Closure.lean` proves that the intersection equals path reachability and is the
least fixed point of adding the root to the successors of a set. The proof covers
arbitrary graphs. The executable checks cover only the stated finite model.
Neither verifies the Go source by proof or models installation.

```sh
mise exec -- go test -count=1 ./scripts/graphmodel
RAVEL_GRAPH_EXHAUSTIVE=1 mise exec -- go test -count=1 ./scripts/graphmodel
mise exec -- python3 scripts/check_graph_seeds.py
# Optional proof check with Lean 4.25.0, no extra libraries
lean scripts/graphmodel/Closure.lean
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

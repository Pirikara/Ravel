# Evaluate benchmark effectiveness

The manual **SBOM benchmark effectiveness** workflow evaluates the pinned shared
corpus using an existing successful, full coordinate-comparison run. It does
not add fixtures or replace the full benchmark gate. Scanner invocation,
source-fault replay and analysis remain in Ravel; the shared corpus stays data-only.

```sh
gh workflow run benchmark-effectiveness.yml --repo Pirikara/Ravel --ref main \
  -f comparison_run_id=47684156144 -f source_faults=true
```

Use a successful run of `benchmark-compare.yml` for the consumer's current corpus
and output-adapter revision. The workflow verifies the artifact digest, corpus
hash chain, producer references, scan resources and raw output/log hashes. It
replays every common projection and the native Ravel assertions before analysis.
Artifacts from an expired run or different adapter revision cannot silently
become comparable results. No downloaded code or corpus oracle is executed.

The Japanese report and machine-readable results include:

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
temporary storage, builds an unmodified baseline, and independently applies four
single-expression edits to production collectors:

- Remove pnpm's development declaration group.
- Remove Yarn Classic's development declaration group.
- Disable Berry's parent-bound patch-descriptor lookup.
- Confuse pnpm snapshot record locations with package metadata locations.

These are four seeds covering three historical failure modes in two collectors.
They do not estimate a mutation score for the whole parser implementation or for
other producers. Applicability follows input filenames, not expected package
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

## Local replay

Python 3.12+ is sufficient for analysis. Source replay also needs Go and Docker
with Linux ARM64 support. On a development checkout configured with mise:

```sh
mise exec -- python3 scripts/benchmark_faults.py \
  --corpus ../sbom-benchmark --output /tmp/ravel-source-faults
python3 scripts/benchmark_effectiveness.py \
  --corpus ../sbom-benchmark --comparison /path/to/comparison-artifact.zip \
  --source-faults /tmp/ravel-source-faults --output /tmp/ravel-effectiveness
```

Output directories must be new and outside the corpus. Omit `--source-faults`
for descriptive analysis only; the report marks source mutation as not run.
`--artifact-metadata` optionally verifies a ZIP against trusted GitHub artifact
API metadata. Reusing comparison data does not rerun the three scanners.
Historical scan-time sums exclude setup and reporting and are not a speedup
measurement for the proposed subset.

The separate Berry formatting regression also keeps compact YAML (without blank
record separators or quoted keys) semantically equivalent in Ravel. Byte hashes
and line numbers are expected to change; identities, logical records and graph
must remain unchanged.

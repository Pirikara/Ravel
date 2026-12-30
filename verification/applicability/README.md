# Inventory applicability and consumer checks

The [evaluation script](../../scripts/benchmark_applicability.py) measures
how often an inventory profile can decide a case. The reference comparisons
measure agreement on particular facts. A lock outside the profile can still
be compared with npm. Neither rate measures general SBOM accuracy.

The [npm graph comparison](npm-graphs.md) separately evaluates placements
and dependencies with and without the root manifest. The [installation
check](npm-installs.md) follows a fresh resolution to installed OCI metadata.

## Fixed inputs and independent references

The [pilot manifest](pilot.json) pins a convenience sample of root npm
locks and Linux amd64 images for repeatable regression checks. It includes
locks outside the supported generation and images without a dpkg database.
Keep these cases in the denominator. Evaluate changes in applicability on
a separate sample chosen before running the scanner.

- For npm, verify the lock digest at the pinned commit. The independent
  [Python inventory rules](../npm/inventory.py) classify the whole lock.
  To diagnose overlapping exclusions the runner also checks each v2/v3
  record with the required root. Each probe reports its first rejection
  and leaves the decision on the original lock unchanged.
- For images, the [input reader](../../scripts/applicability_inputs.py)
  inspects the exported filesystem of a stopped container. Only a successful
  export and matching absence record establish a missing database. A
  missing local file is an acquisition failure.
- For each present database, follow the [dpkg-query protocol](../dpkg/README.md#reference-data)
  with the pinned arm64 Debian oracle and dpkg-query 1.22.22. To audit a
  flat snapshot, mount the directory containing `status` as `/db`. The
  [baseline](../dpkg/baseline.py) checks the sorted inventory against the
  pinned count and digest before comparing occurrences, evidence lines
  and installed membership with the native file. This checks the extracted
  records. It cannot establish which files exist in the final image.
- [Arborist 10.0.2](observe.cjs) from npm 12.0.2 reads the virtual tree
  offline with scripts disabled. For v2/v3 we compare non-root, non-link
  nodes with components by escaped location, package name and version as
  a multiset. A wrong endpoint or installation decision is outside this
  comparison. The input is an isolated lock, with no sibling manifest.

## Reproduce

For a manual [CI run](../../.github/workflows/ci.yml), enable
`quality_evaluation`. This adds the reader tests, pilot, npm graph
comparisons and installation check. The `inventory-applicability` artifact retains the manifest, summary,
verifier reports and placement differences for 14 days. Normal pull requests
run the [offline harness tests](../../scripts/test_benchmark_applicability.py).
The pilot adds no threshold to releases.

For a local run use Go, Python 3.11+, uv, Node 24.18.0, Docker, curl 7.71+ and
the [Lean build tools](../lean/README.md#build-and-run). On macOS put the
system compiler ahead of Lean's bundled clang on PATH for the Go build.
Run from the repository root. Keep the tools in a temporary directory
and local evidence under the ignored `comparison/` directory.

```sh
set -eu
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
mkdir -p comparison
run=$(mktemp -d "$PWD/comparison/inventory.XXXXXXXX")
go build -o "$work/ravel" ./cmd/ravel
bash verification/lean/build.sh "$work/tools"
bash verification/npm/replay.sh "$work/npm-replay"
uv run verification/npm/consumers.py "$work/ravel"
uv run scripts/benchmark_applicability.py "$work/ravel" "$work/tools/ravel-verify" \
  --fetch --inputs "$run/inputs" --output "$run/first" --npm-root "$work/npm-replay/package"
uv run --offline scripts/benchmark_applicability.py "$work/ravel" "$work/tools/ravel-verify" \
  --inputs "$run/inputs" --output "$run/replay" --npm-root "$work/npm-replay/package"
echo "$run"
```

The second run reuses the snapshots and cached Python dependencies.
Omitting `--npm-root` skips the Arborist comparison and records
`not_requested`. A custom `--manifest` can select either or both profiles.
For offline inputs supply `<id>/package-lock.json`, `<id>/status` or the
`<id>/absent.json` observation saved by the fetch step. Keep new populations
in a separate manifest. Never remove cases after seeing a failure.

### Read the result

Start with `summary.json`. The runner writes all selected rows as pending
before acquisition and checkpoints after every case. Results are grouped by
profile and lock generation or platform. The [metrics](../../docs/quality/metrics.md#applicability-and-verdicts)
keep failed acquisitions, timeouts, missing reports and exclusions in the
denominator. A null rate has no justified denominator. Distinct input counts
refer to acquired file bytes within each group.

- Each case has a new workspace outside Git with `SOURCE_DATE_EPOCH=0`.
  Local results include command logs, snapshots, candidate bytes, reports
  and, when available, the raw npm observation and differences. The summary
  records the evaluator checkout separately from the executable digests.
- The runner checks the [report schema](../lean/report.schema.json),
  profile, stage, spec revision, launcher, reader, input, candidate, exit
  code and claim statuses. Only bound `verified` and `mismatch` reports
  enter the decision count. Inspect mismatches before assigning a cause.
- Exit 0 means the requested measurement completed without a reported
  disagreement. Unsupported and invalid inputs remain visible. Exit 1
  indicates an incomplete run. A completed run with a mismatch exits 2.
  The `complete` field tracks execution, independently of agreement.

## Consumer regression suite

The [reader checks](../npm/consumers.py) separately replay all eight
[fixed graphs](../npm/fixtures/graphs.json) in npm v2 and v3. They check the
native occurrence and edge mapping, then import CycloneDX 1.7 using
cyclonedx-python-lib 11.5.0 and SPDX 2.3 using spdx-tools 0.8.3. Both
readers must expose the expected identities, ordinary edges and conditional
annotations. The comparison interprets Ravel annotations explicitly.
A generic reader may ignore them.

Twelve negative controls exercise a redirected dependency between equal
coordinates, a conditional edge promoted to unconditional and a missing
loss count, once per format and lock generation. The first two controls
must parse in the independent consumer before the relationship check
rejects them. These are regression cases, separate from the real sample.

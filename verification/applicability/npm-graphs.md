# npm graph comparison with Arborist

Can an offline scan recover the placements and dependency relationships that
npm reads from the same files? Compare each lock in isolation and then with
the root `package.json` from the same commit. The second comparison tests
[override handling](../../docs/reference/supported-inputs.md#npm-lockfiles-and-root-overrides).
The [formal inventory pilot](README.md) still uses only the lock.

## Regression inputs

The [manifest](npm-graphs.json) pins each lock and companion file by
commit and SHA-256. It reuses lock pins from the [inventory manifest](pilot.json)
and checks that manifest's digest. All groups, including `holdout`, are
known regression inputs. Use fresh projects for an independent evaluation.

When a discrepancy is confirmed, add a [reduced test](../../internal/collectors/npm/overrides_test.go)
that describes the expected relationship and what would invalidate it.
Keep exploratory inputs and measurement reports in `comparison/` as
described in the [quality strategy](../../docs/quality/strategy.md#where-to-keep-evidence).

## Comparison boundary

- The [observer](observe.cjs) loads the virtual tree offline with package
  scripts disabled. Each reader receives a fresh directory containing just
  the chosen files. No packages are installed.
- Compare non-root, non-link placements as a multiset of escaped lock
  location, name and version. Keep a named local link target with its empty
  version. A link resolves to its target, including the project root.
- Compare valid outgoing requests that have targets. Exclude implicit
  workspace membership. Map ordinary requests to `direct` at the root and
  `depends_on` elsewhere. Map development to `direct_dev`, optional to
  `optional` and both peer types to `peer_requirement`. The latter two
  roles carry the same value as a condition. Collapse identical projected
  reference facts. An extra copy in scanner output is a mismatch.
- The [runner](../../scripts/benchmark_npm_graphs.py) maps component IDs
  to placements and checks the lock snapshot and evidence digests. Lock
  edges must point to their requester. Manifest evidence must point to a
  selector under `overrides`. These checks establish the source and location.
  They cannot prove the correct rule was selected in every context.
- Compare diagnostics separately. Arborist's `unmatched` includes requests
  without valid targets, including absent optional dependencies. Ravel's
  `unresolved` counts `unresolved_dependency` issues. These definitions
  differ. Matching graphs can still have partial coverage. This comparison
  does not establish installation choices or the correctness of
  [the draft verifier](../../spec/npm-lock-v2v3-graph-v1.md).

## Reproduce

Use Go, Python 3.11+, Node 24.18.0 and curl 7.71+ from the repository root.
The first run downloads pinned inputs. The second reuses the verified files.

```sh
set -eu
work=$(mktemp -d)
mkdir -p comparison
run=$(mktemp -d "$PWD/comparison/npm-graphs.XXXXXXXX")
go build -o "$work/ravel" ./cmd/ravel
bash verification/npm/replay.sh "$work/npm-replay"
python3 scripts/benchmark_npm_graphs.py "$work/ravel" --fetch \
  --npm-root "$work/npm-replay/package" --inputs "$run/inputs" --output "$run/first"
python3 scripts/benchmark_npm_graphs.py "$work/ravel" \
  --npm-root "$work/npm-replay/package" --inputs "$run/inputs" --output "$run/replay"
echo "$run"
```

Use `--group` for one named group. To compare scanner revisions, pass each
binary to the same runner with the same inputs and a new output directory.
The runner checkpoints `summary.json` before acquisition and after each
case. Failed rows remain in the denominator and contribute no edge counts.
Inspect `<id>/<mode>/differences.json`, the raw observations and logs.
Exit 1 indicates an incomplete evaluation, exit 2 a completed evaluation
with differences and exit 0 complete agreement on the checked facts.

## Follow the graph through both exports

Add `--consumers` and run with uv to use the same pinned readers as the
[fixed cases](README.md#consumer-regression-suite). Reuse the inputs above.

```sh
uv run scripts/benchmark_npm_graphs.py "$work/ravel" --consumers \
  --npm-root "$work/npm-replay/package" --inputs "$run/inputs" --output "$run/exports"
```

Each lock and each lock with its manifest contributes one row per format.
The native comparison must first establish a unique mapping from npm
placements to Ravel IDs. A failed or mismatched native check leaves both
exports `blocked` and the evaluation incomplete. Otherwise the runner scans
fresh copies of the same inputs for CycloneDX 1.7 and SPDX 2.3.

Read `rows[].exports` in `summary.json`. Each format has a separate result
and digests for the exported file and its coverage report. Inspect the
following checks when investigating a disagreement.

| Check | What it compares |
| --- | --- |
| `emitted` | Occurrences and directed relationships in the JSON before a library can merge duplicates. |
| `imported` | The same expected facts against objects read by cyclonedx-python-lib or spdx-tools. |
| `coverage` | The requested format, package and edge counts against npm, manager, totals, graph and origin states and issues against the native scan, and loss counts for annotated conditions, omitted edge kinds and omitted coverage issues. |

The [expected graph](../../scripts/benchmark_npm_graphs.py) uses the npm
observation for non-root names, versions and edge endpoints. The native
document supplies opaque IDs and the root metadata. The occurrence count
includes the root. Ordinary links collapse by directed pair. Conditional
annotations also retain role and condition. Loss counts refer to source
records before that collapse. The [reader adapters](../npm/readers.py)
explicitly interpret Ravel annotations. A consumer following only
`dependsOn` or `DEPENDS_ON` recovers the ordinary links.

A failed scan or parser counts as a failed check. A completed comparison
with missing or extra facts is a mismatch. Check each stage separately.
These checks do not establish schema validity, correct coverage judgments,
installation behavior or support in other consumers.

Manual [CI](../../.github/workflows/ci.yml) with `quality_evaluation`
enables `--consumers`, reuses pilot locks via `--pilot-inputs` and retains
the summary and differences in `npm-graph-comparisons` for 14 days. Ordinary
pull requests run the offline [graph](../../scripts/test_benchmark_npm_graphs.py)
and [export](../../scripts/test_npm_exports.py) controls without external readers.

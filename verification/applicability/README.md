# Inventory applicability and consumer checks

The [evaluation script](../../scripts/benchmark_applicability.py) measures
how often an inventory profile can decide a case. The reference comparisons
measure agreement on particular facts. A lock outside the profile can still
be compared with npm. Neither rate measures general SBOM accuracy.

The [npm graph comparison](npm-graphs.md) separately evaluates placements
and dependencies with and without the root manifest.

## First measurement

The [pilot manifest](pilot.json) was frozen before running the scanner or
classifying support. The local run used the v0.3.39 scanner sources
(`7e20ead0f853851833c3a0b080d088f174006aed`), Go 1.27.4, Lean 4.25.0,
Python 3.12.10 and Node 24.18.0 on macOS arm64. All 16 snapshots were
accounted for. The sample is small and deliberately selected.

| Selected population | Valid formal decisions | Verified | Independent observation |
| --- | ---: | ---: | --- |
| 11 npm v3 locks | 0/11 | 0/11 | All 6,596 placements agreed with Arborist on location, name and version. |
| 1 npm v1 lock | 0/1 | 0/1 | Outside both v2/v3 comparisons. |
| 4 Linux amd64 images | 3/4 | 3/4 | Three status files contained 301 installed records in total. All matched the dpkg-query references. One export had no main database. |

All twelve locks returned `unsupported`. There were zero conclusive npm
decisions, so the mismatch rate among decisions is undefined. The three
available databases all verified. This result covers the extracted records.
It does not verify layer reconstruction, actual file presence or the entire
image. The independent dpkg reference only labels records. Independent
classification of full dpkg input grammar remains undecided.

### What limits npm coverage

The independent [Python inventory rules](../npm/inventory.py) stopped on a
dependency selector in seven files, a version in three, a name in one and the
lockfile generation in one. The first reason hides overlapping exclusions.
As a diagnostic, the runner also checks each v2/v3 package record in isolation
with the required root. Each record contributes its first rejection only.
These probes never change the result on the original lock.

| Record-level exclusion | v3 locks with this reason | Locks with only this reason observed |
| --- | ---: | ---: |
| Version outside ordinary numeric triples | 11 | 1 |
| Dependency protocol, alias or path | 9 | 0 |
| Alias or ambiguous name | 9 | 0 |
| Special record such as a link or bundled package | 9 | 0 |

Supporting more version spellings alone could recover **at most one** of
these eleven locks. Keep the broad placement comparison while evaluating
which additional rules are well specified enough to verify together. Any
new profile should also be evaluated on fresh projects. This pilot is now
a known sample.

### Selection and reference data

- We selected six GitHub Actions and six JavaScript projects with a root
  `package-lock.json` at pinned commits. The Actions were chosen directly.
  The other six were the first available root locks in a convenience list
  of libraries and tools. This favors projects that commit locks. Only
  availability was considered when choosing the locks. A truncated download
  was restored from the same commit and the twelve Git blob IDs were checked
  before measurement. Replays require the pinned file hashes.
- The four Docker Official Images came from `memcached:1.6-bookworm`,
  `httpd:2.4-bookworm`, `haproxy:3.2-bookworm` and `caddy:2.10-alpine`.
  Each manifest digest pins the Linux amd64 variant. We included a different
  base distribution to exercise absence. The [input reader](../../scripts/applicability_inputs.py)
  inspects the exported filesystem of a created, stopped container. It never
  starts a target image. Only a successful export and a matching absence
  record count as a missing database. A missing local file is an acquisition
  failure.
- For each present database, we followed the [dpkg-query protocol](../dpkg/README.md#reference-data)
  with the pinned arm64 Debian oracle and dpkg-query 1.22.22. To audit these
  flat snapshots, mount the directory containing `status` as `/db`. The
  [baseline](../dpkg/baseline.py) checks the sorted inventory against the
  pinned count and digest before comparing occurrences, evidence lines
  and installed membership with the native file.
- [Arborist 10.0.2](observe.cjs) from npm 12.0.2 reads the virtual tree
  offline with scripts disabled. For v2/v3 we compare non-root, non-link
  nodes with components by escaped location, package name and version as
  a multiset. A wrong endpoint or installation decision is outside this
  comparison. The input is an isolated lock, with no sibling manifest.

## Reproduce

For a manual [CI run](../../.github/workflows/ci.yml), enable
`quality_evaluation`. This adds the reader tests, pilot and npm graph
comparisons. The `inventory-applicability` artifact retains the manifest, summary,
verifier reports and placement differences for 14 days. Normal pull requests
run the [offline harness tests](../../scripts/test_benchmark_applicability.py).
The pilot adds no threshold to releases.

For a local run use Go, Python 3.11+, uv, Node 24.18.0, Docker, curl 7.71+ and
the [Lean build tools](../lean/README.md#build-and-run). On macOS put the
system compiler ahead of Lean's bundled clang on PATH for the Go build.
Run from the repository root with a temporary directory outside Git.

```sh
set -eu
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
go build -o "$work/ravel" ./cmd/ravel
bash verification/lean/build.sh "$work/tools"
bash verification/npm/replay.sh "$work/npm-replay"
uv run verification/npm/consumers.py "$work/ravel"
uv run scripts/benchmark_applicability.py "$work/ravel" "$work/tools/ravel-verify" \
  --fetch --inputs "$work/inputs" --output "$work/first" --npm-root "$work/npm-replay/package"
uv run --offline scripts/benchmark_applicability.py "$work/ravel" "$work/tools/ravel-verify" \
  --inputs "$work/inputs" --output "$work/replay" --npm-root "$work/npm-replay/package"
echo "$work"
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
readers exposed the expected identities, ordinary edges and conditional
annotations in all 32 imports. The comparison interprets Ravel annotations
explicitly. A generic reader may ignore them.

Twelve negative controls exercise a redirected dependency between equal
coordinates, a conditional edge promoted to unconditional and a missing
loss count, once per format and lock generation. The first two controls
must parse in the independent consumer before the relationship check
rejects them. These are regression cases, separate from the real sample.

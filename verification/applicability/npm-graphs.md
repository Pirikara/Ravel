# npm graph comparison with Arborist

Can an offline scan recover the placements and dependency relationships that
npm reads from the same files? Compare each lock in isolation and then with
the root `package.json` from the same commit. The second comparison tests
[override handling](../../docs/reference/supported-inputs.md#npm-lockfiles-and-root-overrides).
The [formal inventory pilot](README.md) still uses only the lock.

## Measurement

The [pinned sample](npm-graphs.json) contains 29 projects with 3 v2 and 26
v3 locks. The scanner at `fd280a1d5894987eb6aa30ba4f1d8b109724dc82` and
the revised scanner used the same comparison code and byte-identical
Arborist observations. The local runs used Go 1.27.4, Python 3.12.10 and
Node 24.18.0 on macOS arm64 with npm 12.0.2 and Arborist 10.0.2.

| Input | Exact projects before | Exact projects after | Expected placements | Expected edges | Missing / extra edges before | Missing / extra edges after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lock alone | 23/29 | 29/29 | 18,393 | 35,004 | 3 / 4 | 0 / 0 |
| Lock and manifest | 16/29 | 29/29 | 18,393 | 35,035 | 34 / 4 | 0 / 0 |

Two placements were missing before in each mode. All placements matched
afterwards. In the original eleven eligible locks, the manifest explains
four missing `glob` edges in setup-java, two `brace-expansion` edges in
setup-python and one `uri-js` alias in upload-artifact. jQuery also had an
extra optional peer edge for a name already present as an ordinary dependency.

### What the first runs showed

Each group was pinned before its first comparison. Later groups used the
scanner with fixes from earlier groups. The table above replays **known
cases**. It cannot estimate accuracy on new repositories.

| Group | Selection | First lock run | First paired run | Finding |
| --- | --- | ---: | ---: | --- |
| pilot | Eleven v3 locks from [the original sample](pilot.json), excluding the v1 lock by generation | 10/11 | 7/11 | Global overrides, aliases and overlapping declarations |
| additional | Four more GitHub Actions and four libraries or tools | 7/8 | 6/8 | Sinon needed a parent-specific `$nyc` rule. In marked-highlight a development dependency took precedence over a peer. |
| validation | Two more Actions and three libraries or tools | 4/5 | 4/5 | The observer failed on Mocha in both modes. Keeping the empty version exposed a missing linked component and development edge. |
| holdout | Five more libraries or tools | 3/5 | 3/5 | Rollup omitted the name on a local link target and used a root-relative replacement. Eleventy linked back to its project root. |

The later groups used available root lock and manifest pairs from convenience
lists. The final five were the first available pairs among ESLint, Rollup,
jsdom, Fastify, highlight.js, webpack, Grunt, async, PostCSS, Husky, Chalk
and Eleventy. Six lacked the requested lock at the checked revision and the
async manifest transfer failed during selection. No selected project was
dropped on disagreement. The [reduced cases](../../internal/collectors/npm/overrides_test.go)
and all four groups now serve as regression tests.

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
- Diagnostics are reported separately. In paired mode Arborist had 342
  requests without valid targets, including absent optional dependencies.
  Ravel reported six unresolved dependencies. Five `eslint` peers in
  marked-highlight and one optional `sass` peer in Eleventy were also
  invalid in Arborist. The counts use different definitions. Graph agreement
  can coexist with partial coverage, including a version-qualified rule in
  Sinon. This comparison covers neither installation choices nor the
  correctness of [the draft verifier](../../spec/npm-lock-v2v3-graph-v1.md).

## Reproduce

Use Go, Python 3.11+, Node 24.18.0 and curl 7.71+ from the repository root.
The first run downloads pinned inputs. The second reuses the verified files.

```sh
set -eu
work=$(mktemp -d)
go build -o "$work/ravel" ./cmd/ravel
bash verification/npm/replay.sh "$work/npm-replay"
python3 scripts/benchmark_npm_graphs.py "$work/ravel" --fetch \
  --npm-root "$work/npm-replay/package" --inputs "$work/inputs" --output "$work/first"
python3 scripts/benchmark_npm_graphs.py "$work/ravel" \
  --npm-root "$work/npm-replay/package" --inputs "$work/inputs" --output "$work/replay"
echo "$work"
```

Use `--group` for one named group. To compare scanner revisions, pass each
binary to the same runner with the same inputs and a new output directory.
The runner checkpoints `summary.json` before acquisition and after each
case. Failed rows remain in the denominator and contribute no edge counts.
Inspect `<id>/<mode>/differences.json`, the raw observations and logs.
Exit 1 indicates an incomplete evaluation, exit 2 a completed evaluation
with differences and exit 0 complete agreement on the checked facts.

Manual [CI](../../.github/workflows/ci.yml) with `quality_evaluation`
reuses the original pilot locks via `--pilot-inputs` and retains the summary
and differences in `npm-graph-comparisons` for 14 days. Ordinary pull
requests exercise the [offline controls](../../scripts/test_benchmark_npm_graphs.py).

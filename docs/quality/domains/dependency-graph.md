# Dependency graph fidelity

**Claim.** Each reported dependency has the intended source and target
occurrence, direction, role, condition and evidence. Include every required
fact once where the contract deduplicates identical justifications.

## Separate three questions

| Question | Reference | Acceptance on a fixed case |
| --- | --- | --- |
| Which requests and candidate records exist? | Reviewed lock or status records with their locations | Every applicable declaration is accounted for, including unresolved ones. |
| Which targets qualify? | Versioned manager replay or a reviewed rule for a snapshot | Exact eligible targets and conditions, including cases with no match |
| Does the output encode those facts? | Independent mapping of IDs to occurrences and the specified edge relation | No missing, extra, duplicate or misdirected facts |

The [shared checker](../../../verification/lean/OccurrenceGraph.lean)
compares facts under a supplied relation. The [graph model](../../../scripts/graphmodel/Closure.lean)
also explains when relabeling preserves reachability. Neither can choose the
correct semantics of a package manager on its own.

## npm range example

In [graphs.json](../../../verification/npm/fixtures/graphs.json),
`range-boundaries` specifies ten placements. The root has direct edges to
`minor`, `major`, `exact` and `inclusive`. A fifth edge to `host` has kind
and condition `peer_requirement`. The other five requests have no eligible
target. In particular, `~0.0.0` excludes `0.1.0`. A checker that counts
packages or only verifies endpoint existence can miss this error.

Compare against [Arborist observations](../../../verification/npm/observe.cjs)
for v2 and v3. Test `private-peer` as a separate case. The nearest private
child cannot satisfy its ordinary parent's peer request, even if a compatible
ancestor exists. Check both a correct omission and a wrong extra edge.
Then [follow the range example into the exports](export.md#follow-the-npm-example).

This [draft](../../../spec/npm-lock-v2v3-graph-v1.md) permits unsatisfied
requests with no edge. Verification can coexist with partial graph coverage.
The [npm installation check](../../../verification/applicability/npm-installs.md)
compares a fresh resolution with clean installs under different omission
settings. It checks which dependencies Ravel recovers from the installed
manifests in an OCI layer after removing both npm lock indexes.

### Real npm projects

Run the [paired Arborist comparison](../../../verification/applicability/npm-graphs.md)
before expanding the formal profile. Use the same lock with and without
the root manifest. Inspect mismatches by requester, target, role and
condition. Check that a supported override explains any change in target
eligibility. Exercise overlapping ordinary and peer declarations in both
modes. Package counts alone cannot detect a duplicate or misdirected edge.

Save the first results in `comparison/` before changing either reader.
After a correction, retain a reduced test and rerun the entire pinned population.
Use fresh projects to estimate how often a new problem appears.

## Other resolution boundaries

- [dpkg](../../../spec/dpkg-dependency-graph-v1.md) retains eligible
  alternatives and providers. Apply version filters before reasoning about
  architecture uncertainty. Compare version decisions with `dpkg` where
  available. Score potential edges separately from an installer choice.
- [pnpm](../../../spec/pnpm-lock-v9-graph-v1.md) uses peer-specific snapshots.
  [Yarn Berry](../../../spec/yarn-berry-graph-v1.md) maps reachable lock
  records. Two virtual instances can share a record. Compare with the
  corresponding projection of each manager's output.
- [uv and Poetry](../../../spec/python-lock-graphs-v1.md) preserve marker
  text and require unique targets in the supported language. An ambiguous
  reference is unsupported. To check activation, resolve a separate matrix
  of interpreter, platform, extras and groups and record those choices.

## Focused checks

```sh
go test ./internal/collectors/npm ./internal/collectors/dpkg ./scripts/graphmodel -count=1
go test ./integration -count=1 -run '^(TestUpstreamRegressionConditions|TestDpkgIneligibleAlternativeDoesNotWeakenEdge)$'
```

For an official replay, follow the [npm instructions](../../../spec/npm-lock-v2v3-inventory-v1.md#independent-observations)
and [pnpm and Yarn instructions](../../../verification/lean/README.md).
Record manager versions and whether each replay actually ran. For new
selectors, generate values just below, at and above each boundary. Count
wrong targets even when the graph remains connected.

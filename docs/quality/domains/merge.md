# Merging native inventories

**Claim.** Each input occurrence has one distinct destination. Every
relationship, source, declaration and item of evidence follows its owner.
A merge can preserve a mistaken input perfectly. Check source accuracy
separately with the relevant [inventory contract](inventory.md).

## Establish a correspondence

1. Retain the original native documents. Qualify each local ID by input
   scope. Expand a named input root to the expected application and direct
   link. An input without that identity shares the global root.
2. Map each scoped occurrence to one output using its full payload and
   scope evidence. Require distinct targets, valid endpoints and no extras.
   A matching PURL alone cannot distinguish occurrences.
3. Apply the same mapping to both endpoints of every link. Compare the
   resulting multisets with kind, condition, owner and evidence intact.
4. Check leaf coverage, aggregate graph and origin states, input snapshots,
   diagnostics and generation history separately. Repeat on a nested merge.

The [Lean checker](../../../verification/merge/Check.lean) verifies a
**proposed** correspondence on normalized rows. The [Python adapter](../../../verification/merge/native.py)
reads JSON and proposes the mapping. An unresolved tie can prevent this
adapter from finding a valid mapping. Investigate the witness before
attributing the failure to the merger.

## Acceptance cases

Use two scopes with identical coordinates and different child links.
Swap only the owners of two origin records, redirect one link or drop
one repeated observation. The comparison must detect each change.
Reordering independent inputs and consistently renaming local IDs should
preserve the mapped facts. Test [documented ID stability](../../guides/inspect.md#merge-inventories)
separately where promised. A duplicate input scope must be rejected.

[Identity and coverage tests](../../../internal/merge/identity_test.go)
exercise nested and reordered inputs. The [merge suite](../../../verification/merge/README.md)
also compares actual output formats. Multiple pairings of a single lock
exercise preservation across contexts. Count them separately from independent
samples of collector accuracy.

```sh
go test ./internal/merge -count=1
go test ./integration -count=1 -run '^(TestMergePolyglotScans|TestGenerationMergeAndRecursiveLifecycle)$'
```

Prioritize generated permutations and mixed [coverage states](coverage.md)
with late diagnostics. Keep the correspondence proof and independently
test the adapter. Check [each export](export.md) against the merged native
document, including renamed references and the newly introduced roots.

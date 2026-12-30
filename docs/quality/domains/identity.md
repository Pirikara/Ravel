# Occurrence identity

**Claim.** A dependency, license or source identifies the correct occurrence
even when two components share a name, version and PURL. Compare opaque IDs
within a document. Establish a cross-document mapping using input evidence.

## Which key to use

| Population | Evidence for matching | Negative control |
| --- | --- | --- |
| npm placements | Input scope and exact packages pointer | Swap two nested copies while leaving both coordinates unchanged. |
| pnpm snapshots | Snapshot key including peer context and importer scope | Redirect one importer to a snapshot bound to another React version. |
| dpkg installed records | Database snapshot, name and architecture, with version and stanza line checked | Swap arm64 and amd64 evidence. |
| Archive or image | Artifact or image identity, path, member or installation context and relevant bytes | Exchange the owners of two identically named embedded files. |

Use only keys justified by the particular contract. Repeated locations across
different scopes remain distinct. A key collision or ambiguous mapping needs
a diagnostic or an unresolved comparison. Check actual ID uniqueness and
endpoint closure before applying a [relabeling theorem](../../../verification/lean/OccurrenceGraphProof.lean).

## Package URLs

Check ecosystem, namespace, case, version, qualifiers, subpath and
`purlBasis` against the [source rules](../../reference/limitations.md#package-identity-and-sources).
Exercise a default registry, a distinct declared source, missing source and
multiple competing sources. A syntactically valid PURL can still describe the
wrong variant. Compare decoded fields as well as expected serialized spelling.

The [existing qualification tests](../../../internal/collectors/common/purl_origin_test.go)
exercise Ravel's policy. For new types, add independently maintained examples
and round-trip them through a separate implementation. Keep type conformance
and [origin evidence](provenance.md) as separate results.

## Reports and comparisons

[Diff and inspection](../../guides/inspect.md) consume the correspondence.
Check a version change in a unique placement, then introduce an ambiguous
second candidate. A move can become an addition and removal. A digest-only
change should preserve the semantic diff where documented. Verify that
`explain` can select the intended occurrence by ID and that the graph's
arrows, conditions and isolated nodes agree with the saved document.

```sh
go test ./internal/collectors/common ./internal/graph ./internal/report -count=1
go test ./integration -count=1 -run '^(TestOccurrenceGraphRegressions|TestPeerOccurrenceOutputDeterministic|TestExplainCLI|TestOfflinePackagePURLs|TestPortablePackageSources)$'
```

Compare missing, duplicated and wrongly linked occurrences separately.
On fixed cases, a single wrong owner fails the claim even if all coordinate
sets match. Recheck the mapping after [merge](merge.md) and [export](export.md).

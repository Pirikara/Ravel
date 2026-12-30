# OCI images and final contents

**Claim.** For a specified platform and manifest, evidence for a package
comes from the correct surviving record. Bounded profiles check different
parts of this claim. Report each requested profile and its limits.

## Trace a record across layers

| Boundary | Independent comparison | Discriminating case |
| --- | --- | --- |
| [Image identity](../../../spec/oci-layout-identity-v1.md) | Caller-pinned manifest, platform, config and ordered layer identities | Same tag with two platforms or a repeated layer |
| [Tar inventory](../../../spec/oci-tar-inventory-v1.md) | Separate archive reader over the same expanded bytes | Correct first record followed by a missing member or changed extent |
| [Final filesystem](../../../spec/oci-final-filesystem-v1.md) | Compare visible paths, link targets and measured payloads against an independently flattened tree | Mask a lower directory, write a child in the same upper layer and vary marker order. |
| [dpkg population](../../../spec/oci-dpkg-status-inventory-v1.md) | Bind the surviving regular status file to the layer, span and independently expected installed rows. | Replace the database, remove it, then supply a database containing only removed records. |

In the last case only the present database with no installed records can
establish an empty inventory. A missing or hidden database is unsupported.
The filesystem profile alone checks the tree without checking package
collection. Runtime mounts and unrelated package databases remain outside
the dpkg claim.

The [overlay proof](../../../verification/lean/FsProof.lean) protects
visibility for accepted plans, including subtree hiding and same-layer
writes. Use [synthetic layouts](../../../verification/oci/test_identity.py)
and [pinned image replay](../../../verification/oci/replay.go) for the
surrounding measurements. Report unsupported layouts and exhausted limits
separately. Measure loss of support on real images before extending the
tar grammar.

## Separate observations from lock evidence

Start with surviving installed metadata. Add a matching lock, then introduce
a nearer conflicting pin. A lock by itself cannot create an installed
package. Check that a conflict prevents incorrect attribution to a more
distant declaration. Verify the owner, status, source path and layer
digest after a replacement.

The [correlation draft](../../../spec/oci-lock-correlation-v1.md) covers
small dedicated layouts and trusts Python metadata extraction and projection.
Use [independent installed records](../../benchmarks/ground-truth.md)
for broader runtime claims. A match does not establish which installer ran.

## Focused checks

```sh
go test ./integration -count=1 -run '^(TestRegistryMultiPlatformImageSelectsRequestedManifest|TestOCIModelControls|TestOCINearestLockPlacement|TestOCINearestLockVersionAcrossManagers)$'
```

Require zero unexplained differences for the pinned identity and closed
record sets. For an open image, report per-population recall and review
unknown extras. Follow surviving occurrences into [exports](export.md)
and repeat a [cache comparison](coverage.md#failures-and-reproduction).

# oci-dpkg-status-inventory-v1

**Draft.** Check the installed records in one image database against a
single-platform native Ravel document. Start with the checks and limits of
[the final filesystem profile](oci-final-filesystem-v1.md).

```sh
./ravel-verify --profile oci-dpkg-status-inventory-v1 --input layout --sbom image.json \
  --platform linux/amd64 --manifest-digest "$MANIFEST_DIGEST" --report dpkg.json
```

## Selection

Require a visible regular file at exactly `/var/lib/dpkg/status`. Rebuild
the tree independently of the package collector. Check the payload layer,
header offset, member name, type and length before reading its bytes.
The input path in each record is `oci:<layer blob digest>!/var/lib/dpkg/status`.
The digest of the file itself covers its unpadded bytes in that layer.
The two digests serve different purposes.

A missing database, a database hidden by a later layer, a link or other
non-regular target, and split or mixed status databases are unsupported.
Children of `status.d` other than checksum sidecars are treated as potential
fragments. An absent file never proves an empty inventory. A present file
with zero installed records is evaluated under the same rules as any other
[dpkg database](dpkg-status-inventory-v1.md).

## Projection

The verifier parses the full native JSON. All component IDs must be strings
and unique across the document. A component enters scope if its ID starts
with `dpkg:` or any evidence item names the `dpkg-status` collector or ends
its input path with `!/var/lib/dpkg/status`. Require the dpkg ID prefix,
the exact context `status=installed;image=<requested platform>` and exactly
one such evidence item. Other evidence, for example OS metadata, may coexist.
Check the package architecture separately from the image platform.

Include every installed edge mentioning a dpkg ID at either end or carrying
dpkg evidence. Require one root membership per occurrence with the same
evidence. The checker compares names, versions, architectures, source lines,
paths and digests with multiplicity. The document's top-level source names
the image, so the projected source is the selected database path.

A successful report adds three image-specific claims, the selected span
in `dpkgStatus`, and counts of installed records, projected components and
installed edges. Unrelated components, dependency edges, package files,
additional evidence and other collectors receive no assurance. Failures
publish diagnostics without partial claims or counts.

## Proof boundary

`ImageDpkg.chain_iff` relates identity, parsing every layer, visibility,
the selected tar span and the raw SBOM projection to the dpkg inventory
contract for a successfully assembled tree. The scope predicates and path
conventions are shared definitions. The launcher remains trusted for the
association of measured layer streams and digests, platform arguments,
private snapshots, fragment exclusion, report serialization and invocation
of each check. No proof authenticates a historical scan or establishes that
every installed program appears in the database.

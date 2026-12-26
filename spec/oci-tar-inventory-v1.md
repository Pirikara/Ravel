# oci-tar-inventory-v1

**Draft.** This profile adds an ordered tar inventory to every layer of
[oci-layout-identity-v1](oci-layout-identity-v1.md). Supply the same independent
manifest pin, immutable layout, exact platform and native SBOM. The SBOM binds
the layer sequence. The independent reader derives members from those layers.

```sh
./ravel-verify --profile oci-tar-inventory-v1 --input layout --sbom image.json \
  --platform linux/amd64 --manifest-digest "$MANIFEST_DIGEST" --report inventory.json
```

## Byte coverage

The launcher hashes the entire expanded stream including the end marker and
padding. It feeds the same bytes to the reader through one temporary file
per invocation, reused across layers. No member is extracted or followed.

A verified report includes one `tarInventory` entry per layer in manifest
order, including empty archives and repeated layers. Each entry records
the DiffID, expanded byte length and ordered members. Offsets are zero-based
bytes in that layer. Each member consists of the following spans.

- `start` to `header` covers an optional local PAX record and its padding.
- `header` to `data` covers the 512-byte ordinary header.
- The next `size` bytes are the payload. Padding to `next`, the next
  512-byte boundary, must be zero.
- The first start is zero. Each next start equals the preceding end.
  After the last record (or from byte zero for an empty archive), require
  at least two whole zero blocks and only whole zero blocks through EOF.

The reader checks the unsigned header checksum with eight spaces in the
checksum field. It accepts octal size and checksum fields and the USTAR
name prefix. It also accepts basic GNU headers with a zero extension area.
Names and link fields use UTF-8 without control characters, with zero fill
after a terminator. The reported name and link preserve spelling, including
a directory's optional trailing slash. Regular files, directories, hard links
and symbolic links are supported. Only regular files may carry data.
Absolute names, empty components, dot segments and backslashes are outside
the subset, except for a root directory named `.` or `./`. Hard link targets
use the same relative path rules as files. Symbolic link targets are opaque.

One local PAX header may immediately precede a member. Its byte-counted
records may override path and linkpath once each. A single
`SCHILY.xattr.security.capability` value is opaque. Reject other extensions,
sparse files, special files, global PAX headers and GNU long-name records.
Unsupported features cannot yield a verified report. Directory aliases
with and without a trailing slash conflict. Reject duplicate names and
non-directory ancestors regardless of order within each layer. Reusing a
path in different layers is allowed.

## Boundaries

`Tar.inventory_iff` characterizes reader success by a contiguous covering
of the input within the member limit. `Tar.extent`, `Tar.ordered` and
`Tar.unique` establish payload bounds, ordering and uniqueness. The proof
shares the header, padding and PAX lexical definitions with the reader.
It does not establish agreement with every tar dialect. Manual CI compares
the resulting rows with Go's archive reader on fixed public images.

The identity profile's trust assumptions apply. Temporary storage, path
conflict checks, report encoding and the association between measured bytes
and reader invocations remain trusted. Limits include 128 MiB per expanded
layer, 16 KiB per PAX body, 16,384 members and 2 MiB of combined name and
link bytes per image, 4,096 bytes and 256 components per member path, and
30 seconds per reader call. No partial inventory is returned on failure.

The claim concerns input records. File contents, permission bits, ownership,
attributes, whiteout semantics, link resolution, final filesystem state and
the completeness of any package inventory are outside this check.

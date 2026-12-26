# oci-final-filesystem-v1

**Draft.** Apply the layers of an immutable local OCI layout in manifest order
after checking [image identity](oci-layout-identity-v1.md) and
[complete tar inventories](oci-tar-inventory-v1.md). The input SBOM supplies
image snapshots. The verifier derives a filesystem independently of the
package list. The package list and collector behavior remain unchecked.

```sh
./ravel-verify --profile oci-final-filesystem-v1 --input layout --sbom image.json \
  --platform linux/amd64 --manifest-digest "$MANIFEST_DIGEST" --report filesystem.json
```

## Tree and changesets

This subset follows the [OCI layer changeset rules](https://specs.opencontainers.org/image-spec/layer/).
Report each final path once in lexical order, with a leading slash. The root
is implicit. Directories have no trailing slash. Paths compare by component,
without Unicode normalization. Track regular files, directories, symbolic
links and hard links. Exclude permissions, timestamps, owners, extended
attributes and runtime mounts.

- An upper entry replaces the lower entry. Only directories merge children.
  Files and links hide the whole lower subtree at the replaced path.
- An empty regular file named `.wh.NAME` removes NAME and its descendants
  from lower layers. `.wh..wh..opq` hides inherited children, including
  at the image root. Markers never appear as final paths and never hide
  writes in their own layer, regardless of tar order. Reject empty, dot,
  dot-dot and reserved deletion targets and marker names in parent paths.
- Create missing parent directories. Replacing an inherited non-directory
  parent requires a directory record or a deletion covering that parent.
  No write follows a symbolic link.
- A hard link must name an earlier regular file or bound hard link in
  the same layer. Preserve that payload even when its original path is
  later replaced or removed. Reject forward, cross-layer and unsupported
  hard links.
- Resolve symbolic links component by component in the final image tree.
  Absolute targets restart at the image root. Dot-dot stops at that root.
  Preserve the link text. A missing, cyclic or unresolvable target yields
  a null resolved path, including when it would require over 40 link hops.
  Exhausting 4,096 component steps instead makes the check inconclusive.
  No claim establishes that all links resolve.

The report includes `finalFilesystem`. For a file or hard link, `layer` is
the zero-based payload layer. `header` and `data` are byte offsets of the
ordinary header and contents in the expanded layer. `size` excludes padding.
The lowercase hexadecimal `sha256` covers exactly those content bytes.
For symlinks, `resolved` is an absolute final path or null. No archive
member is opened on the host.

## Proof and limits

The Lean reader reparses the same expanded layers. It constructs one plan
per accepted tar inventory. The overlay proof compares the materialized map
against a newest-first visibility relation for any list of plans. It covers
deletion, subtree masking, same-layer priority and exact enumeration of
visible paths. Separate theorems relate hard link binding and successful
path walks to their specification. Plan construction, the component-step
rules and tar field decoding are shared definitions. The proofs do not
establish conformance of those definitions to all container runtimes.

The tar profile's trust assumptions apply. The launcher retains the measured
layer streams in private temporary files and hashes the payload spans.
Temporary storage, I/O, hash calculations, invocation order and report
encoding remain trusted. Additional bounds are 512 MiB of expanded layers
per image, 65,536 planned paths in total including implicit directories,
256 components per member path,
32,768 paths per plan or intermediate tree and 8 MiB of serialized Lean
entry bodies. Exceeding a tree or data budget cannot produce a verified
or partial filesystem. Unsupported layouts require separate analysis.

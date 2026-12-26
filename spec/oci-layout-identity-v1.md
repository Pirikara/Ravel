# oci-layout-identity-v1

**Draft.** Verify the recorded identity of one image in an immutable
local OCI layout against a caller-supplied manifest digest and exact Linux
platform. Obtain the digest independently of the SBOM. Never use a tag,
the digest of an image index, or the candidate's own snapshot as the pin.

## Contract

Follow the OCI Image Specification 1.1.1 [layout](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-layout.md),
[index](https://github.com/opencontainers/image-spec/blob/v1.1.1/image-index.md),
[manifest](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)
and [config](https://github.com/opencontainers/image-spec/blob/v1.1.1/config.md).
This profile deliberately covers a subset.

- Read a flat schema 2 index of OCI image manifests. Require explicit
  OS and architecture on every descriptor in a multi-entry index.
  Exactly one entry must match OS, architecture and variant. An absent
  variant means the empty variant. A sole entry may omit the platform.
  The selected descriptor and the computed digest must match the pin.
  The index descriptor may mirror the OCI image config media type in
  `artifactType`. Require layout marker version 1.0.0.
- Require schema 2, an OCI image config with the requested platform,
  rootfs type layers and one DiffID per layer. All selected descriptors
  must match the measured byte sizes and SHA-256 digests. Read plain
  tar and gzip streams to EOF, including bytes after a tar end marker.
  Hash the complete expanded stream for each DiffID. Preserve order and
  repeated digests. Never fetch a missing blob.
- Require native schema 0.1, manager oci and exactly the requested
  platform. Require these input snapshots in order, with no other fields
  or snapshots. The first two paths are logical names. Each layer path
  identifies stored bytes and its digest identifies expanded bytes.

| Kind | Path | Digest |
|---|---|---|
| oci-manifest | `oci:manifest` | Pinned manifest |
| oci-config | `oci:config` | Referenced configuration |
| oci-layer | `oci:sha256:<stored hex>` | Corresponding DiffID |

## Boundary

`Oci.verify_iff` relates the checker on index, manifest, config and
candidate JSON bytes to the unique selection, descriptors, ordered DiffIDs
and snapshot projection. Its parameters are the request and independent
measurements. The launcher supplies those measurements. Filesystem
stability, resource checks, SHA-256, gzip, the layout marker, media
restrictions, command arguments and result encoding remain trusted.
The report records the layout marker, index and manifest hashes.
Other index entries are outside the selected image.

A successful report establishes only the two registered identity claims.
This is a comparison of recorded evidence, not proof of scan history.
The SBOM source label and package inventory are outside the projection.
Even an empty inventory can match the image identity. Tar structure,
whiteouts, file reconstruction, dpkg records and package evidence require
separate checks. Older documents without the snapshots cannot pass.

The launcher accepts up to 128 layers, 8 MiB per metadata file, 128 MiB
for the candidate and 4 GiB each for total stored and expanded layer
bytes. The Lean reader has a 30 second timeout. Unsupported formats
(including nested indexes and zstd layers) and resource limits cannot
produce a verified result.

Manual CI also runs `go run ./verification/oci RAVEL VERIFIER` with
seven pinned public manifests, including three multi-layer images.
The replay fetches the images anonymously
and writes temporary layouts. It runs neither the images nor their contents.

## Run

Use the packaged verifier with the exact layout and native document.

```sh
ravel scan layout --manager oci --platform linux/amd64 --format ravel-json --output image.json
./ravel-verify --profile oci-layout-identity-v1 --input layout --sbom image.json \
  --platform linux/amd64 --manifest-digest "$MANIFEST_DIGEST" --report identity.json
```

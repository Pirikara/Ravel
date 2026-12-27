# pnpm-lock-v9-graph-v1

Draft. Compare one pnpm 9.0 **lockfile format** with a native Ravel JSON
0.1 document. Each snapshot is a logical occurrence. Two snapshots of the
same package version bound to different peers must remain distinct.

## Input boundary

The normative decoder is `PnpmLock.decode` followed by `PnpmGraph.model`.
It reads printable ASCII with LF or CRLF, blank lines, two-space block
mapping steps, unique keys, simple plain or quoted scalars without escapes,
explicit empty maps and single-field inline maps. No multi-document streams,
sequences, comments, anchors, multiline values or generic YAML conversion.
Outside this grammar the verifier declines the input. This is not a YAML
validator. The proof uses this grammar as a definition and does not establish
equivalence with pnpm's reader.

- Require lockfileVersion 9.0 and a nonempty importers map. The root path
  is a dot. Other paths consist of slash-separated npm name parts.
  Support scalar settings and overrides as metadata only.
- Use lowercase npm names (including scopes) and stable decimal triples.
  Snapshot keys append zero or more distinct parenthesized peer coordinates
  to the base coordinate. Preserve their order. Nested or hashed contexts,
  local links, runtime downloads and patched or non-registry locators are
  outside this profile.
- Require one packages record per distinct snapshot base and no other
  packages. Both maps can be absent for an empty inventory. Package metadata
  is limited to resolution (integrity or tarball fields), peerDependencies,
  engines and hasBin. Peer selectors do not imply graph edges.
- A locked version is either a version with its peer suffixes under the
  requested name or a complete locator (also accepted with an npm: prefix).
  Use the resolved version, never the importer specifier. Require every
  reference to resolve exactly. A missing snapshot excludes the whole case.

## Acceptance

Require source path, pnpm manager, a single pnpm-lock-file input snapshot
with that path and the SHA-256 of the original bytes. Require a bijection
between every snapshot and a package component with a unique nonempty ID
other than root, matching name, version and one evidence record pointing to
`/documents/0/snapshots/<key>`. Escape pointer segments per JSON Pointer.
All evidence binds the same path and digest, collector pnpm-lock, method
lockfile-analysis and line zero.

- Importers contribute direct edges from root with evidence pointing to
  `/documents/0/importers/<path>/<group>/<alias>/version`. A non-root
  importer contributes workspace=PATH. devDependencies adds group=dev,
  optionalDependencies adds optional, dependencies adds nothing. Join
  nonempty conditions in that order with a space, two ampersands and a space.
- Snapshot dependencies and optionalDependencies contribute depends_on
  edges from that exact snapshot with section evidence `/snapshots`.
  Only the latter group contributes the optional condition. The evidence
  is section-level. Owner and target IDs identify the individual snapshots.
- Resolve each edge by complete locator, with no name/version fallback.
  Require exactly the set of justified edges (including kind, condition and
  evidence), without duplicates. Multiple declarations can justify one fact.
  Reordering records or consistently renaming IDs preserves acceptance.

`PnpmGraph.verify_iff` relates the two byte inputs to this contract.
`PnpmGraph.peer_separation` binds each resolved destination to the requested
snapshot pointer. File selection, I/O, hashing, runtime and report encoding
are trusted. This does not check installation, peer compatibility, package
origins, PURLs, manifests or exports. A mismatch concerns this projection
only. Unsupported inputs make no verified claims.

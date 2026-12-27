# Verification contracts

Each [registry entry](profiles.json) names a population, the input and document
formats, and a finite set of claims.
A draft describes the intended semantics and the
experiments used to test them. Changes to a draft require review of the examples,
supported subset and exclusions. A published contract needs a new version for a
semantic change.

| Profile | Scope | Status |
| --- | --- | --- |
| [dpkg-status-inventory-v1](dpkg-status-inventory-v1.md) | One status database and its native installed inventory | Formal, [offline verifier](../verification/lean/README.md) and [baseline](../verification/dpkg/README.md) |
| [dpkg-dependency-graph-v1](dpkg-dependency-graph-v1.md) | Installed inventory plus Depends and Pre-Depends matches, conditions and evidence | Draft, [graph checks](../verification/dpkg/graph_check.py) |
| [npm-lock-v2v3-inventory-v1](npm-lock-v2v3-inventory-v1.md) | Logical placements and evidence in ordinary v2 and v3 locks | Formal, [offline verifier](../verification/lean/README.md) and [npm replay](../verification/npm/observe.cjs) |
| [npm-lock-v2v3-graph-v1](npm-lock-v2v3-graph-v1.md) | Exact npm occurrence edges, including hoisting, peers and linked workspaces | Draft, [offline verifier](../verification/lean/README.md) and [npm replay](../verification/npm/observe.cjs) |
| [pnpm-lock-v9-graph-v1](pnpm-lock-v9-graph-v1.md) | Snapshot edges including peer context, importer scope and aliases | Draft, [offline verifier](../verification/lean/README.md) and [workspace replay](../verification/pnpm/test_graph.py) |
| [yarn-berry-graph-v1](yarn-berry-graph-v1.md) | Reachable Yarn lock records, grouped descriptors, aliases and bound patches | Draft, [offline verifier](../verification/lean/README.md) and [workspace replay](../verification/yarn/test_graph.py) |
| [uv-lock-graph-v1](python-lock-graphs-v1.md) | Project locks, source-qualified references, extras and dependency groups | Draft, [graph checks](../verification/python/test_graph.py) |
| [poetry-lock-graph-v1](python-lock-graphs-v1.md) | Lock 2.1 package references, numeric constraints and marker branches | Draft, [graph checks](../verification/python/test_graph.py) |
| [oci-layout-identity-v1](oci-layout-identity-v1.md) | Pinned manifest, platform, config and ordered layer identities | Draft, [offline verifier](../verification/lean/README.md) and [layout tests](../verification/oci/test_identity.py) |
| [oci-tar-inventory-v1](oci-tar-inventory-v1.md) | Complete ordered member spans in each supported image layer | Draft, [offline verifier](../verification/lean/README.md) |
| [oci-final-filesystem-v1](oci-final-filesystem-v1.md) | Final paths, links, payload locations and digests after applying layers | Draft, [offline verifier](../verification/lean/README.md) |
| [oci-dpkg-status-inventory-v1](oci-dpkg-status-inventory-v1.md) | Installed dpkg records, evidence and membership from the final image database | Draft, [offline verifier](../verification/lean/README.md) |
| [oci-lock-correlation-v1](oci-lock-correlation-v1.md) | Conditional lock evidence, origins and dependency labels for bounded npm, Python and Ruby layouts | Draft, [offline verifier](../verification/lean/README.md) |
| [git-tree-discovery-v1](git-tree-discovery-v1.md) | Static input routing against a pinned Git commit, with npm placement checks | Draft, [offline verifier](../verification/lean/README.md) and [Git tests](../verification/git/test_discovery.py) |

The Git discovery draft uses independent enumeration and the existing npm
child checker. Its empty theorem lists reflect that discovery itself has no
Lean proof.

The registry lists the input and candidate theorems. Its `formalChecks`
entry names the theorem connecting both byte sequences to the profile.
A formal profile fixes the semantics of these claims. The equivalence
proof is relative to that definition. It cannot establish the correctness
of the external format interpretation. A successful scan alone conveys
no verification status.

The [merge and export CI checks](../verification/merge/README.md) exercise
preservation across outputs separately from these input profiles.

## Trust boundary

The caller supplies immutable input bytes, their logical path, and the complete
candidate SBOM bytes. A production checker must derive expected facts from the
input independently of the scanner. It must account for the entire input and
document, including unmatched records. A list of facts selected by the generator
cannot establish completeness.

The current baseline trusts the fixture definitions, pinned package-manager
observations, Python's readers, SHA-256 implementation, filesystem and process
execution. The CLI is the subject under test. The independent verifier
checks both original byte sequences in Lean.
`Native.verify_iff` proves acceptance exactly when the document follows
the specified grammar, projects to the required fields and corresponds
to the dpkg inventory. For npm, `Npm.verify_iff` connects both JSON
byte sequences to the placement specification and the reported count.
The caller supplies the logical path and input digest. Check the report's
`stage` as well as its status. A draft can still change after review.

A proof of pure functions still relies on the kernel, compiler, runtime, I/O
and the connection between the specified and executed programs. The external
format definitions remain assumptions. Digest comparisons assume collision
resistance. Component identifiers are checked for uniqueness. The OCI dpkg profile uses
the manager prefix to select its scope and treats the rest of the ID as opaque.

## Result semantics

A report binds the input path and digest, document digest, contract
revision, verifier build and any witness digest to the result. Only an executed
check of all required claims may return `verified` for that profile.
A disagreement is `mismatch`, malformed data is `invalid_input`, a known
unhandled format is `unsupported`, and missing evidence, I/O failures or
exhausted limits are `inconclusive`. Unrequested claims are `not_checked`.
Failed checks and absent results must never produce a successful verification.
Ordinary scan coverage, validation and CI test results have separate meanings.

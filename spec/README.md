# Verification contracts

Each [registry entry](profiles.json) names a population, the input and document
formats, and a finite set of claims. **No profile has an end-to-end proof of SBOM decoding.**
A draft describes the intended semantics and the
experiments used to test them. Changes to a draft require review of the examples,
supported subset and exclusions. A published contract needs a new version for a
semantic change.

| Profile | What the experiment checks | Status |
| --- | --- | --- |
| [dpkg-status-inventory-v1](dpkg-status-inventory-v1.md) | One status database and its native installed inventory | Draft, [pilot verifier](../verification/lean/README.md) and [baseline](../verification/dpkg/README.md) |

The registry separates the input theorems and typed candidate theorem
from `formalChecks`. The latter remains empty until decoding and projection
of the delivered bytes are also proven. A pilot report applies to the named
profile under its stated assumptions.

## Trust boundary

The caller supplies immutable input bytes, their logical path, and the complete
candidate SBOM bytes. A production checker must derive expected facts from the
input independently of the scanner. It must account for the entire input and
document, including unmatched records. A list of facts selected by the generator
cannot establish completeness.

The current baseline trusts the fixture definitions, pinned package-manager
observations, Python's readers, SHA-256 implementation, filesystem and process
execution. The CLI is the subject under test. The pilot proves that the checker accepts exactly the
typed candidates corresponding to the input rows. It trusts a separate
decoder and the transport to Lean. Formal coverage of the delivered file
also requires proofs of JSON decoding, key uniqueness and projection.

A proof of pure functions still relies on the kernel, compiler, runtime, I/O
and the connection between the specified and executed programs. The external
format definitions remain assumptions. Digest comparisons assume collision
resistance. Component identifiers are opaque and checked for uniqueness.

## Result semantics

A report binds the input path and digest, document digest, contract
revision, verifier build and any witness digest to the result. Only an executed
check of all required claims may return `verified` for that profile.
A disagreement is `mismatch`, malformed data is `invalid_input`, a known
unhandled format is `unsupported`, and missing evidence, I/O failures or
exhausted limits are `inconclusive`. Unrequested claims are `not_checked`.
Failed checks and absent results must never produce a successful verification.
Ordinary scan coverage, validation and CI test results have separate meanings.

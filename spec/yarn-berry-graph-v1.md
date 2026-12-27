# yarn-berry-graph-v1

Draft. Check the locked dependency graph in **one standalone Yarn Berry
lockfile** against a native Ravel JSON 0.1 document. Work on a copy of
`yarn.lock` in an otherwise empty directory. A project scan can consult
manifests for workspace versions, overrides and development scopes. Documents
with a root identity or additional sources are outside this profile.

## Which records count?

Start at the unique root workspace and every other workspace, even when the
root has no dependency on its children. Follow the dependencies of each
reachable entry. Include each reachable non-root record once. A cycle cannot
introduce its own starting point. For example, a patch may leave an unused
base record in the lock. Include the base only when independently reachable.

- Each key lists one or more descriptors separated by comma and space. Each
  descriptor has a single owner. Resolve a request by its dependency name and
  selector, supplying the npm protocol when absent. Use the package name from
  the resolution, including for an alias. Never look up by version alone.
- Preserve the full patch descriptor. Bind a relative patch to the requesting
  workspace by encoding its resolution in the locator parameter. Require
  matching patch paths, source versions and parent bindings in the key and
  resolution. The optional patch hash is opaque. A patched
  and an unpatched record can have identical package coordinates.
- A peer declaration is a constraint, not a resolved dependency edge.
  Preserve distinct virtual descriptors when explicitly recorded. Do not
  manufacture virtual instances from peer ranges. The two-workspace replay
  demonstrates how a single locked record can yield multiple instances
  when Yarn resolves peers. This contract covers only the lock projection.
- The root has ID root. Other workspace records are applications and use an
  empty version for the local placeholder. Ordinary records are packages.
  Require a one-to-one correspondence with component IDs, including evidence
  and record multiplicity. IDs can change consistently and order is immaterial.

## Evidence and graph

Require the yarn manager, the original path and a single yarn-lock-file
input snapshot with its SHA-256 digest, including for an empty inventory.
Require one yarn-berry evidence record with method lockfile-analysis, that
path and that digest. Each component points to its complete key as a JSON
Pointer, with the one-based line of the first field of its mapping.

Require exactly the edges justified by reachable requests. The root uses
direct and other records use depends_on. An optional flag in dependenciesMeta
requires the optional condition. Otherwise the condition is empty. Each edge
has line zero and points to the owner's key followed by
`/dependencies/<requested name>`. Escape each pointer token separately.
Reject duplicates, extra edges and dangling endpoints.

## Boundary

The normative input definitions are YarnLock.decode and YarnGraph.model.
Accept metadata revisions 8 and 10, printable ASCII, LF or CRLF, full-line
comments, two-space block mappings, empty maps and simple scalars without
escapes. Require unique keys, explicit hard or soft link types, stable
three-part versions or local workspace placeholders, and a closed set of
requests. Support ordinary npm references, simple workspace references,
plain HTTPS tarballs, relative npm patches and explicit virtual npm locators.
Archive hosts use letters, digits, dots and hyphens. Path segments may also
use underscores and tildes. To avoid demanding raw keys for records that
may have opaque evidence, exclude archive paths containing token, apikey,
api_key or password, case-insensitively. This conservative subset is checked
against the input even if the candidate has a full pointer.
Other protocols, general YAML, platform conditions, manifest resolution,
installed state, PURLs, artifact hashes and peer satisfaction are outside
the claim. Unsupported syntax or an unresolved descriptor excludes the
entire input.

YarnGraph.live_iff proves equality with inductive reachability.
YarnGraph.verify_iff relates the original bytes to inventory, evidence and
exact graph equality under the bounded grammar. The grammar and descriptor
interpretation are specification choices. They are not a proof of equivalence
with Yarn. File selection, I/O, hashing, invocation, runtime and report
encoding remain trusted.

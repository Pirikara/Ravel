# npm-lock-v2v3-graph-v1

Draft. Check the declared graph of one npm v2 or v3 lock against one native
Ravel JSON 0.1 document. The separate inventory profile is unchanged.
The population includes all supported placements, including unreachable
records. A missing edge can be correct when the lock cannot satisfy a request.

## Projection

Require the same JSON grammar, input snapshot, path, digest, package names
and placement evidence as the [inventory contract](npm-lock-v2v3-inventory-v1.md).
Use only the packages map. Ignore the legacy v2 compatibility tree. The empty
key represents the project with ID `root`. A normal placement is a package.
A named workspace target is an application. Keep a bijection between
component IDs and non-link placements, even when names and versions match.

Accept literal workspace paths and a wildcard matching exactly one directory.
A bare `*` matches only direct children of the project root. A final `/*`
matches only direct children of a literal prefix such as `packages`. Each
literal segment uses the inventory part grammar, excluding node_modules. Require an explicit name,
a version and one root link under that name. A link contains only
`"link": true` and the lock-relative resolved path to that workspace.
Resolve it to the target occurrence. A link contributes no component or
implicit dependency. Allow ordinary package steps under the workspace.
No other workspace metadata, filesystem or installation is consulted.

## Requests and lookup

- Read dependencies, optionalDependencies and peerDependencies at every
  occurrence and the root. Include devDependencies only on the root and
  workspace targets. Optional declarations override regular dependencies
  of the same name. Other overlapping request kinds are unsupported.
- Support stable three-part decimal versions, up to 15 digits per part.
  Accept exact, wildcard, major, major/minor, trailing x or star, tilde,
  caret and single comparisons with full triples. No prereleases, unions,
  tags, aliases, overrides, bundled or patched records, Git, file selectors,
  or external manifests. Unsupported syntax excludes the case.
- Search node_modules at the owner and each parent through the root, skipping
  node_modules directories themselves. Stop at the first recorded slot.
  A nearer incompatible version blocks all more distant matches. A private
  child cannot satisfy its ordinary parent's peer request. The project and
  workspace targets can host their own peers. Missing and invalid targets
  contribute no edge. Compare versions after following a link.
- Require exact, duplicate-free edge equality in any order. Use direct for
  root dependencies, depends_on elsewhere, direct_dev for development,
  optional for optional dependencies and peer_requirement for peers.
  For the last two kinds the condition equals the kind. Otherwise it is
  empty. Bind each edge to the requesting record's JSON Pointer and the
  lock's collector, path, digest, line and method.

## Boundary

`NpmGraph.verify_iff` connects lock and document bytes to exact occurrence
and graph checks. The first-hit and private-peer theorems apply to the
declared search order. Decoding the packages map into a model, path rules,
version predicates and evidence conventions are shared definitions.
The pinned npm replay checks selected examples against Arborist. It cannot
establish agreement for every lock. No claim covers diagnostic messages,
actual installed files, project identity, automatic workspace inclusion,
optional peer availability, or registry origin.

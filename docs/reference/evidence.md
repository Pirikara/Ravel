# Evidence and provenance

```mermaid
flowchart LR
  A["Lockfiles and manifests"] --> C["Collectors"]
  B["Archives and installed databases"] --> C
  I["OCI image layers"] --> C
  C --> R["Ravel evidence graph"]
  R --> X["CycloneDX 1.7"]
  R --> Y["SPDX 2.3"]
  R --> Z["Ravel JSON + coverage"]
```

A Ravel JSON document keeps these records separate:

| Record | What it means |
| --- | --- |
| **Component** | One observed package occurrence, with its name, version, context, and evidence. |
| **Edge** | A relationship backed by evidence. A `condition` marks a relationship that depends on an unselected target, range, marker, or other unresolved choice. |
| **Origin** | A distribution location or source declaration, with its evidence and status. |
| **Development** | A candidate source repository. It is distinct from the place that distributed the package. |
| **Runtime** | A repository-declared version selection or compatibility requirement, with its scope and file evidence. It does not assert an installed runtime. |
| **Coverage** | Package and edge counts, graph and origin states, and specific issues. |

For [npm root overrides](supported-inputs.md#npm-lockfiles-and-root-overrides),
an edge using a replacement selector points to its rule in `package.json`
with the manifest digest and an escaped JSON Pointer. Follow `from` and
`to` to recover the component placements in the lock. Other npm lock edges
identify the requesting record. The v2/v3 inventory snapshot still binds
only the lock bytes. A verified inventory makes no claim about the manifest.

Ravel records hashes for observed archive bytes and checks available lockfile integrity data. It removes credentials, URL queries, and fragments before storing URLs. For selected lockfile ecosystems, an inferred PURL identifies the package coordinate even when the source registry is unknown. `purlBasis: ecosystem_inferred` marks that distinction; the origin remains unresolved.

CycloneDX and SPDX preserve [conditional relationships](output.md#conditional-relationships) separately from their unconditional dependency lists. **Ravel JSON retains the evidence for each declaration**. The coverage report lists any information lost in the requested export separately from scan issues.

For a file in a container image, CycloneDX records its installed path in `component.evidence.occurrences[].location` when the component location and SHA-256 match the evidence file. For example, a rustc installation points to its launcher there. Ravel JSON also identifies the rustup manifest and linked compiler driver used to verify the release.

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

Ravel records hashes for observed archive bytes and checks available lockfile integrity data. It removes credentials, URL queries, and fragments before storing URLs. For selected lockfile ecosystems, an inferred PURL identifies the package coordinate even when the source registry is unknown. `purlBasis: ecosystem_inferred` marks that distinction; the origin remains unresolved.

CycloneDX and SPDX exports include only dependency edges that are unconditional for the scanned scope. **Ravel JSON retains conditional edges and their evidence**. The coverage report lists any information lost in the requested export separately from scan issues.

For a file in a container image, CycloneDX records its installed path in `component.evidence.occurrences[].location` when the component location and SHA-256 match the evidence file. For example, a rustc installation points to its launcher there. Ravel JSON also identifies the rustup manifest and linked compiler driver used to verify the release.

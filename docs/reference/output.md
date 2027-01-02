# Output formats and coverage

| Output | Use it for | Retained detail |
| --- | --- | --- |
| `cyclonedx-json` (default) | A standard CycloneDX 1.7 SBOM | Packages, unconditional dependencies, conditional edge properties and selected provenance. |
| `spdx-json` | A standard SPDX 2.3 SBOM | Packages, source-qualified PURLs when established, source information/download locations, unconditional dependencies and conditional `OTHER` relationships. |
| `ravel-json` | Investigation, `explain`, `graph`, `diff`, `merge`, and `enrich` | Evidence, conditional edges, origin and development records, and scan coverage. |
| `--report FILE` | Checking the result of any output format | Scan issues and `outputLosses` for the chosen format. |

`graphState` and `originState` describe the scanned scope:

- `complete_for_scope`: Ravel found no known gap for that dimension **within the input's defined scope**.
- `partial`: Ravel found packages or relationships but also recorded a known gap.
- `unknown`: The input did not establish a graph or origin for that dimension.

A merge combines graph and origin coverage independently. All unknown inputs
remain unknown. A mixture of unknown and complete inputs, a partial input,
or a gap in a nested scope prevents a complete result. New diagnostics during
the merge can also downgrade an otherwise complete result.

`--strict` writes the requested output and then exits with code **3** if any scan coverage issue remains. A normal successful scan exits **0**; scan or input failures exit **1**, and invalid usage exits **2**. `outputLosses` describe conversion to the chosen format and do not by themselves trigger strict mode.

## CycloneDX dependency completeness

A dependency composition applies to the listed component references. For
`complete_for_scope`, Ravel marks the represented unconditional relationships
complete within the collector's scope. A verified leaf has an explicit
`dependsOn: []`. A partial native graph produces an incomplete composition
for the set of listed references. That aggregate does not identify which
individual relationship is missing. Unknown or missing native graph coverage
produces an unknown composition and omits unsupported empty lists.
Conditional-edge sources remain incomplete in the standard dependency graph.

## Conditional relationships

A lock can describe several targets at once. For example, a gem may depend
on a different build of a library on Linux and macOS. Ravel keeps the
condition on each link without selecting a host.

- **CycloneDX 1.7** places a `ravel:conditionalEdge` property on the source
  component, including `metadata.component` for root links. Its value is a
  JSON string with `to` (a local `bom-ref`), `kind` and `condition`. Sources
  with conditional links appear in an `incomplete` dependency composition.
  A source with only conditional dependencies has no empty `dependsOn` row.
- **SPDX 2.3** uses an `OTHER` relationship between the source and target
  SPDX IDs. Its comment starts with `ravel:conditionalEdge=` followed by a
  JSON object with `kind` and `condition`.

To inspect the conditional links in a CycloneDX file, including those inside
nested components, run

```sh
jq '.. | objects | select(has("bom-ref")) | . as $owner |
    .properties[]? | select(.name == "ravel:conditionalEdge") |
    (.value | fromjson) + {from: $owner["bom-ref"]}' sbom.cdx.json
```

For SPDX, read the endpoints from the relationship itself.

```sh
jq '.relationships[]? | select(.relationshipType == "OTHER") |
    select((.comment // "") | startswith("ravel:conditionalEdge=")) |
    (.comment | ltrimstr("ravel:conditionalEdge=") | fromjson) +
    {from: .spdxElementId, to: .relatedSpdxElement}' sbom.spdx.json
```

These annotations use a Ravel convention. Readers that only follow
`dependsOn` or `DEPENDS_ON` see unconditional dependencies. An unconditional
declaration and a conditional one can coexist for the same pair. Identical
conditional links with the same role and condition share one annotation.
Use Ravel JSON for declaration-level evidence. Correlations with an image
lockfile retain their separate `ravel:lockfileDependency` annotations.

The coverage report counts source declarations under
`conditional_edges_annotated`, including image lock correlations. Earlier
versions reported dropped declarations under `conditional_edges_omitted`.

### Installed npm ranges in OCI images

Suppose a package in `node_modules` declares `"leaf": "^1.2.0"` under
`dependencies` and its own `node_modules/leaf/package.json` identifies
`leaf` version `1.3.1`. Ravel checks the range against that installation.
The native `depends_on` edge has no condition and the two exports use
`dependsOn` and `DEPENDS_ON`. Its evidence still points to
`/dependencies/leaf` in the requesting manifest. Consult that manifest for
the original selector. The edge describes an installed dependency and
does not establish which files a runtime will load.

A regular dependency can also establish a standard relationship through an
ancestor lookup. Ravel checks an exact three-part pin, a bare major version,
or a caret or tilde with three numeric components against an installed
version with three plain numeric components. An explicit `*` can establish
the relationship for the same installed versions. The nearest match must be a
physical, same-name installation in the requesting package's own npm tree.
Ravel checks the containing package manifests and requires the destination
to sit under a `node_modules` directory in that chain. A scope name may be
part of a package path. A `node_modules` inside the scope directory itself is
outside the chain.

Other ranges, unverified ancestor lookups, optional or peer requests,
aliases, pnpm trees and system lookups keep their
[existing conditions](limitations.md). If the nearest observed installation
location lacks a usable manifest or contains a conflicting version, Ravel
reports the issue and omits the manifest dependency.

## Coverage report example

The repository includes an RPM database with two test packages:

```sh
ravel scan testdata/fixtures/rpm-sqlite-basic \
  --manager rpm \
  --output rpm.cdx.json \
  --report rpm.coverage.json
```

The report records two packages, their verified dependency, and the remaining origin limit:

```json
{
  "manager": "rpm",
  "graphState": "complete_for_scope",
  "originState": "partial",
  "packages": 2,
  "edges": 3,
  "issues": [
    {"code": "missing_source", "name": "RPM database"}
  ],
  "outputFormat": "cyclonedx-json",
  "outputLosses": [
    {"code": "edge_kinds_omitted", "count": 3},
    {"code": "evidence_records_omitted", "count": 5},
    {"code": "source_paths_omitted", "count": 1},
    {"code": "coverage_issues_omitted", "count": 1}
  ]
}
```

The three Ravel edges include two installed-package edges and one dependency whose RPM version constraint is verified from the installed database's flags and version tags. The dependency is included in CycloneDX.

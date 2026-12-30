# SBOM metadata and quality validation

Ravel records what it can observe and keeps missing information visible. A
well-formed SBOM can still omit dependencies or describe the wrong artifact;
document validation alone cannot establish inventory accuracy.

See the [quality assurance strategy](../quality/strategy.md) for how Ravel
checks claims against source records, preserves them across formats and
distinguishes scan coverage from independent verification.

## Generation metadata

`scan`, `merge`, and `enrich` attach the Ravel build version, a UTC generation
timestamp, the operation, and the data capture lifecycle. This happens after
image analysis cache lookup: a cache hit reuses analysis, not a previous user's
document creation information. Set `SOURCE_DATE_EPOCH` to a nonnegative Unix
timestamp to pin the generation timestamp in all three JSON formats. Output is
reproducible when the build, inputs, options, and other recorded evidence also
stay the same. Registry enrichment retains its separate actual observation
times. Invalid epoch values fail the command before it writes output.

Lifecycle describes the collection method:

| Phase | Evidence collected |
| --- | --- |
| `pre-build` | Repository manifests, lockfiles, source declarations, runtime requirements, and optional dependency resolution. |
| `post-build` | Existing package archives, binaries, installed metadata, root filesystems, and container images. |

A mixed scan can carry both phases. Scanning a container does not establish an
`operations` lifecycle; running in CI does not establish that a build occurred.
These labels do not prove that source dependencies were included in a deployed
artifact. Merging older native documents preserves available phases; a missing
phase remains unknown rather than being invented.

Declare the person or organization responsible for a document when known:

```sh
ravel scan ./project --author "Example Maintainer" \
  --author-email maintainer@example.org --organization "Example Organization" \
  --format ravel-json --output project.ravel.json
```

The Ravel tool identity is separate from the document's responsible person or
organization. Ravel does not infer the latter from Git configuration, the local
account, a registry hostname, or the tool's publisher. `--author-email` requires
`--author`. `merge` and `enrich` create a new generation record and retain input
creation records as provenance; prior authors do not become current authors.

Native JSON stores this information in `metadata`. CycloneDX 1.7 uses
`metadata.timestamp`, `tools.components`, `authors`, `manufacturer` (the BOM
creator organization), and `lifecycles`, plus `ravel:generation` for provenance.
SPDX 2.3 uses `creationInfo.created` and `creators`; its document comment keeps
the structured Ravel generation record, including lifecycle information for
which SPDX 2.3 has no native field.

## Supplier and manufacturer declarations

A package registry, source repository, package author, supplier, and manufacturer
have different roles. Ravel does not turn a distribution URL or repository owner
into an organization assertion. Supply known organizations explicitly with
`--metadata metadata.json` on `scan`, `merge`, or `enrich`:

```json
{
  "schemaVersion": "1",
  "authors": [{"name": "Example Maintainer", "email": "maintainer@example.org"}],
  "organization": "Example SBOM Publisher",
  "components": [
    {
      "ref": "root",
      "supplier": {"name": "Example Distributor", "url": "https://example.org"},
      "manufacturer": {"name": "Example Manufacturer"}
    },
    {
      "ref": "pkg:npm/example@1.2.3",
      "supplier": {"name": "Example Package Supplier"}
    }
  ]
}
```

`ref` selects `root`, an exact native component ID, or an exact PURL including
qualifiers and subpath. A PURL selects every matching occurrence; use an ID to
select only one. Obtain selectors from the native output for that scan scope.
Unmatched selectors and conflicting declarations for the same role fail the
command before output. Case and qualifiers are not normalized for matching.
Files are limited to 1 MiB, 32 authors, and 1,000 component declarations.
Unknown fields are rejected. Entity URLs must be HTTP(S) URLs without
credentials, queries, or fragments.

Declarations carry `basis: operator_declared`, the declaration file's SHA-256,
and a JSON pointer to the declaration. CLI creator flags carry evidence of the
explicit option values. A root created solely to attach an organization uses
the scan's scope label, with `scope-label` evidence; it does not establish a
manifest identity. These records make assertions traceable, not authenticated.
Metadata authors are supplemented by `--author`; `--organization` overrides the
file's document creator organization.

CycloneDX exports standard component `supplier` and `manufacturer` fields and
assertion properties with evidence. SPDX exports standard package `supplier`;
manufacturer declarations remain in package comments because SPDX `originator`
does not mean the same thing. Unspecified organizations remain unknown.

## Validate a document

```sh
ravel validate project.ravel.json
ravel validate project.cdx.json --profile ravel-baseline-1 \
  --format json --output quality.json
ravel validate project.spdx.json
```

Validation is offline. It accepts one regular JSON file up to 64 MiB: native
Ravel 0.1, CycloneDX 1.7, or SPDX 2.3. Standard formats use the embedded official
schemas; native JSON uses Ravel's structural schema. Schemas allow compatible
optional extensions. Validation does not execute package managers or fetch
artifacts, repositories, schemas, or registries.

`ravel-baseline-1` distinguishes errors from missing optional information:

| Outcome | Checks |
| --- | --- |
| Error | Schema violation; missing primary identity, generation time, or tool; duplicate/missing component IDs; unresolved local relationship references; malformed PURL; malformed checksum encoding or recognized digest length; invalid declared author. |
| Error | Missing structured tool version or lifecycle in native/CycloneDX; inconsistent Ravel generation annotations in SPDX. |
| Warning | Unknown component version, license, component/archive checksum, or supplier/source repository; no responsible document person/organization; incomplete native coverage; unversioned development tool build; empty inventory. |
| Warning | Custom lifecycle values, checksum algorithms whose length is not checked, external-document relationships, and missing structured tool version/lifecycle in external SPDX 2.3 documents. |

SPDX creator strings do not provide a separate version field, and SPDX 2.3 has
no lifecycle field. The profile reports these limits for external documents;
Ravel's own structured annotation must contain both. For repository warnings,
the profile recognizes native development/VCS records, CycloneDX VCS references,
and Ravel's SPDX development/VCS annotations or explicit SPDX `vcs` references.
Arbitrary human-written SPDX `sourceInfo` text is not interpreted as a verified
repository. Registry/download locations do not satisfy this check.

The CycloneDX primary component receives the same attribute checks as inventory
components, including PURL syntax and checksum length. Its scope label alone
does not make an empty inventory nonempty. SPDX primary-package relationships
are recognized in either direction (`DESCRIBES` or `DESCRIBED_BY`).

For SPDX with a Ravel generation annotation, the declared tool, creation instant,
authors (including declared email), and organization must appear consistently in
the standard creation fields. Creator order and equivalent timezone notation do
not cause failures. Adding an email to a previously name-only creator is allowed.
Additional standard creators, such as a later processor, produce a warning that
the annotation does not cover them; they do not by themselves fail the profile.

Nested CycloneDX components and service IDs participate in local reference
checks; SPDX package, file, and snippet IDs are indexed. Containment does not
create a dependency. External SBOMs are not loaded. At most 2,000 findings are
included in a report; totals include omitted findings.

Exit `0` means the profile passed, possibly with warnings. Exit `3` means a
profile check failed and the report was written. Exit `1` means the input could
not be read/parsed or output failed; exit `2` means invalid usage. Unknown SBOM
formats/versions produce a failed profile report. `--strict` on generation
commands retains its existing coverage-based behavior; quality validation is a
separate decision.

Passing this profile does **not** establish inventory completeness, package
authenticity, checksum agreement with artifact bytes, authenticated organizations,
license conclusions, or correctness of every dependency. Evidence digests hash
input metadata and do not substitute for a checksum of the package artifact.
Use the native evidence, coverage, representative scans, and independently
grounded regression tests alongside this report.

## Relationship to SEI's recommendations

The [SEI recommendations for SBOM quality](https://www.sei.cmu.edu/blog/7-recommendations-to-improve-sbom-quality/)
guide Ravel's metadata, identifiers, dependency semantics, documented collection
methods, lifecycle labels, and explicit quality checks. Missing organization,
license, or artifact information is reported rather than guessed. A document
quality profile does not certify complete adherence to the recommendations.
Upstream build-system integration and shared ecosystem improvements also require
work by maintainers and communities beyond a CLI feature.

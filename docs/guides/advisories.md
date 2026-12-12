# Check packages against vulnerability advisories

`ravel vuln` matches npm and PyPI package occurrences against advisories.
Supply a local path, image reference, Git URL with an explicit ref, or saved
native Ravel JSON (including an inventory from `ravel aws`). Local project
directories are scanned recursively. A saved inventory lets you check an older
deployment against today's advisories.

```sh
ravel vuln ./package-lock.json --network allow
ravel vuln myorg/myapp:1.2.3 --platform linux/amd64 --network allow
ravel vuln --input scan.ravel.json --network allow \
  --save-snapshot advisories.json --format json --output findings.json
ravel vuln --input scan.ravel.json --snapshot advisories.json --format json
```

## Advisory sources

Both sources are enabled by default.

| Selection | Data used |
| --- | --- |
| `--sources repository` | Published [repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories#list-repository-security-advisories) from upstream GitHub repositories identified for the package. Ravel rechecks the repository on each online run. Where supported, matching package distribution metadata from npm or PyPI can supply a missing upstream. A GHSA can match before a CVE is assigned. |
| `--sources cve` | The [CVE List V5](https://github.com/CVEProject/cvelistV5) baseline and its cumulative release delta. The index accepts records with an npm/PyPI PURL or an explicit supported registry and package name. The report includes the release revision, record count, and indexed claim count. |
| `--sources repository,cve` | Both sources. Records linked by an explicit CVE ID share one finding per package occurrence. Each publisher's evidence is retained. |

Network access requires `--network allow`. The first online CVE sync downloads
the daily baseline (about 665 MiB on 2026-12-12) and temporarily needs room
for the outer archive, extracted inner archive, and SQLite index. Updates reuse
indexes by asset digest. A new daily baseline requires a new download.
`--sources repository` skips the CVE download. Authenticated repository requests
can use `RAVEL_GITHUB_TOKEN`. The token is sent only to the GitHub API.

## Offline scans and replay

Offline runs can use synchronized sources from the user cache
(`--cache-dir DIR` overrides its location). Pass `--cve-list PATH` to use a
local CVE List tree, official ZIP, or single `CVE-*.json` file. For example:

```sh
ravel vuln . --sources cve --cve-list ../cvelistV5/cves
```

For reproducibility, save a snapshot during collection and replay it with the
same inventory. It captures package-to-repository evidence, advisory records
needed for that inventory, CVE revision, and collection issues. The report
includes digests for the inventory and snapshot. The snapshot also reproduces
the original observation times and coverage gaps.

## Read a report

`affected` means the package version matches the published
conditions. `needs_review` covers ambiguous package identities or conditions
that Ravel cannot evaluate. `conflicting` means the sources disagree about
applicability. JSON provides the original version constraints, publishers, record digests,
repository check times, and the evidence that identified the upstream for each finding. Advisories that omit a fixed version
leave that field empty. Findings describe the inventory and can include
workload identities when its recorded relationships establish containment.

Consult the coverage issues even when there are zero findings. Other
ecosystems, unavailable upstream repositories, partial inventories, and source
failures can leave packages unassessed. Distro backport assessment and product
reachability are outside this command's scope. Use [OpenVEX correlation](#openvex-correlation) for issuer statements.

## CI exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Report written. Findings alone do not change the exit code. |
| 1 | Operational error, including no usable advisory source for an eligible inventory. |
| 2 | Invalid arguments or input rejected by the scanner. |
| 3 | `--strict` was set and coverage is partial. |
| 4 | `--fail-on low\|medium\|high\|critical` matched an affected occurrence at or above that severity. |

When both CI conditions apply, the exit code is 3 and the JSON report sets
both `partial` and `thresholdMet` to true.

## OpenVEX correlation

```sh
ravel scan path/to/project --format ravel-json --output project.ravel.json
ravel vex --input project.ravel.json --vex supplier.openvex.json
ravel vex --input project.ravel.json --vex supplier.openvex.json \
  --format json --output vex-matches.json
```

`vex` reads a local OpenVEX v0.2.0 document. It reports each statement with its issuer, timestamp, vulnerability ID, status, rationale, and products, along with the VEX input's SHA-256 digest.

A product matches an SBOM component only when its `@id` PURL or `identifiers.purl` is exactly equal to the component PURL. Source qualifiers are part of that exact match: a public-registry PURL does not match a private package with `repository_url`, `download_url`, or `vcs_url`. All matching component IDs are listed with `matchMethod: exact_purl`; unmatched products remain visible with a reason.

The issuer's subcomponent PURLs are shown for context but are not correlated to the SBOM. Product IDs based only on hashes, CPEs, or other identifiers remain unmatched. An issuer's status for a dependency does not establish the status of the application that contains it. Signature verification and issuer authorization are outside the scope of `vex`. Its output leaves the original SBOM and advisory findings intact. The output is a correlation report, not a VEX document authored by Ravel.

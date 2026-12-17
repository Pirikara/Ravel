# Check packages against vulnerability advisories

`ravel vuln` matches language packages, installed OS packages and identified runtimes against advisories.
Supply a local path, image reference, Git URL with an explicit ref, or saved
native Ravel JSON (including an inventory from `ravel aws`). Local project
directories are scanned recursively. A saved inventory lets you check an older
deployment against today's advisories. By default, Ravel checks for updates on
each run. Depending on the selected sources, it sends eligible package identities,
versions or commits to OSV and metadata services, and upstream repository names
to GitHub. Use `--network deny` for a cached scan or `--snapshot` for offline replay.

```sh
ravel vuln ./package-lock.json
ravel vuln myorg/myapp:1.2.3 --platform linux/amd64
ravel vuln --input scan.ravel.json \
  --save-snapshot advisories.json --format json --output findings.json
ravel vuln --input scan.ravel.json --snapshot advisories.json --format json
```

## Advisory sources

The default selection is `repository,cve,osv,rpm-updateinfo`. Use `--sources` to select one
source or a comma-separated combination.

| Selection | Data used |
| --- | --- |
| `--sources repository` | Published [repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories#list-repository-security-advisories) from upstream GitHub repositories identified for the package. Ravel rechecks the repository on each online run. Ravel can look up an upstream using a package coordinate, a recorded source checkout, or the public metadata for a specific package. A GHSA can match before a CVE is assigned. |
| `--sources cve` | The [CVE List V5](https://github.com/CVEProject/cvelistV5) baseline and its cumulative release delta. This mode matches records with a matching package URL or an explicit supported registry and package name. The report includes the release revision, record count, and indexed claim count. |
| `--sources osv` | The [OSV.dev version query](https://google.github.io/osv.dev/post-v1-query/) for eligible package releases and pinned source commits. JSON includes the OSV record ID, aliases, modification time, ranges, and original data-source URLs when supplied. |
| `--sources rpm-updateinfo` | Security updates in Amazon Linux 2 core and AL2023 core, Fedora Updates, and Oracle Linux 8–10 BaseOS and AppStream. The report retains the vendor advisory ID, referenced CVEs, fixed RPM epoch/version/release, feed URL and content digest. |

### Which packages get checked?

| Inventory evidence | Matching coverage |
| --- | --- |
| npm (including Bun and Deno npm dependencies), PyPI, Go, Cargo, Maven (including Gradle and sbt), NuGet, RubyGems, Composer, SwiftPM, Dart Pub, Hex, Julia, Hackage, CRAN | OSV by ecosystem and release. Each compatible upstream advisory is also assessed when Ravel can identify its publishing repository. Julia additionally checks the registered package UUID. |
| GitHub Actions and installed WordPress plugins | For release versions Ravel retrieves package records and evaluates their published ranges locally. It also accepts a full commit pin for a GitHub Action. Floating tags and unknown plugin identities produce coverage issues. |
| Other package types, including Conan, Conda and CocoaPods | CVE List products with matching structured identities and applicable upstream GitHub advisories. These ecosystems have no default OSV version lookup in Ravel. For pinned Git checkouts Ravel can query OSV by commit and validate the repository and package in the returned record. |
| Recognized native runtimes and server binaries | The image collector's product evidence can identify the publishing repository, for example CRuby and `ruby/ruby`. The advisory must identify the product. Go build information can also identify versioned modules and the standard library. |
| Debian, Ubuntu, Alpine | OSV by distribution release and source package. Debian source versions can differ from the installed binary version after a rebuild. An older saved inventory can lack the source fields needed here. Rescan the image to collect them. |
| AlmaLinux, Rocky Linux, Azure Linux, openSUSE Leap, Wolfi, Chainguard | OSV by distribution and installed package name, with architecture-specific entries checked against the installed architecture. |
| Red Hat Enterprise Linux and SLES | Standard RHEL release, BaseOS and AppStream entries, or SLES 15 server and Basesystem entries. Optional modules and extended support channels remain a coverage issue. |
| Amazon Linux, Fedora and Oracle Linux | The RPM repositories listed above, for x86_64, aarch64 and matching noarch packages. Modular updates that require additional stream identity produce a review finding. Add-on repositories are outside the checked feeds. |

For archived CRAN releases, Ravel reads the named package’s `DESCRIPTION` in the official source archive and checks its package name and version. The evidence identifies the archive member and hashes its contents.

Online repository discovery can query package registries and the [deps.dev version API](https://docs.deps.dev/api/v3/#getversion). A repository association describes a published package's project. The issuing project's GitHub API supplies the advisory itself. A project hosted elsewhere, or one that publishes security notices on its own website, may have no GitHub advisories.

For Amazon Linux 2 and 2023, the selected RPM repository establishes the
installed package match, architecture and fixed build. Ravel also refreshes
the official ALAS RSS and joins CVE references by exact advisory ID, including
edits to previously published items. Additional IDs appear in `relatedFromRSS`
and the RSS digest and check time appear in `vendorFeeds`. A failed RSS check
leaves the RPM findings available and marks coverage partial.

Online OSV queries send a package coordinate or a recorded commit to api.osv.dev. Ravel keeps local patches, private registries and unresolved release identities visible as coverage gaps. OSV also distributes records from the GitHub Advisory Database. The report retains the source of each record. OSV and vendor coverage depend on the distribution and release recorded in the image. Packages such as CentOS Stream RPMs with no mapped vendor feed produce coverage issues.

Records linked by an unambiguous CVE ID share one finding per occurrence.
A CVE product without registry coordinates can contribute evidence when it
names the GitHub owner and package, links to that exact upstream advisory, and
the advisory identifies one package in the verified upstream.

The first online CVE sync downloads
the daily baseline (about 665 MiB on 2026-12-12) and temporarily needs room
for the outer archive, extracted inner archive, and SQLite index. Updates reuse
indexes by asset digest. A new daily baseline requires a new download.
Older indexes remain usable offline. Ravel reports gaps when a cached index only covers npm and PyPI or lacks necessary repository links. An online sync rebuilds those indexes.
Selecting `--sources repository,osv` or `--sources osv` skips the CVE download. Authenticated repository requests
can use `RAVEL_GITHUB_TOKEN`. The token is sent only to the GitHub API.

## Offline scans and replay

Offline runs can use synchronized sources from the user cache
(`--cache-dir DIR` overrides its location). Pass `--cve-list PATH` to use a
local CVE List tree, official ZIP, or single `CVE-*.json` file. For example:

```sh
ravel vuln . --network deny --sources cve --cve-list ../cvelistV5/cves
```

OSV results are cached per package and version, including completed queries
with zero matches. Online runs refresh those entries. A failed refresh is
reported as a coverage issue. A match from an earlier cached response then
contributes a `needs_review` assessment. Offline runs use the last completed
query and report its observation time in `osvCheckedAt`.

For reproducibility, save a snapshot during collection and replay it with the
same inventory. It captures package-to-repository evidence, advisory records
needed for that inventory, CVE revision, and collection issues. The report
includes digests for the inventory and snapshot. The snapshot also reproduces
the original observation times and coverage gaps.

## Read a report

Start with the source checks, especially when the report has zero findings.
For example, three occurrences can produce three successful checks while
one occurrence still has no completed check.

```text
At least one completed source check for 2/3 occurrences (1 unchecked).
Zero findings do not establish that every package is unaffected.
Selected sources and recorded check times (UTC)
  github-repository  2026-01-02T03:04:05Z
  osv  2026-01-02T03:04:05Z
Source checks by occurrence (columns overlap)
ECOSYSTEM  TOTAL  NO CHECK  github-repository  osv
npm        3      1         1                  2
```

Here one occurrence has both checks, one has only an OSV check and one
has neither. In JSON, `coverageByEcosystem.<ecosystem>.noSourceCheck`
counts occurrences that contributed to none of the selected source columns.
Even a completed check can leave a version or condition unresolved. Check
`partial`, `issues` and `refreshFailures` separately. Legacy snapshots without
occurrence counters show coverage as unavailable.

The text report shows the earliest and latest recorded check times for
each selected source, or `unknown` if no valid time is available. These
can be cached observations. They describe when Ravel checked a source,
not when the publisher last updated its content. JSON exposes the CVE
index check time as `cveCheckedAt` when recorded. Replaying a snapshot
keeps the original times.

### Assessment labels

`affected` means the package version matches the published
conditions. A verified upstream's explicitly named fixed release takes precedence
over a broad affected range for the same advisory and package. A version-specific
positive from another source can still produce `conflicting`. Each maintenance
line keeps its own bounds. A release between the published affected range and
a later fix can remain `needs_review` until another record establishes its status.
Ravel also uses `needs_review` for ambiguous identities and conditions it cannot
evaluate. An explicit CVE default of unaffected can exclude releases outside
every declared interval even when an environment condition is unresolved.
JSON provides the original version constraints, publishers, record digests,
repository check times, and the evidence that identified the upstream for each finding. Advisories that omit a fixed version
leave that field empty. Findings describe the inventory and can include
workload identities when its recorded relationships establish containment.

JSON `coverageByEcosystem` counts inventory occurrences and completed source checks. One release query can serve several occurrences. `repositoryChecked` requires a successful query to at least one identified upstream. `cveIndexSearched` counts searches against a usable CVE index. It gives no estimate of the products publishers have identified. `rpmFeedsChecked` counts occurrences for which all selected RPM updateinfo feeds succeeded. The supplemental Amazon RSS has its own entry in `vendorFeeds`.

Consult the coverage issues even when there are zero findings. Other
ecosystems, unavailable upstream repositories, partial inventories, and source
failures can leave packages unassessed. An empty OSV result records that the
service returned no matching advisory at the time of the query. When the
repository and CVE sources are enabled, a repository
advisory that cites a CVE without a matching product in the selected CVE List
revision also produces a coverage issue. If the selected sources lack a record
linking a CVE to the package, the report can omit that CVE entirely.
Distribution advisories account for vendor fixes, including backports, within the feeds above. Code reachability is outside this command's scope. Use [OpenVEX correlation](#openvex-correlation) for issuer statements.

## Measure when advisories appear in scans

Use the same saved inventory and source selection for each online check. Keep one JSON report per run.
The repository includes a utility to compare those reports:

```sh
mkdir -p observations
ravel vuln --input scan.ravel.json --format json \
  --output "observations/$(date -u +%Y%m%dT%H%M%SZ).json"
python3 scripts/advisory_observations.py observations/*.json > first-seen.json
```

`publishedAt` is the publication time stated by the source, when available. `observedAt` identifies the successful source check that supplied the evidence. GitHub and OSV cache hits retain their original check time. Online CVE List checks record when Ravel finished reading the selected revision. A local CVE file has no remote observation time. An RPM observation uses the last successful repository check. Failed refreshes and older records may lack these fields. Offline replay preserves the captured timestamps.

The utility reports the earliest recorded observation per component, source, publisher and advisory ID. It requires a single inventory digest. It counts evidence without observation times separately and preserves revisions to a publisher's stated publication time. The first run is a baseline: an advisory already visible that day could have been available earlier. Poll intervals and outages limit how precisely later runs can measure source availability.

## CI exit codes

| Exit | Meaning |
| --- | --- |
| 0 | Report written. Findings alone do not change the exit code. |
| 1 | Operational error, including no usable advisory source for an eligible inventory. |
| 2 | Invalid arguments or input rejected by the scanner. |
| 3 | An advisory refresh failed and a usable report was written, or `--strict` was set and coverage is partial. |
| 4 | `--fail-on low\|medium\|high\|critical` matched an affected occurrence at or above that severity. |

A refresh failure takes precedence over the severity gate. JSON `refreshFailures` maps each failed source, advisory query or upstream metadata lookup to its last successful UTC check time, or an empty string when unknown. Text reports show the same information. A saved snapshot preserves these failures on replay. Explicit offline scans evaluate the last synchronized data without attempting a refresh.

For example, if npm metadata is unavailable but deps.dev responds, the report
still lists the failed npm check for that package occurrence. A vendor feed
with `unavailable: true` may have a known previous check time even though its
cached data can no longer be read.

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

# Ground-truth checks

Ravel has complementary checks for package detection accuracy:

1. The checked-in [DeepBits fixtures](../../testdata/groundtruth/deepbits/README.md) run in the integration suite. They compare package name/version multisets, 101 Composer dependency edges, and declared origins where the reference provides them.
2. `scripts/groundtruth_bbp.py` checks five fixed, local BBP snapshots against their package-manager lock records: npm, Cargo, Composer, NuGet, and SwiftPM. The snapshots and generated results stay under the ignored `comparison/` directory.
3. `scripts/groundtruth_images.py` checks eight locally cached images with their package manager or runtime records, then scans the same images with Ravel. The checks cover `apk`, `dpkg-query`, `pip`, RubyGems, Conda, npm, Composer's runtime `InstalledVersions` API, and a .NET application's selected `.deps.json` targets and published runtime assets. They also check pip's embedded `vendor.txt`, Conda build strings and recorded archive URLs via `conda list --explicit`, npm's global installation paths, and the Python, Redis, Ruby, Node, and PHP runtime versions. Image IDs are recorded so mutable tags cannot silently stand in for the same sample.

Run the checked-in cases with `go test ./integration -run TestDeepBitsGroundtruth -count=1 -v`. To repeat the local BBP check, build the current binary and run:

```sh
go build -o /tmp/ravel-groundtruth ./cmd/ravel
python3 scripts/groundtruth_bbp.py --ravel /tmp/ravel-groundtruth > comparison/bbp-audit/groundtruth-results.json
```

Add `--compare-existing` to score the saved Syft and Trivy CycloneDX outputs from the same snapshots. The script reports both package placements and distinct name/version coordinates. It normalizes npm scopes from PURLs, NuGet name case, and Swift identity paths. These saved outputs represent the pinned tool versions used in the BBP audit; the command does not rerun those tools.

For an installed-package and runtime-record check, first ensure `nginx:alpine`, `redis:7-alpine`, `python:3.13-slim`, `ruby:3.3.10-slim`, `continuumio/miniconda3:latest`, `node:24-bookworm-slim`, `phpmyadmin:latest`, and `mcr.microsoft.com/dotnet/monitor:10.0` are already present in the local Docker daemon. Then run:

```sh
python3 scripts/groundtruth_images.py --ravel /tmp/ravel-groundtruth > comparison/groundtruth-images/results.json
```

The image script runs the package-manager commands with no network and a 512 MiB memory limit per container. Add `--compare-saved` only when Syft and Trivy CycloneDX outputs named `<image>-syft.cdx.json` and `<image>-trivy.cdx.json`, plus a `manifest.json` containing their SHA-256 digests, tool versions, image IDs, and architectures, are present in `comparison/groundtruth-images/`. The script rejects mismatched image IDs, architectures, or saved SBOM digests. Pip's installed distributions and its embedded vendored packages are separate populations; for saved tools their scores measure recall within each known population, since CycloneDX does not reliably distinguish the two. The Conda comparison requires Conda identity; matching PyPI names and versions are reported separately because they do not establish a Conda build or origin. The explicit Conda URLs are recorded locators, not proof that the archive bytes remain installed or match the original download.

For Node, npm's JSON tree repeats shared dependencies, so the script checks distinct name/version coordinates and separately checks each global installation path from `npm ls --parseable`. Ravel's Yarn installation under `/opt` is outside npm's global tree. Saved CycloneDX outputs are image-wide, so their npm scores may include this legitimate extra package. npm package identity is read from the PURL because CycloneDX display names can omit the scope. For Composer, the runtime API may register the same `installed.php` data twice; the check deduplicates records, excludes the root application and virtual provides, and compares installed dependency coordinates. This validates Composer's runtime inventory against Ravel's reading of `installed.json`, but does not prove the package files' contents.

The .NET monitor image has no shell, so the script streams `/app` from a stopped Docker container without loading the tar archive into memory. It checks the package entries in three selected `.deps.json` runtime targets and verifies that all 126 referenced runtime, native, or resource assets are present in the published application directories. It scores 84 package placements in Ravel and 62 distinct package coordinates in all three tools; CycloneDX does not consistently retain the originating manifest. Per the [.NET SDK format specification](https://github.com/dotnet/sdk/blob/main/documentation/specs/runtime-configuration-file.md), `libraries.type=package` denotes a NuGet package, while `project` denotes a project reference. Ravel marks these package PURLs as `ecosystem_inferred`, without claiming a registry URL; it does not infer NuGet PURLs for `project` or `runtimepack`. This is a runtime-manifest and published-file consistency check: package identities still come from `.deps.json`, and the check does not verify NuGet archive contents or hashes. The .NET 10 SDK may [omit packages without runtime assets](https://learn.microsoft.com/en-us/dotnet/core/compatibility/sdk/10.0/deps-json-trimmed-packages), so these counts do not represent the build's complete dependency set.

Python 3.11 or newer is required for the BBP script. Its source of truth is each snapshot's lockfile. The script counts repeated package placements separately, excludes the root project from external package counts, and compares NuGet IDs without case. It checks origin URLs only where the lock records them. NuGet's `packages.lock.json` has no registry URL to verify. All URLs from a lockfile are **declared**, not evidence of a completed download.

The checks answer a narrow question: whether Ravel faithfully emits the package identities, selected edges, and source claims supported by these inputs. They do not measure recall for a complete repository or built image, validate license data, or prove that a declared dependency was installed. A broader precision/recall estimate needs independently observed install or build inventories and annotated negative cases for each input scope. Counts from Syft or Trivy are useful discrepancy leads, but are not ground truth.


## Upstream regression conditions

The original fixtures exercised by [`TestUpstreamRegressionConditions`](../../integration/upstream_regression_test.go) cover opaque pnpm archive identities, registry-prefixed keys, overlapping importers, multi-document locks, Python version forks and package-level resolution context, bundled npm dependencies, incomplete Yarn records, and whitespace-only Bundler dependency lines. `TestPeerOccurrenceOutputDeterministic` checks stable output while preserving separate peer occurrences.

These cases were written independently after reviewing [Trivy parser tests](https://github.com/aquasecurity/trivy/tree/6ec0da294/pkg/dependency/parser) and [Syft cataloger tests](https://github.com/anchore/syft/tree/12f0e2d8/syft/pkg/cataloger). They do not copy their implementations or fixture files. The input declarations define the expected identities and edges. A tool's choice to merge peer occurrences or assign a registry coordinate to a local project is not automatically adopted as ground truth.

A package's `resolution-markers` are retained as declared fork context, including alternative markers and conditions on incoming and outgoing edges. These annotations do not evaluate an installation environment or prove that a package was installed. A registry-prefixed pnpm key retains the host identity; a non-default host without a full declared location stays unresolved instead of becoming an implicit default-registry claim.

## Shared benchmark resources

The manually dispatched `Verify upstream image` workflow builds the pinned Nokia
pggb Dockerfile on a native amd64 runner. It fixes the base image digest, bounds
the builder and scanner resources, records installed inventories independently,
and retains the build logs and Ravel/Syft/Trivy outputs as workflow artifacts.
Upstream RUN commands are unchanged. The vendored corpus has no original `.git`
directory, so its metadata-only COPY instruction is skipped and recorded as an
explicit adaptation. This is not an identical historical build. Build failures
remain visible; a successful build
or schema check alone is not an accuracy result. Generated data is not committed.

Several existing projects provide complementary inputs and evaluation methods:

| Resource | Useful for | Reference boundary |
| --- | --- | --- |
| [DeepBits SBOM benchmark](https://github.com/DeepBitsTechnology/sbom-benchmark) | Handcrafted metadata inputs and reference data across languages; a pinned subset is already included above | Distinguish observed install records from lockfile-based references |
| [sbomify SBOM benchmarks](https://github.com/sbomify/sbom-benchmarks) | Repeatable multi-tool, multi-language execution and SBOM quality reports | Review each target's setup, optional baseline, tool configuration, and scoring; a quality score alone does not establish detection accuracy |
| [Nokia SBOM-QA](https://github.com/nokia-steward/SBOM-QA) | Real-project comparisons and validation workflows | Its reference SBOMs come from GitHub Dependency Graph; that reference has its own coverage limits |
| [Interlynk SBOM Benchmark](https://github.com/interlynk-io/sbombenchmark.dev) | Cross-tool SBOM examples and quality assessment | Generated SBOM examples are not independent proof of the complete installed inventory |
| [eBay SBOM Scorecard](https://github.com/eBay/sbom-scorecard) | Specification, generation metadata, and package-field checks | Measures properties of an SBOM, not an independently observed package inventory |

Use these resources with source-reviewed regression cases. Keep execution, metadata completeness, detection accuracy, and dependency-graph fidelity as separate measurements.

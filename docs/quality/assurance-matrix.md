# SBOM assurance matrix

Start at the first point where a wrong answer could enter the result.
Follow the links in the first column for acceptance examples and focused
checks. The evidence column describes the v0.3.39 baseline. The last column
is a recommended next step, with priority set by the [strategy](strategy.md#investment-order).

The [inventory and reader checks](../../verification/applicability/README.md)
cover the two formal profiles and both standard exports on fixed npm graphs.
The [npm graph checks](../../verification/applicability/npm-graphs.md)
compare locks with and without the root manifest. The manual evaluation
[follows those graphs through both exports](../../verification/applicability/npm-graphs.md#follow-the-graph-through-both-exports)
and checks the coverage reports and the facts recovered by each reader.

## From input to native facts

| Decision | Plausible silent error | Current evidence and limits | Next check to prioritize |
| --- | --- | --- | --- |
| [Discovery](domains/discovery.md) | One subproject is skipped or two managers claim it | [Git tree comparison](../../spec/git-tree-discovery-v1.md) for listed default routes. Discovery itself has no Lean theorem. | Independently enumerate mixed trees with changed options and empty subprojects. |
| [Workloads](domains/discovery.md#workload-scope) | A shared image collapses two workload identities | [Kubernetes](../../integration/kubernetes_test.go) and [AWS](../../integration/aws_test.go) integration cases | Replay recorded scopes, partial responses and repeated images. |
| [Parsing](domains/inventory.md) | A valid last record disappears or malformed input becomes an empty result | [Reader tests](../../verification/lean/test_reader.py), [JSON proof](../../verification/lean/JsonProof.lean) for the specified grammar | Generate boundary cases and compare independent readers. |
| [Lock records](domains/inventory.md#lock-records) | A nested package is folded into a top-level copy | [npm placement profile](../../spec/npm-lock-v2v3-inventory-v1.md) and [manager observations](../../verification/npm/observe.cjs) | Measure coverage on held-out locks and preserve repeated placements. |
| [Installed records](domains/inventory.md#installed-records) | A removed package counts as installed | [dpkg inventory profile](../../spec/dpkg-status-inventory-v1.md) and [external snapshots](../../verification/dpkg/README.md) | Separate database agreement from presence of files after image assembly. |
| [Archives and runtimes](domains/inventory.md#archives-and-runtimes) | A nested archive becomes a direct dependency or a tool requirement becomes an installation | [Member tests](../../integration/embedded_jars_test.go), [runtime declarations](../../integration/runtime_requirements_test.go), [ground truth](../benchmarks/ground-truth.md) | Compare independently listed members and actually observed runtimes. |
| [Occurrence identity](domains/identity.md) | The right version is attached to the wrong installation | [Occurrence cases](../../scripts/graphmodel/identity_test.go), [shared projection proof](../../verification/lean/LockGraphProof.lean) | Swap only the owner or endpoint, leaving package totals intact. |
| [PURLs](domains/identity.md#package-urls) | An inferred coordinate implies a confirmed registry | [Qualification tests](../../internal/collectors/common/purl_origin_test.go) and [format checks](../../integration/purl_sources_test.go) | Pin independent type-specific examples and compare decoded fields. |
| [Selector interpretation](domains/dependency-graph.md) | A range selects an incompatible release | [npm replay](../../verification/npm/replay.sh) and [dpkg comparisons](../../verification/dpkg/graph_check.py) on selected cases | Generate boundary values against versioned manager tools. |
| [Binding and reachability](domains/dependency-graph.md) | A peer binds to the wrong copy, or an orphan is lost | [Draft graph contracts](../../spec/README.md), [finite graph expectations](../../scripts/graphmodel/Oracle.lean) | Compare actual resolver outputs across platforms and peer contexts. |
| [Conditions](domains/dependency-graph.md) | A marker is dropped or interpreted as active everywhere | [Python lock drafts](../../spec/python-lock-graphs-v1.md) preserve text, [condition tests](../../scripts/graphmodel/conditions_test.go) exercise branches | Score branch preservation separately from environment selection. |
| [OCI identity and contents](domains/oci.md) | A different platform is read or a deleted file survives | [OCI drafts](../../spec/README.md), [synthetic layouts](../../verification/oci/test_identity.py) and [pinned replay](../../verification/oci/replay.go) | Compare real flattened trees, including absent and replaced databases. |
| [Image correlation](domains/oci.md#separate-observations-from-lock-evidence) | A nearby lock becomes evidence for the wrong install | [Bounded correlation draft](../../spec/oci-lock-correlation-v1.md) trusts metadata projection | Compare independently installed records with conflicting pins at multiple depths. |
| [Sources and enrichment](domains/provenance.md) | The project repository is reported as the download source | [Source review](../../integration/source_reviewed_fixture_test.go) and [fixed responses](../../cmd/ravel/upstream_benchmark_test.go) | Change the response identity while leaving the package name unchanged. |
| [Licenses](domains/licenses.md) | A root declaration is assigned to every dependency | [Declaration and scope cases](../../integration/licenses_test.go) | Review conflicts and unknown declarations in delivered output. |

## From native facts to consumers

| Decision | Plausible silent error | Current evidence and limits | Next check to prioritize |
| --- | --- | --- | --- |
| [Merge](domains/merge.md) | Equal coordinates erase an occurrence or move an origin | [Proof on projected rows plus CLI comparisons](../../verification/merge/README.md) | Vary grouping, labels, nested gaps and equal payloads independently. |
| [Coverage](domains/coverage.md) | A partial child produces a complete aggregate | [Merge state cases](../../internal/merge/identity_test.go) and [strict mode](../../integration/coverage_test.go) | Generate state combinations and inject late diagnostics. |
| [Resource limits and cache](domains/coverage.md#failures-and-reproduction) | A partial read or stale measurement appears successful | [Verifier failures](../../verification/lean/test_verify.py) and [cache checks](../../integration/oci_cache_test.go) | Check fresh, cached, failed and retried runs on identical inputs. |
| [Export](domains/export.md) | A conditional relationship becomes unconditional | [Export comparisons](../../verification/merge/interchange.py), [image edits](../../integration/oci_export_mutations_test.go), [benchmark scans](../../integration/benchmark_exports_test.go) | Follow one externally grounded case into both delivered files. |
| [Validation and consumption](domains/export.md#consumer-check) | A file passes schema validation but the reader discards a relationship | [Document checks](../reference/quality.md) and Ravel's own field comparisons | Pin an independent reader per format and measure what survives import. |
| [Reproducibility](domains/coverage.md#failures-and-reproduction) | Input order or a cached timestamp changes comparable facts | [Generation tests](../../integration/quality_metadata_test.go), [determinism checks](../../integration/upstream_regression_test.go) | Vary order and cache state while fixing the snapshots and clock. |
| [Inspection and comparison](domains/identity.md#reports-and-comparisons) | A diff pairs different occurrences or a view hides a conditional link | [Revision tests](../../internal/report/revisions_test.go) and [graph tests](../../internal/graph/graph_test.go) | Replay renames, moves and unresolved ties through the public commands. |

## Reading proof coverage

The [registry](../../spec/profiles.json) names two formal inventory profiles
at this baseline. The six graph profiles and five OCI profiles are drafts
with theorem references. Git discovery is a draft with an independently
implemented tree walk and a child npm check. Merge and graph table proofs
have separate CI uses. A draft can pass on one document and still change
its semantics in a later revision.

For a new row, identify the consumer, define the comparison key and
ground truth, then decide [whether a proof helps](formal-methods.md).
Use [metrics](metrics.md) and [release decisions](release-gates.md) across
all rows. A domain without a checker still needs an acceptance test.

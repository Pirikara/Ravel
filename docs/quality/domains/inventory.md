# Inventory extraction

**Claim.** For a fixed input, every eligible record yields the expected
occurrence with the right fields and evidence. Every reported occurrence
can be traced back to that population. Define whether the population is a
declaration, resolved record, installed record or measured file before
assigning a score.

The [applicability pilot](../../../verification/applicability/README.md)
measures both formal profiles on pinned inputs and reports independent
reference comparisons separately.

## Lock records

For a single supported npm v2 or v3 lock, check each non-root placement,
including unreachable placements and equal versions at different paths.
Compare names, version spellings, JSON Pointers and input bindings.
[The formal profile](../../../spec/npm-lock-v2v3-inventory-v1.md) excludes
special records such as workspace links and aliases. A single unsupported
entry can exclude the lock. The [graph profile](../../../spec/npm-lock-v2v3-graph-v1.md)
has a different population.

Use the [independent Python comparison](../../../verification/npm/inventory.py)
and [pinned npm observations](../../../verification/npm/observe.cjs) on
matching inputs. For a new format, start with independently decoded lock
records and held-out examples. Generate valid reorderings, duplicate keys,
truncated endings and ambiguous selectors with expected outcomes specified
per grammar. Compare the complete document, including unexpected records.

## Installed records

For [dpkg status](../../../spec/dpkg-status-inventory-v1.md), compare
installed name, exact version, architecture, first field line and root
membership. Check an empty installed inventory against its snapshot.
The [pinned dpkg-query references](../../../verification/dpkg/README.md)
establish the expected installed records. The line locations require
the original bytes. A database alone cannot establish file presence.

Keep the [mixed example](../../../verification/dpkg/experiment.py) with
an architecture-independent package and a name containing plus signs.
Changing an installed record to removed should remove its occurrence and
membership. Swapping the evidence of two architectures should fail even
when package names and versions match. For other databases, select their
own package-manager references before reusing dpkg assumptions.

## Archives and runtimes

[Archive tests](../../../integration/archive_evidence_test.go) and
[embedded JAR tests](../../../integration/embedded_jars_test.go) distinguish
the outer archive, member path and bytes. Compare an independent member
listing with containment and member-level declarations separately. Change
only one embedded file while keeping its name. Its measured identity
must follow its bytes.

Score [runtime requirements](../../../integration/runtime_requirements_test.go)
separately from installed metadata and executable observations. Use
[observed image records](../../benchmarks/ground-truth.md) when available.
A tool version declaration can be correct even if the image lacks the tool.

## Acceptance and replay

For a closed case require exact occurrence and evidence agreement, including
zero rows. For open images report observed recall, extras and unclassified
records separately. Publish unsupported reasons by version. Investigate
losses at [discovery](discovery.md) before blaming the parser.

```sh
go test ./integration -count=1 -run '^(TestDeepBitsGroundtruth|TestSourceReviewedFixtureClaims|TestDpkgInstalledDatabaseEvidenceAndDependencies|TestArchivePayloadAndReferences|TestEmbeddedJARs|TestRepositoryRuntimeRequirementsAcrossProjects)$'
```

These tests use different reference populations. For per-document checks
follow the [verifier guide](../../../verification/lean/README.md). Continue
with [identity](identity.md) and [dependency graphs](dependency-graph.md).

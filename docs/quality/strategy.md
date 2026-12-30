# SBOM quality assurance strategy

A package list can be correct while a dependency points at the wrong copy.
A faithful export can carry that error all the way to a consumer. Review
**one claim about one population at a time**, then follow that claim through
the output the consumer actually reads.

Use the [assurance matrix](assurance-matrix.md) to find a domain, its current
checks and the next gap to close. The [release gates](release-gates.md)
distinguish automated checks from proposed review decisions. The baseline is
[v0.3.39](../releases/v0.3.39.md). The priorities below guide future work.
They add no CLI behavior or CI requirements.

## Start with the decision

| Consumer question | Evidence that could answer it | Boundary to state |
| --- | --- | --- |
| Which dependencies did the project declare or lock? | Pinned manifests, lock records and their scope or marker text | A conditional branch can be present even if this host would skip it. |
| What did a package manager select? | Its versioned resolution result, options, platform and complete input set | An offline lock replay and a fresh resolution answer different questions. |
| What does this artifact contain? | Archive members, final image paths, installed records or directly measured bytes | An installed database can name a package whose files were subsequently removed. |
| What did a deployment reference? | Workload identity, observation time, image or artifact identity and platform | Rendered manifests, observed running tasks and inventory snapshots have different populations. |
| What survives delivery? | The emitted file, its coverage report and the consuming reader's interpretation | Loss of an annotation can change the graph a consumer sees. |

Record the command, immutable inputs including companion files, lifecycle,
occurrence key, required fields, expected relations, permitted exclusions
and remaining assumptions. Start with [supported inputs](../reference/supported-inputs.md),
[known limits](../reference/limitations.md) and the [evidence model](../reference/evidence.md).
An exact profile can narrow a scan's scope. State both scopes when they differ.

## What counts as correct

| Property | Question for a reviewer |
| --- | --- |
| Soundness | Can each reported fact be justified by evidence for this input and lifecycle? |
| Completeness | Is every required fact present, including each repeated occurrence? |
| Accuracy | Do the version, architecture, source and other scored fields have the expected values? |
| Identity | Do different installations or lock placements remain distinguishable? |
| Graph fidelity | Are the direction, endpoints, role, condition and evidence of each required edge correct? |
| Traceability | Can a reader locate the supporting record in the right snapshot? |
| Preservation | Which facts survive merge, enrichment and export, and which losses were reported? |
| Uncertainty | Could a missing input, limit or ambiguous match be mistaken for a definite answer? |
| Reproducibility | Do equivalent runs preserve the promised facts after controlling for variable inputs? |
| Interoperability | Which facts does an independent reader recover from the delivered format? |

Completeness always needs a defined population. With an open population,
measure recovery of independently observed facts and investigate extras.
Use the [measurement rules](metrics.md) before publishing a rate.

## Choose evidence for the failure

1. **Check the external meaning.** Prefer a package manager observation for
   a resolution rule, an independently enumerated artifact for content, or
   a reviewed declaration for a metadata claim. Record versions and options.
   Agreement among scanners can help select a case for investigation.
2. **Check the implementation.** Exercise the public CLI with positive,
   negative and ambiguous cases. Generate variations where the state space
   is large. Test the checker too, by changing a single fact while preserving
   other counts and references.
3. **Check preservation at each boundary.** Compare the native document
   against the original population. Separately compare each export with the
   promised projection of that document. Retain an independent expected
   result through both comparisons so a shared error stays visible.
4. **Prove selected invariants.** Use the [formal methods decision](formal-methods.md)
   when a stable rule can be specified independently and a proof protects
   an important class of changes. A reviewed external test can be the final
   acceptance method for a domain.

Keep these results separate in reviews and reports.

| Result | What it establishes |
| --- | --- |
| [Document validation](../reference/quality.md) | A particular file passed the configured schema and quality checks, possibly with warnings. |
| [Scan coverage](../reference/output.md) | The scanner's own assessment of known gaps and conversion losses. |
| [Regression and benchmark results](../benchmarks/README.md) | Outcomes on selected inputs for named measurements and projections. |
| [A verifier report](../../spec/README.md) | The requested claims checked on the bound input and native document under the named profile, stage and assumptions. |
| A machine-checked theorem | A property of the specified functions for all inputs satisfying its premises. Each execution still depends on the surrounding system. |

## Worked example

In the [npm range example](domains/dependency-graph.md#npm-range-example),
the lock has ten placements. Five requests have eligible targets, one
conditional. An extra dependency can leave all ten placements and every
local reference valid. An inventory checker has no reason to reject it.

Check the five targets against npm, compare the native edges by occurrence,
then [inspect both exports](domains/export.md#follow-the-npm-example).
A reader that only follows unconditional dependencies should see four.
The fifth requires the Ravel annotation. A profile can verify those native
edges while the scan still reports partial graph coverage. Each result
answers a separate question.

## Investment order

Prioritize a silent wrong decision over a visible omission. Within the same
impact, prefer defects that affect multiple collectors, reach common output
formats or recur in independent samples. Record the evidence for that ranking.
Where frequency is unknown, collect a baseline before estimating benefit.

| Order | Proposed work | Evidence needed to finish or change direction |
| --- | --- | --- |
| 1 | Measure applicability on previously unused repositories and images. Start with npm locks and dpkg records in pinned images. | Record per-format denominators, unsupported reasons, missing results and disagreements with independent observations. Decide which unsupported cases matter most. |
| 2 | Follow occurrence identity, conditions and coverage through the two standard exports and a consumer of each. | A test detects a swapped endpoint, a promoted conditional edge and an unreported loss. Record what each reader can recover. |
| 3 | Expand official resolver comparisons where interpretation changes the graph. | Separate lock, selected and installed populations. Turn each adjudicated discrepancy into a regression, and reserve a fresh evaluation sample. |
| 4 | Reassess proof work using the preceding evidence. | Keep shared invariants. For each expansion, document the remaining risk, alternative checker, additional assurance and maintenance cost. Defer work without a specific benefit. |

Fix confirmed regressions as they arise. The order above applies to additional
investment. It does not suspend existing checks. Review priorities after a
release, an escaped defect or a material change to a format or dependency.

### Where to keep evidence

- Commit repeatable checks, their specifications, reduced regression tests
  and the input pins required to run them. Document the reference tool,
  version, comparison rules and limits.
- Keep exploratory scripts, candidate lists, downloaded snapshots, run logs,
  measurements and reports under the ignored `comparison/` directory. CI
  publishes run results in job summaries and temporary artifacts.
- When a finding becomes a regression test, record the expected behavior
  and its justification. Preserve the original investigation locally.

### Evaluating a fresh sample

Use the [inventory checks](../../verification/applicability/README.md)
to measure formal applicability and agreement with independent references
separately.

Select projects and images before looking at verifier results. Freeze one
list of npm lock snapshots and another of image digests with a target
platform. Record how each list was sampled. For images, track whether
the final filesystem contains a dpkg database separately from whether
the verifier can handle that database.

Keep one row per selected input and profile. Record the independent
[inventory reference](domains/inventory.md), input support, scan outcome,
verifier verdict, first disagreement and its disposition. Retain rows
when a reference cannot be obtained. Record [counts and denominators](metrics.md#applicability-and-verdicts)
for each list. Use the results to pick the next change. A common exclusion
calls for a scope review. A wrong placement on supported input calls for
a regression case. A checker accepting that wrong placement also calls
for a review of the checker's contract and proof boundary.

## Applying this in a change

The author identifies affected rows in the matrix. A reviewer checks the
independent expectation, especially when a change modifies both a rule and
its tests. The release maintainer reviews any changed public claim against
the [compatibility policy](../reference/compatibility.md).

A short review record can live in the pull request.

- **Decision and scope** — Which consumer decision could change, for which inputs?
- **Failure and control** — What plausible wrong result would still parse? Which test distinguishes it from a valid variation?
- **Reference** — Who or what supplies the expected result? Which definitions are shared?
- **Evidence** — Which input, command, version, result and denominator support the claim? Which properties were proved?
- **Limits and action** — What stayed untested or unsupported? Does this change the scope, release decision or next priority?

Update the relevant domain page and [verification contracts](../../spec/README.md)
when their claims change. Keep exact grammar and theorem lists in the contracts
and [registry](../../spec/profiles.json). Downstream advisory and VEX decisions
have [separate semantics](../guides/advisories.md). This strategy covers
the SBOM evidence delivered to those consumers.

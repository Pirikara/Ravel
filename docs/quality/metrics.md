# Measuring SBOM quality

Use these definitions for new evaluations and review records. Keep the
[existing benchmark's scoring rules](../benchmarks/README.md#what-is-scored)
and the [cross-tool comparison](../benchmarks/comparison.md) under their
own names. A coordinate score cannot be relabeled as an occurrence score.

## Freeze the population

Before running a comparison, list the intended inputs, independent references,
lifecycle, supported versions, options, exclusions, expected outcomes and
fields to score. Pin the scanner commit, tool and verifier builds, profile
revision, platform, input and candidate digests. Include companion files.
For a full project, keep the project and revision as a grouping key.

Keep authored regressions, synthetic combinations, deliberately unsupported
or invalid cases, observed real inputs and previously unseen evaluation
inputs separate. Keep related revisions and generated variants of one project
in the same group when holding out projects. Report both file and distinct
input counts. Deduplicate only when the full inputs and relevant options
are equivalent. After promoting a held-out failure to a regression, replace
it in the next unseen sample and record the change.

## Match facts

| Unit | Match on | Example of a misleading match |
| --- | --- | --- |
| Discovery route | Scope, manager and logical primary path, retaining multiplicity | Correct manager in the wrong subproject |
| Occurrence | Scope and placement or installation key, plus scored name, version and platform | Unique name/version set hides a missing nested copy |
| Dependency | Directed source and target occurrences, role, condition and required evidence | Correct pair attached to the wrong peer instance |
| Field or declaration | Owner, field, normalized value where specified, basis and required location | The same repository URL on a sibling package |
| Export | Format-specific projection, including expected annotations, separately from loss counts | Four standard edges where one of the four should be conditional |

Map opaque IDs back to occurrences before comparing. Report ambiguous
mappings as unresolved. If the contract collapses identical justifications,
apply that rule to the expected facts and check duplicate output separately.
Otherwise preserve multiplicity. For each key, matched count is the smaller
of expected and observed frequency. A substituted endpoint produces one
missing and one extra edge.

- **Recall** = matched / expected. With partial ground truth, label this
  recall against the observed subset.
- **Precision** = matched / reported for a closed population whose emitted
  facts can all be classified. For open populations list unclassified
  extras for review. Withhold precision until the denominator is justified.
- **Exact agreement** = fully matching cases / scored cases with complete
  reference labels. Report counts of missing, extra, wrong-owner, wrong-value
  and duplicate facts. Check a known empty case by exact emptiness.
- **Preservation** compares an export against the expected projection of
  the native file. Measure end-to-end correctness separately against the
  independently expected facts for that input and consumer.

Report an undefined ratio as unavailable and give the counts. Show results
per manager, format version, lifecycle and platform before pooling. Label
pooled fact counts and project averages separately. List unscorable cases
and failed scans next to every scored subset.

For the [npm example](domains/dependency-graph.md#npm-range-example),
five correct native edges plus a spurious sixth give 5/6 precision and 5/5
recall on that closed graph. A count of ten correct placements cannot
recover this information.

## Applicability and verdicts

For each profile, fix a set of intended real inputs **before** checking
support. Assign every selected input one outcome. Keep negative controls
in a separate suite.

| Measure | Numerator | Denominator |
| --- | --- | --- |
| Input support | Inputs shown to fit the profile's input language and scope by independent classification | All selected inputs |
| Conclusive comparisons | Valid, bound reports with `verified` or `mismatch` | All selected inputs |
| Verified share | Valid, bound `verified` reports for the requested claims | All selected inputs |
| Mismatch share among decisions | `mismatch` reports | Conclusive comparisons |

If support cannot be classified independently, give known supported,
excluded and undecided counts. Report `unsupported` reasons, `invalid_input`,
`inconclusive`, scan failures, missing or unusable reports and skipped runs
separately. A failed acquisition stays in the original denominator.
`not_checked` belongs to a claim within a report. Never count it as a
successful check. Record [stage and result](../../spec/README.md#result-semantics)
separately.

For example, with 20 selected inputs, 12 verified, 2 mismatches, 4 unsupported,
one timeout and one missing scan, 14/20 reached a decision and 12/20 verified.
The 2/14 disagreement rate needs adjudication. It could reflect the scanner,
the checker or the reference. It is not an estimate of production accuracy.

## Checker effectiveness

Use an independently labeled set of valid documents and in-scope incorrect
documents, with unchanged inputs and a working control.

- **False acceptance** = incorrect documents accepted / labeled incorrect
  documents. **False rejection** = correct documents explicitly rejected /
  labeled correct documents. For a profile comparison on well-formed,
  in-scope documents, count `verified` as acceptance and `mismatch` as
  rejection for the requested claim. Report all other outcomes separately
  for both sets. A timeout earns no correct rejection credit.
- **Mutation score** = demonstrated wrong outputs caught by the intended
  check / demonstrated wrong outputs within that check's scope. Report by
  fault family and by distinct edit. Keep build failures, equivalent edits,
  scan errors and untriggered edits separate. One edit tested on ten images
  remains one edit in the edit-level denominator.
- **Incremental detection** counts paired cases caught only by the added
  method. Also publish the reverse difference, overlap and joint misses.
  Hold input, candidate, contract and expected label constant. Score a
  changed checker and a changed collector in separate experiments.
- **Cost** includes build and proof time, scan and verification latency,
  peak memory, CI time and reviewer or maintenance effort. Record runner,
  repetitions, cache conditions, sampling method and limits. Use the
  [dpkg protocol](../../verification/dpkg/README.md#acceptance-runs) for
  comparable dpkg measurements.
- **Escaped defects** count confirmed distinct failures found after release
  by affected claim, impact and first missed check. Link each to the
  regression case and record changes to the method.

## Evidence to retain

For each run, retain the selection manifest, commands, version and input
bindings, per-case outcomes, raw differences, reference source, adjudication
and totals with denominators. Keep sensitive inputs local and publish only
shareable reproductions. Compare the previous and candidate versions on the
same frozen sample. Report newly added or removed populations separately.

Use [release decisions](release-gates.md#proposed-review-decisions) for
fixed cases. Establish an observed baseline before setting a numerical target
for a new real-world sample. Document any target with its population, reason,
owner and review date.

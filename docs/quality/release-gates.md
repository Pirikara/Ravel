# SBOM checks and release decisions

Use this page to identify which evidence a change already receives, what
to check separately and how to interpret a disagreement. The workflows
remain the authority on automated checks. The proposed review decisions
below do not change branch protection or publishing.

## Automated checks at v0.3.39

| When | What runs | Scope to remember |
| --- | --- | --- |
| [CI on pull requests and pushes to main](../../.github/workflows/ci.yml) | Python tests, workflow lint, Lean builds and table regeneration, merge comparisons, Go tests and vet, fixed dpkg cases, packaged verifier tests and the quick dpkg fault set | Selected fixtures and six dpkg edits. Some Go tests require extra inputs or opt-in flags. |
| [Manually dispatched CI](../../.github/workflows/ci.yml) | Also replays pinned npm observations, enables npm collector edits, runs full dpkg acceptance and faults, and replays pinned OCI images | Separate from ordinary PR coverage. Official pnpm and Yarn replays require explicit local options. |
| [SBOM benchmark](../../.github/workflows/benchmark.yml) | Scores a pinned corpus, checks exports against saved native scans and checks inventory projection. A full run also checks upstream responses. | Runs on dispatch and from release. A selected case or suite answers a narrower question. |
| [Release](../../.github/workflows/release.yml) | Checks source and exact-commit main CI, calls the full benchmark, builds and smoke-tests packaged CLIs. Linux amd64 checks the packaged verifier and [full dpkg suite](../../verification/dpkg/action.yml). | The release workflow does not invoke every manual experiment. The companion verifier is a separate workflow artifact. |

[Cross-tool comparison](../../.github/workflows/benchmark-compare.yml) and
[upstream image verification](../../.github/workflows/verify-upstream-image.yml)
are separate manual workflows. Run [benchmark effectiveness analysis](../benchmarks/effectiveness.md#local-replay) locally.
The [release guide](../maintainers/releasing.md)
describes publication and dry runs.

## Additional evaluation after v0.3.39

### Required CI check

The `go` and `verifier` jobs run independently on the same revision.
The former runs the script tests, lint, Go tests and vet. Go tests use
checked-in expectations. The latter regenerates those expectations with
Lean, builds the CLI and verifier, checks merge behavior and tests the
unpacked archive. Its package checks use up to three workers. To reproduce
the same concurrency locally, set `RAVEL_VERIFY_JOBS=3` when running
[`package.sh`](../../verification/lean/package.sh). The default is one.

Branch protection and the [release check](../../scripts/release_ci.py)
require the job named `test`. It runs even if a prerequisite fails and
requires success from both jobs. After verifying the SHA-256 digest of
the one-day `verifier-candidate` artifact, it publishes the tested archive
as `dpkg-verifier-linux-amd64` for 14 days. Use the latter for verification.

### Manual evaluation

The manual CI input `quality_evaluation` adds the
[inventory pilot and independent reader suite](../../verification/applicability/README.md)
and [paired npm graph comparisons](../../verification/applicability/npm-graphs.md)
through native output, standard exports and independent readers.
It also checks [npm resolution and installation](../../verification/applicability/npm-installs.md)
against installed metadata in an OCI layout.
It defaults to off. A measurement failure or disagreement requires
investigation in that run. The ordinary PR job tests the accounting and
report checks offline. Release requirements are unchanged.

## Proposed review decisions

Apply these to the affected, predeclared cases. A named case can block on
an exact expectation. A sample with incomplete labels cannot support a
blanket precision threshold.

| Situation | Recommended decision | Resolution |
| --- | --- | --- |
| Supported control loses an occurrence, invents a fact, moves an edge, weakens evidence or hides a known gap | Hold the affected change or release. Require zero unexplained differences on fixed contractual cases. | Restore the behavior or review a versioned correction with independently justified expectations. |
| Required negative control passes as verified, or a correct control stops verifying | Hold the affected claim. A build error, timeout or unrelated rejection also fails the control. | Reproduce the intended failure and retain the valid counterpart. |
| Unsupported or invalid fixture returns its expected result | Pass the handling test. Exclude it from counts of successfully verified documents. | Keep the case and reason visible. Review any change to scope. |
| A required run is missing, skipped, stale, incomplete or bound to different bytes | No decision. Hold until valid evidence is available. | Repeat against the same candidate and pinned inputs. Retain the first failure. |
| A new observation disagrees with another scanner or the reference is ambiguous | Investigate before updating expected data. Hold if an advertised claim is contradicted. | Establish the population and adjudicate with independent evidence. Otherwise record an open question. |
| Time, memory or applicability regresses on an exploratory sample | Review the affected cases and trend. | Document the cost, affected users and next measurement. Existing dpkg performance targets are warnings. |

### From change to release

- **On a PR**, use the [matrix](assurance-matrix.md) to select the changed
  claim and the next boundary downstream. Include a correct case, a plausible
  error and an equivalent variation, such as a safe reorder. If a reviewer
  changes expected behavior, retain the previous result and explain the
  correction independently of the implementation.
- **After a manager or format update**, replay the pinned old version and
  proposed new version separately. Include affected external tools and
  equivalent input variations. Keep a fresh sample for periodic evaluation.
  This is a recommended cadence for manual runs.
- **Before release**, match the commit, binaries, contracts, inputs and
  selected suites. Compare results with the previous release on the
  same population. Record removed coverage and newly unsupported cases.
  Review changes to [compatibility](../reference/compatibility.md) and
  release notes when correcting a graph or identity.
- **After an escaped defect**, preserve a minimal redistributable case.
  Identify the first wrong boundary, the first test that should have
  noticed it and the evidence needed to avoid a repeat.

### Resolving disagreements

Save the command and [measurement record](metrics.md#evidence-to-retain).
Compare the input scopes and options first, then the independent expected
facts, native output, exported file and consumer view. Classify the first
difference as scanner, specification, checker, reference data, adapter,
consumer interpretation, scope or unresolved. Keep the original labels
available for comparison. A new exclusion needs its own scope review.

For example, if a well-formed npm export includes an extra dependency,
first compare the lock and native result against the pinned npm replay.
If the native result is already wrong, preserve the case at the resolver.
If it is correct, compare the conditional annotations and standard edge
lists. If both are correct, check whether the reader supports annotations.
These are three different owners and three different fixes.

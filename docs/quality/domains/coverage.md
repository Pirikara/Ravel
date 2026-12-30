# Coverage, failure handling and reproducibility

**Claim.** The reported strength of evidence never exceeds what the
selected input and completed checks support. A caller can distinguish an
empty result, an unsupported input, a known gap and an operational failure.

## Read the correct result

| Signal | Meaning | Discriminating case |
| --- | --- | --- |
| `graphState` and `originState` | Independent assessments of known gaps within the scan scope | A database can establish dependencies while leaving origins partial. |
| `issues` and `--strict` | Scan coverage issues can trigger exit 3 after output is written. | Check both the exit and the saved document. |
| `outputLosses` | Counts of format-specific conversions and omissions | Losses alone do not trigger strict mode. |
| `validate` | Offline document quality result | A schema-valid file can omit a dependency or pass with warnings. |
| Verifier status, stage and claim results | Comparison of a specified population on bound bytes | A verified npm graph may coexist with unresolved requests. |

Follow the [output contract](../../reference/output.md), [quality profile](../../reference/quality.md)
and [verifier result semantics](../../../spec/README.md#result-semantics).
A successful CLI invocation alone cannot establish completeness.

## Aggregate without strengthening evidence

Test graph and origin coverage independently. Start with all unknown inputs.
The aggregate stays unknown. Mix a complete child with an unknown child,
introduce a nested gap or add a partial child. None of those combinations
can yield `complete_for_scope` in the affected dimension. Add a late
diagnostic during finalization and recheck the aggregate and the referenced
owner. Preserve child evidence through [merge](merge.md).

The [current merge cases](../../../internal/merge/identity_test.go)
and [CLI tests](../../../integration/coverage_test.go) provide controls.
Generate further combinations of child order, nesting and late issues.
Consider proving the aggregate rule after its input states and downgrade
conditions are stable. Test the production of those states independently.

## Failures and reproduction

- Exercise a valid empty input, a malformed final record, a missing file
  and a size or time limit. Check the expected exit, diagnostic and output
  for each interface. A failed read cannot verify a prefix or establish absence.
- Bind a verifier report to this invocation, profile revision, inputs and
  build. Reject stale reports. A missing result is inconclusive for the
  decision. See [failure tests](../../../verification/lean/test_verify.py).
- Fix the command, version, options, inputs and `SOURCE_DATE_EPOCH` for
  [generation metadata](../../reference/quality.md#generation-metadata).
  Pin separate external observations. Compare semantic facts and coverage
  after a safe reorder. If bytes change, recompute evidence digests and
  locations before judging the result.
- Compare a fresh scan, a cache hit, then a changed input or platform.
  [Cached results](../../../integration/oci_cache_test.go) must not transfer
  stale analysis or another invocation's generation declarations.

```sh
go test ./integration -count=1 -run '^(TestStrictPartialStillWritesOutput|TestCachedAnalysisGetsFreshGenerationAndDeclarations|TestImageCacheInputAndPlatformChanges|TestDeterministicOutputAndLockfileProtection)$'
```

For each fixed failure case, require the expected outcome and zero
unjustified success claims. Record unsupported, failed and missing cases
in the [original measurement population](../metrics.md#applicability-and-verdicts).
Review changes to [exit-code semantics](../../reference/compatibility.md#cli-and-exit-codes)
before release.

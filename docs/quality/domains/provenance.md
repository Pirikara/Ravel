# Sources, evidence and enrichment

**Claim.** A reviewer can locate the evidence for a source, understand how
Ravel obtained it and identify the exact occurrence it describes. An input
digest identifies the measured input. A distribution checksum, a registry
declaration and a development repository answer different questions.

## Match the strength of the evidence

| Observation | Check | Unsupported conclusion |
| --- | --- | --- |
| Lock records a registry or download URL | Compare the occurrence, source role, cleaned locator, status and input location. | The bytes were fetched from that URL. |
| Metadata names a development repository | Preserve the repository and optional subdirectory on its owner. | The repository built this release. |
| A homepage or module path suggests a repository | Retain the inference method and leave missing distribution information unresolved. | A registry was observed. |
| Provider response identifies a release | Verify the requested identity against the response using that provider's documented checks. | Every release of the same name has this source. |
| An operator supplies a supplier or manufacturer | Check the selector, organization role, declaration digest and pointer. | An independent party authenticated the declaration. |

Use [source limits](../../reference/limitations.md#package-identity-and-sources),
[repository rules](../../reference/upstream-repositories.md) and
[organization metadata](../../reference/quality.md#supplier-and-manufacturer-declarations)
to decide which comparison applies.

## Acceptance cases

Begin with two occurrences of one coordinate. Give them different recorded
sources and swap their evidence. Comparing a set of URLs would miss the
error. Compare each owner and its evidence, then check the [PURL basis](identity.md#package-urls)
and projected origin. Vary only the version or release identifier in a provider
response. A contradictory response must not introduce a confirmed association.

The [upstream benchmark](../../../cmd/ravel/upstream_benchmark_test.go)
uses fixed responses. [Enrichment cases](../../../integration/enrich_test.go)
exercise real CLI output. Separate provider interpretation from live service
availability. For new providers, keep a reviewed positive response, an
identity mismatch and an absent field. Repeat offline and after enrichment.
Ensure an existing declaration survives and an unavailable lookup preserves
uncertainty. Measure wrong-owner and unsupported inferences separately
from missing sources.

```sh
go test ./cmd/ravel -count=1 -run '^TestUpstreamRepositoryBenchmark$'
go test ./integration -count=1 -run '^(TestNPMEnrichCLI|TestVCSOriginsBecomeDevelopmentCandidates|TestGenerationDeclarationsAndQualityCLI)$'
```

Prioritize recorded responses and independent checks of the delivered
fields. Consider a shared proof for ownership preservation across [merge](merge.md)
if that mapping changes. External provider behavior requires observation.

# Discovery and scope

**Claim.** Every eligible entrypoint in a defined snapshot reaches the
intended collector, with every excluded or lower-priority input accounted
for according to the selected policy. The unit is a route within a scope.
An empty lock and a skipped lock can both yield zero packages.

## What runs today

The [Git discovery draft](../../../spec/git-tree-discovery-v1.md) compares
the default recursive scan of a clean repository with an independent Git
object walk. It limits the comparison to listed inputs. It relies on Git
and Python for enumeration and projection. Only supported npm children
get a separate content check. A successful route check says nothing about
the contents of a Cargo lock.

[CLI cases](../../../integration/all_test.go) exercise mixed trees and
option changes. Follow the [repository guide](../../guides/repositories.md)
for submodules, include flags, Git revisions and companion inputs.

## Proposed acceptance cases

| Change one factor | Expected observation |
| --- | --- |
| Place identical locks below two different parents | Two distinct routes survive. A shared content digest cannot collapse the parents. |
| Add a competing JS lock and set the selecting manifest | The chosen manager and excluded competitors match the declared policy. |
| Replace one lock with a valid empty one | Its route survives while its inventory becomes empty. |
| Change a default exclusion or an inclusion flag | Compare against a separate expected route list for that option. The default Git profile cannot establish it. |

For each tree, compare the expected and observed multisets of primary
paths and managers, then check the companion paths and selected revisions.
Report missing, unexpected and wrongly selected routes independently.
Hold a supported case with a silent omission even if its package totals
happen to match. Prefer independently authored tree listings over proving
a second copy of a frequently changing routing policy.

## Workload scope

[Rendered Kubernetes inputs](../../guides/kubernetes.md) describe intended
workloads. [AWS observations](../../guides/aws.md) have account, region,
service and observation boundaries. Preserve separate owners if two
containers refer to the same image. Record the platform and resolved
digest before delegating image contents to [OCI checks](oci.md).

Use [manifest cases](../../../integration/kubernetes_test.go) and
[simulated AWS responses](../../../integration/aws_test.go) as controls.
Exercise unavailable region discovery and repeated image references
across workloads. Check reported gaps or explicit failure against the
command contract. An unobserved region cannot establish an empty region.

## Focused check

Run from the repository root with the [development toolchain](../../../CONTRIBUTING.md).

```sh
go test ./integration -count=1 -run '^(TestScanAllStaticManagers|TestScanAllSelectsDeclaredJSManager|TestIncludeTestAndVendor|TestAWSDeploymentSBOM|TestAWSRegionDiscoveryUnavailable|TestKubernetesManifestImageSBOM|TestKubernetesInputPolicyAndEmptyState)$'
```

Continue with [inventory](inventory.md) and [coverage](coverage.md).

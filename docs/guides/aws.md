# AWS workload SBOMs

Use `ravel aws` to find which workloads in an AWS account reference an image or
contain a package. By default Ravel scans every enabled region in the account's
AWS partition and writes one SBOM. Ravel calls the AWS and Kubernetes APIs directly.
For a local scan, select a profile from your shared AWS configuration. If you
already signed in with `aws login`, Ravel can use that profile's cached session.

`--allow-network` also permits [public metadata lookups](resolution.md#enrich-upstream-repository-evidence) of package names and versions. The following example disables these lookups while allowing access to the scan inputs.

```sh
ravel aws --profile production-readonly --allow-network --max-requests 0 \
  --output workloads.cdx.json --report coverage.json
```

On an ECS task or EC2 instance with a workload role, omit `--profile` to use
the SDK credential chain. To limit a scan to one region, pass `--region`.
This example inventories running ECS workloads in Tokyo.

```sh
ravel aws --region ap-northeast-1 --services ecs --allow-network --max-requests 0 \
  --output ecs.cdx.json --report ecs.coverage.json
```

The default service selection is `ecs,eks,lambda,ec2`. For EKS, the Kubernetes
API endpoint must also be reachable. The SDK also supports web identity tokens.
[AWS credential configuration](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html).

| Service | What Ravel inventories | Access required |
| --- | --- | --- |
| ECS | Running tasks, their service when present, and container image digests reported for each task. An image pinned in the task can also supply its digest. | List clusters and tasks, describe tasks, and pull the identified images. |
| EKS | Pods in the Running phase, their controlling workload when visible, and image IDs for regular, init, and ephemeral containers. | List and describe clusters. The Kubernetes identity needs to list Pods across namespaces and list ReplicaSets or Jobs to follow their owners. The registry must allow image pulls. |
| Lambda | Function versions including `$LATEST`, their resolved container images or ZIP contents, and each referenced layer version. These records describe configured code, including versions with no recent invocations. | List functions, get functions and referenced layer versions, and download their archives or pull their images. |
| EC2 | Pending, running, stopping, and stopped instances. Package evidence comes from the instance's most recent available Systems Manager `AWS:Application` inventory and carries its capture time. | Describe instances and list existing SSM inventory entries. Inventory collection must already be configured on the instance. |

Every run uses STS to identify the account. Automatic discovery also requires
`ec2:DescribeRegions`, including when scanning only Lambda or ECS. Ravel calls
discovery in the SDK's configured region, defaulting to `us-east-1` when none
is configured. Set an SDK region in the appropriate partition for GovCloud or
China. If discovery fails, Ravel reports an error before writing a new SBOM.
An explicit `--region` skips discovery. [AWS DescribeRegions](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html).

Private ECR image pulls use the
selected SDK credentials to obtain a registry token and require repository
pull access. Other registries use the same credential lookup as a regular
Ravel image scan. For EKS, the SDK signs a cluster-specific token and Ravel
verifies the Kubernetes endpoint using the CA from EKS. The collector reads
existing resources and inventories.

## Interpreting the results

Use `--format ravel-json` for the native evidence and resource graph, or
`--format spdx-json` for SPDX. The default is CycloneDX JSON. Multiple workloads
using the same resolved image share its package inventory and retain their own
links to it. In an account-wide scan, each region has its own node in the
workload graph. The coverage report lists the scanned regions in `regions`,
including those with no workloads. A failed service inventory records a scoped
issue and collection continues in the remaining services and regions.
These observations can span several API calls while deployments are changing.

- **Containers.** Packages come from the identified registry image. Changes to
  a running container's writable layer and mounted volumes are outside this
  inventory. A mutable tag or bare runtime ID alone cannot identify the
  deployed image for a registry scan. An image index requires a known platform.
- **Lambda ZIPs.** Ravel verifies the archive against the SHA-256 reported by
  Lambda. It reads installed npm and Python metadata, JAR/WAR files, and Go
  build information embedded in Linux ELF files in the function and layers.
  A Go custom runtime's `bootstrap` can identify the linked modules and Go
  standard library even when the ZIP contains only the executable. Each archive
  keeps its own evidence. Runtime file precedence across layers, arbitrary
  bundled source, and native code without supported metadata are outside this
  collection. Limits per archive are 256 MiB downloaded,
  50,000 entries, and 256 MiB of inspected uncompressed members.
- **EC2 hosts.** The SSM snapshot can predate the scan and only covers the
  applications SSM recorded. Ravel reports a coverage issue when no snapshot
  is available. This collector does not inspect disks or import Inspector
  exports.

Permission failures and unreadable artifacts appear in the report for the
affected scope. With `--strict`, a scan with coverage issues writes the SBOM
and report, then exits with status 3. A verified Lambda ZIP or an available
SSM snapshot still produces a scope limitation. A scan that cannot identify
the account fails before generating an inventory.

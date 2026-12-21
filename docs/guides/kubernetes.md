# Generate an SBOM before deploying to Kubernetes

Scan rendered Kubernetes manifests to inventory the images declared by your
workloads and the packages inside each image. Ravel preserves the connection
from workload to container, immutable image, and package occurrence.

`--allow-network` also permits [public metadata lookups](resolution.md#enrich-upstream-repository-evidence) of package names and versions. The following example disables these lookups while allowing access to the scan inputs.

```sh
ravel scan ./rendered.yaml --manager kubernetes \
  --allow-network --max-requests 0 --platform linux/amd64 \
  --output deployment.cdx.json --report deployment.coverage.json
```

Use the YAML or JSON that your deployment pipeline produces. For a directory,
Ravel reads `.yaml`, `.yml`, and `.json` files; add `--recursive` to include
subdirectories. Multi-document YAML, Kubernetes `List`, and supported workload
lists are accepted. Kubernetes mode is explicit and requires both registry
network access and a target platform.
For directory inputs, put SBOM and coverage output files outside the input
directory so they cannot replace or become deployment inputs.

Rendered output can also be streamed without creating an intermediate file:

```sh
helm template example ./chart | ravel scan - --manager kubernetes \
  --allow-network --max-requests 0 --platform linux/amd64 --output deployment.cdx.json
```

Helm is one possible producer of this input. Ravel itself reads the resulting
objects statically, using registry credentials through the same mechanism as
an individual [image scan](images.md#container-images).

## What the inventory describes

Supported workloads are `v1/Pod`, `v1/ReplicationController`,
`apps/v1/Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, and
`batch/v1/Job` and `CronJob`. Ravel reads their `containers`, `initContainers`,
and, when present, `ephemeralContainers` image fields. Native sidecars declared
as init containers are included. Replica counts do not multiply an image's
package inventory.

The SBOM records:

- The resource API version, kind, name, and declared namespace. An omitted
  namespace stays unspecified; kubeconfig defaults are not assumed.
- Each container's name, role, and original image reference.
- The selected image manifest digest and target platform.
- Package occurrences, dependency relationships, source information, and
  analysis coverage from each image.

Repeated normalized image references are fetched and analyzed once per scan.
References resolving to the same repository, manifest, and platform share one
image inventory. Equal package names and versions in different images remain
separate occurrences, with their own evidence and origins. Analysis is sequential
and reuses the normal image cache; `--cache-dir` and `--no-cache` also apply.

CycloneDX uses nested components for containment and dependency links from
declared containers to images. SPDX uses `CONTAINS` and `DEPENDS_ON`
relationships. Both retain deployment identities as annotations. Native JSON
retains the full evidence and structured `kubernetes` and `image` records:

```sh
ravel scan ./rendered.yaml --manager kubernetes \
  --allow-network --max-requests 0 --platform linux/amd64 \
  --format ravel-json --output deployment.ravel.json

jq -r '.components[] | select(.image != null) | .image.reference' \
  deployment.ravel.json
```

Use those resolved `repository@sha256:...` references in the deployment artifact
to bind deployment to the images analyzed. Tags can change; Ravel records what
it resolved during this scan. A multi-platform index resolves to the selected
platform's manifest, so record the target platform alongside the digest.

## Scope and diagnostics

This is an inventory of images referenced by the supplied deployment definitions.
Its lifecycle combines design declarations with post-build image analysis.

Known configuration-only objects, such as ConfigMaps, Secrets, Services and RBAC
resources, do not create package records. An empty Kubernetes List or a
configuration-only input can produce a valid empty inventory. An empty file,
malformed YAML/JSON, duplicate keys or workload identities, missing container
images, and unresolved image template expressions fail before any image is fetched.
YAML aliases and merge keys require expansion by the input producer.

Unknown resource kinds or API versions produce `kubernetes_resource_unhandled`
coverage issues. The scanner follows the explicit Pod-spec locations above;
arbitrary fields named `image` are not treated as containers. `--strict` returns
exit status 3 for coverage issues, including limits inherited from image analysis.
A registry or image-analysis failure returns a nonzero status instead of
publishing a successful partial inventory.

Inputs are limited to 16 MiB per file or stdin stream, 64 MiB across files,
1,024 files, 10,000 resource/list records, and 128 distinct normalized image
references. Symbolic links are rejected. Image downloads and analysis retain
the existing OCI limits.

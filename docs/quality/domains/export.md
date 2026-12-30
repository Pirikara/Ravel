# Export and interoperability

**Claim.** Each format retains its promised projection of the native
document. Any permitted loss is visible in the appropriate report.
Verify the content of the delivered file and then check what a reader
actually imports.

## Compare three views

| View | Reference and comparison |
| --- | --- |
| Native | Independently expected facts from the source. Include repeated placements, containment, conditions and attribution. |
| Emitted format | Apply the [documented mapping](../../reference/output.md) to the native facts. Map opaque IDs, resolve endpoints, compare fields and annotations, and independently count conversion losses. |
| Consumer | Read the actual file in a named, versioned tool. Compare the recovered subset with that tool's documented capabilities and the intended use. |

The [graph model](../../../scripts/graphmodel/Oracle.lean) covers conditional
edge selection and reachability under its premises. The [CLI comparisons](../../../verification/merge/interchange.py)
and [image controls](../../../integration/oci_export_mutations_test.go)
exercise actual output. The [benchmark export test](../../../integration/benchmark_exports_test.go)
reuses saved, digest-checked scans and requires benchmark results.
A normal local Go test run can skip that comparison.

## Follow the npm example

Run from the repository root with Go and Python 3. The isolated directory
keeps neighboring manifests out of the [range example](dependency-graph.md#npm-range-example).
The command prints the directory containing all three files and reports.

```sh
set -eu
work=$(mktemp -d)
go build -o "$work/ravel" ./cmd/ravel
python3 - "$work" <<'PY'
import json
from pathlib import Path
import sys

cases = json.loads(Path("verification/npm/fixtures/graphs.json").read_bytes())
case = next(c for c in cases if c["id"] == "range-boundaries")
lock = {"lockfileVersion": 3, "packages": case["packages"]}
(Path(sys.argv[1]) / "package-lock.json").write_text(json.dumps(lock))
PY
(
  cd "$work"
  for format in ravel-json cyclonedx-json spdx-json; do
    ./ravel scan package-lock.json --format "$format" \
      --output "$format.json" --report "$format-report.json"
    ./ravel validate "$format.json" --format json --output "$format-validation.json"
  done
  pwd
)
```

The commands generate and validate the files. Check the following semantic
expectations separately. Use the [annotation queries](../../reference/output.md#conditional-relationships)
on the corresponding files and resolve each target in that document.

| Result | Expected for this example |
| --- | --- |
| All three inventories | Ten placements excluding the application. SPDX also lists the root package `demo`. |
| Native | Four direct root edges to `minor`, `major`, `exact` and `inclusive`, plus one conditional peer edge to `host`. Graph coverage is partial. |
| CycloneDX | The four direct targets in `dependsOn`. The root's `ravel:conditionalEdge` property points to `host`. |
| SPDX | The same four direct targets through `DEPENDS_ON`. An `OTHER` relationship to `host` carries the conditional comment. |
| Both standard reports | `conditional_edges_annotated` counts one declaration. `zero` stays in the inventory without becoming a dependency of the root. |

The names are unique here. Use occurrence mappings on real documents.
For repeated declarations, the loss report counts source records even when
one annotation represents several. An unconditional declaration for the
same pair can independently justify a standard edge.

## Consumer check

The [consumer regression suite](../../../verification/applicability/README.md#consumer-regression-suite)
uses pinned readers on this example and on a graph with repeated coordinates.
The [npm export checks](../../../verification/applicability/npm-graphs.md#follow-the-graph-through-both-exports)
also follow Arborist observations from pinned projects through each file,
its coverage report and the imported graph.

For a new reader, record which occurrences, standard edges and annotations
it can return. Compare a reader that follows
only standard edges against the four direct targets. If a workflow needs
conditional branches, test its annotation handling explicitly or keep the
native file. Record reader limitations separately from exporter errors.

Reject any unexplained occurrence loss, dangling or swapped endpoint,
promotion of a conditional-only edge or inaccurate loss count on the fixed
cases. Validate schema and [generation metadata](../../reference/quality.md)
as separate checks.

```sh
go test ./internal/export ./internal/quality -count=1
go test ./integration -count=1 -run '^(TestOutputLossReport|TestOCIExportOccurrencePreservation|TestSPDXReproducibleTimestampAndInvalidEpoch)$'
```

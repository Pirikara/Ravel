# dpkg inventory baseline

This regression suite tests the [versioned profile](../../spec/dpkg-status-inventory-v1.md)
against real CLI output. It does not implement a general verifier or certify a
new input. It trusts the hand-authored examples and the recorded dpkg-query
inventories. No Lean theorem applies to these checks.

## Local run

From the repository root, with Go and Python 3.11 or later available, run

```sh
go build -o ./ravel ./cmd/ravel
python3 verification/dpkg/baseline.py ./ravel
```

The default run has no network or Docker dependency. Each of the 40 examples
has a predetermined list of installed occurrences, including first field
lines, or requires input rejection. On the two-architecture example the suite
also modifies the emitted JSON in 14 ways. It includes a consistent removal
of a component and its edge, a fresh duplicate with a distinct ID, a wrong
line copied to both the package and edge, and exchanged edge endpoints.
These checks test the comparison logic. They are separate from injecting
faults into the generator or proving the comparison correct.

## Replaying snapshots

[The snapshot manifest](snapshots.json) pins ten Linux image manifests,
status byte digests, inventory counts and reference inventory digests.
It contains no images or package records. Each image had a single layer.
Only the extracted status file is tested. The image reader and layer
reconstruction are outside the scope of this experiment.

Place each file at `<directory>/<id>/var/lib/dpkg/status`. For example,
to extract a snapshot with Docker without starting its workload, set
`reference`, `platform` and `id` from the corresponding manifest row and
`directory` to a local working directory. Run in a separate shell.

```sh
set -eu
docker pull --platform "$platform" "$reference"
cid=$(docker create --platform "$platform" "$reference")
trap 'docker rm "$cid" >/dev/null' EXIT
mkdir -p "$directory/$id/var/lib/dpkg"
docker cp "$cid:/var/lib/dpkg/status" "$directory/$id/var/lib/dpkg/status"
```

After preparing all ten inputs, run

```sh
python3 verification/dpkg/baseline.py ./ravel --snapshots "$directory"
```

The suite counts each missing or changed input as a failure. It locates
stanzas with a small reader specific to these ten files, checks the resulting
inventory against the pinned reference, then compares the emitted document
with the inventory and source locations. It never learns expected rows from
a Ravel scan. Only synthetic cases run in the ordinary PR job.

### Reference data

The reference reader is the arm64 Debian image in the manifest's `oracle`
field. To audit a count, put that value in `oracle` and select an extracted
snapshot as above. The query reads the mounted database without running the
target's binaries.

```sh
docker run --rm --network none --read-only --platform linux/arm64 --cap-drop ALL \
  -v "$directory/$id/var/lib/dpkg:/db:ro" "$oracle" \
  dpkg-query --admindir=/db -W '-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n'
```

Select rows with last column `installed`. Sort the first three columns as
tuples of strings in code point order, retaining duplicates. Encode the rows
as UTF-8, using tabs between columns and LF after each row. The SHA-256 of
these bytes is `inventorySha256`. The separate `statusSha256` covers the exact
original file. Review changes to either digest independently of scanner changes.

## Collector fault experiment

Build the [offline verifier](../lean/README.md) in a temporary directory
named by `out`. With Go, Git and Python 3.11 or later on PATH, run

```sh
python3 -B -m unittest discover -s verification/dpkg
python3 -B verification/dpkg/experiment.py \
  --verifier "$out/ravel-verify" --output "$out/dpkg-effects.json"
```

The experiment first checks an unmodified build. It uses Go build overlays
to apply one edit from [seeds.py](seeds.py) at a time. No source file is
rewritten. Each edit must still match exactly once and produce a demonstrably
incorrect document for its designated input. A broken build, timeout, missing
document on that input or inconclusive report fails the experiment.

The report separates four measurements.

- `go` lists failed tests in the dpkg collector package and the selected
  integration tests (`TestDpkg*` and the dpkg schema fixtures). The integration
  tests mark unexpected nonzero scans with `scan failed:`. These appear under
  `goScanErrors` and earn no credit. Parent failures propagated from subtests
  are excluded. Other Go tests run in normal CI only.
- `fixed` lists failures on the 20 original positive examples. A scan error
  is recorded separately and earns no credit for detecting an incorrect SBOM.
- `documents` records the explicit row comparison, Go reference result and
  verifier result for the **same bytes**. The control covers every input. Each
  edit runs on its designated input and every requested external input.
  An unaffected input must still pass. The mixed example adds an architecture
  independent package and a name with plus signs. Compare all three columns
  before attributing a gain to the verifier instead of the new input.
- `altered` compares the existing document mutations and an equivalent
  reordered document in full mode. Invalid JSON and unsupported documents
  have separate expected verifier statuses. The reference and table results for
  those cases are observations, outside their semantic comparison contract.

The Go reference uses only the standard library. It assumes prevalidated
status inputs and has no proof or general grammar check. The Go JSON decoder
can replace unpaired surrogate escapes. The fixed table uses Python's default
number handling. Neither is an oracle for arbitrary JSON.

Use `--quick` for the six edits run on pull requests and main. A manual
CI run checks all edits and the ten pinned status snapshots. The report
records the selected edits and whether the run completed. Check each row's
`errors` and the process exit status for success.

To include all ten local status snapshots, pass `--snapshots "$directory"`.
To include the pinned status fixture from a local benchmark checkout, add
`--corpus "$checkout"`. Missing files and digest changes fail the run.
These checks cover the status file only. Dependency resolution, filesystem
discovery, image layers and exported formats are outside the profile.


## Acceptance runs

Run the CI workflow manually to replay the ten databases, exercise all
collector edits and measure scan and verification costs. The same checks run before release publication on Linux amd64. The ordinary PR
and push runs stay offline for these tests. The full run retrieves each
platform by manifest digest and copies only its status database from a
stopped container. It checks the database hash, the independent inventory
hash and count, then compares actual scanner output with both the expected
rows and the verifier. The draft dependency profile also checks the same
snapshot and SBOM for exact package edges, conditions and declaration evidence.
The generated load tests and collector fault counts cover inventory only.
Missing data and unverified cases fail the job.

Both modes check the extracted verifier archive against its checksums,
commit and registry. The release run scans the fixed and real inputs
with the extracted release CLI. The fault experiment rebuilds the CLI
from the same commit with isolated Go overlays for individual edits.

The `dpkg-acceptance` artifact records the commit, input digests, verifier
identity, snapshot results and individual timings. The `dpkg-effectiveness`
artifact records the separate mutation experiment. A partial run is marked
incomplete. Use the job conclusion along with the reports.

To repeat the acceptance measurements on Linux with prepared snapshots, run

```sh
python3 -B verification/dpkg/acceptance.py ./ravel "$out/ravel-verify" \
  --snapshots "$directory" --output "$out/acceptance.json"
```

For Docker retrieval add `--fetch` and specify a new snapshot directory.
The script removes its stopped containers. Downloaded images remain in the
local Docker cache. The two generated databases are each at most 10 MiB.
Each scan and verifier pair runs 20 times. The p95 is the 19th sorted time.
The maximum observed RSS sums the launcher and its children at approximately
5 ms intervals. Sampling can miss peaks or count shared pages twice.
The provisional targets of two seconds and 256 MiB produce warnings so
runner variability remains visible separately from correctness failures.

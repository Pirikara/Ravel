# dpkg inventory baseline

This regression suite tests the [draft profile](../../spec/dpkg-status-inventory-v1.md)
against real CLI output. It does not implement a general verifier or certify a
new input. It trusts the hand-authored examples and the recorded dpkg-query
inventories. No Lean theorem applies to these checks.

## Local run

From the repository root, with Go and Python 3.11 or later available, run

```sh
go build -o ./ravel ./cmd/ravel
python3 verification/dpkg/baseline.py ./ravel
```

The default run has no network or Docker dependency. Each of the 35 examples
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

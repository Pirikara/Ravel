# Independent dpkg status reader

This development executable reads one status file and emits the installed
rows in source order. It does not invoke Ravel, take an SBOM, or return
`verified`. The [profile](../../spec/dpkg-status-inventory-v1.md) is a draft.

## Build and run

Use the Lean 4.25.0 distribution with `lean` and `leanc` on PATH. The only
dependencies are modules in that distribution. CI checks the Linux archive
digest. From the repository root, run

```sh
set -eu
out=$(mktemp -d)
bash verification/lean/build.sh "$out"
python3 -B verification/lean/test_reader.py "$out/dpkg-reader"
"$out/dpkg-reader" /var/lib/dpkg/status
```

Pass `--snapshots DIRECTORY` to the Python test to replay
[the pinned databases](../dpkg/README.md#replaying-snapshots). The runner
reuses the fixed test definitions and reference digests. It never takes
scanner output as the expected inventory. Tests of the actual Ravel CLI
run separately. The temporary directory holds the binary and build files.

The program prints JSON. Exit 0 means `parsed` with a `rows` array of
name, version, arch and first field line. Exit 1 means `invalid_input`
for data outside the reader's grammar or `inconclusive` for a resource
limit or read failure. A zero error line means no line is available.
Exit 2 indicates incorrect invocation. Missing output, a crash or any
unrecognized response gives no result. Only use an immutable input.

## What the proofs cover

[Spec.lean](Spec.lean) defines a relation on a byte array and a list of
rows. A derivation consumes consecutive spans up to the first LF or EOF.
The physical line number advances even across separators. The grammar
distinguishes new fields, legal continuations and stanza boundaries.
Closing a stanza requires a recognized status and emits exactly one row
for an installed occurrence. EOF closes the final stanza.

[Parser.lean](Parser.lean) implements a byte cursor, a pending stanza and
a reversed accumulator. [Proof.lean](Proof.lean) relates that implementation
to the grammar. [CLI.lean](CLI.lean) calls the same `Dpkg.parse`.

| Theorem | Statement for the reader |
| --- | --- |
| `Dpkg.parse_iff` | For every byte array and list of rows, the parser returns that list exactly when the grammar derives it. This includes order, multiplicity, spelling and line numbers. |
| `Dpkg.unique_keys` | A successful list has no repeated package and architecture pair. |
| `Dpkg.ordered_lines` | First field line numbers are positive and strictly increasing. |

The build treats warnings as errors and compares the full output of
[Audit.lean](Audit.lean) with the expected axioms. The only permitted
foundations are `propext`, `Classical.choice` and `Quot.sound`. Changes to
the grammar, theorems or axiom list require review.

## Boundaries

The specification and parser share lexical definitions, including UTF-8
decoding, field parsing, character classes, version checks and whitespace.
The proofs establish equivalence to those definitions. They cannot detect
a shared error in the interpretation of the external format. The reader
uses the draft's stricter subset even when a package tool accepts a value
with a warning. In particular a package name must have at least two
characters and the upstream version must start with a digit.

The proof starts at the supplied byte array and ends at the list of rows.
File acquisition, source identity, error classification, JSON printing,
resource use, the compiler and runtime remain outside this theorem.
The reader establishes no relationship to a generated SBOM. Candidate
decoding, evidence digests, installed edges, dependencies, image layers
and other export formats are outside this stage.

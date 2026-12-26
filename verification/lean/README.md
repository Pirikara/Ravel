# Independent dpkg inventory verifier

The offline pilot checks the installed occurrences, record evidence and
installed edges of a single native Ravel JSON 0.1 document against one
status database. The [profile](../../spec/dpkg-status-inventory-v1.md)
remains a draft. The verifier is a separate development tool.

## Build and run

Use Lean 4.25.0 with `lean` and `leanc` on PATH and Python 3.11 or later.
CI checks the Linux archive digest. From the repository root, with the
same immutable file named `status` throughout, run

```sh
set -eu
out=$(mktemp -d)
bash verification/lean/build.sh "$out"
ravel scan status --manager dpkg --format ravel-json --output result.json
"$out/ravel-verify" --profile dpkg-status-inventory-v1 \
  --input status --sbom result.json --report verification.json
```

Keep `ravel-verify` beside `dpkg-reader`. To check a relocated snapshot,
pass `--source-path` with the exact original scan argument, including any
relative path segments. This is a logical name supplied independently of
the candidate. Only `--input` selects the file to read. Omit `--report`
to print JSON to stdout.

Exit 0 means `verified` for the requested profile under the pilot assumptions.
Exit 3 covers `mismatch`, `invalid_input`, `unsupported` and `inconclusive`.
Exit 2 is an invocation error and exit 1 indicates an operational failure.
Always check the exit code. Discard previous reports after any failed run.
Treat missing results as inconclusive.

The [report schema](report.schema.json) includes SHA-256 digests of the
two snapshots and executable files. The spec revision hashes the concatenated
binary SHA-256 digests of Spec.lean, Candidate.lean, the profile Markdown
and the registry in that order. Digests may be absent when a file cannot
be read. Diagnostics report the first failure with a line hint where
available (zero otherwise). Reports never reuse an earlier decision.
On failure the implicated dimension can be marked `mismatch`. The others
remain `not_checked` without a claim of partial success.

## Regression tests

```sh
python3 -B verification/lean/test_reader.py "$out/dpkg-reader"
python3 -B verification/lean/test_verify.py "$(command -v ravel)" "$out/ravel-verify"
```

Both tests accept `--snapshots DIRECTORY` to replay
[the pinned databases](../dpkg/README.md#replaying-snapshots). The verifier
test builds real documents using the supplied Ravel binary. It checks
equivalent reorderings, changed documents and error handling. Add
`--validate-schema` with the optional Python package `jsonschema` installed
to check each test report against the schema.

The standalone reader command `"$out/dpkg-reader" status` only extracts rows.

The reader prints JSON. Exit 0 means `parsed` with a `rows` array of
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

[Candidate.lean](Candidate.lean) specifies correspondence through permutations,
including multiplicity. [Checker.lean](Checker.lean) sorts by the record
location, checks unique IDs and compares each installed edge to its component.

[CheckerProof.lean](CheckerProof.lean) proves `Dpkg.check_iff` for any status
bytes, independently supplied source binding and typed candidate. Acceptance
is equivalent to the existence of an inventory derived from those bytes
that satisfies every correspondence rule. The key step uses strict line
ordering to show that sorting a permutation gives the expected sequence.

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

The trust boundary for this pilot is

```text
status bytes -----------------------> Lean parser ---+
                                                     +--> Lean comparison
SBOM bytes --> trusted JSON decoder --> typed lists -+          |
logical path and trusted SHA-256 --------------------+          v
                                                        trusted report writer
```

[The launcher](verify.py) consumes the complete UTF-8 JSON file. It rejects
duplicate keys after escape decoding, projects every component and edge
and passes the result through the Lean JSON decoder. Each package requires
exactly one five-field record of evidence. Installed edges require the same
evidence. Other edges must have known endpoints. Only the profile fields
are scored. This is not a validator of every Ravel metadata field.

The Python decoder, its projection, Lean JSON decoding, file acquisition,
identity of the supplied path, hashing, report serialization, error
classification, runtime and compiler remain trusted. The launcher limits
each input file to 128 MiB and the checker subprocess to 30 seconds.
The proof assumes these inputs and checks the relation from raw status
bytes to typed candidates. No claim covers dependency semantics, origin,
actual files, image reconstruction or other export formats.

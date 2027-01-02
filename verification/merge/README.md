# Checking merge and export preservation

Run from the repository root with Go, Python 3.11 or later and Lean 4.25.0
on `PATH`. On Linux amd64, the same setup script used in CI can install the
pinned Lean toolchain in a fresh directory.

```sh
lean_dir=$(mktemp -d)
bash verification/lean/setup-linux.sh "$lean_dir"
export PATH="$lean_dir/bin:$PATH"
```

Check the version with `lean --version`, then run the suite.

```sh
go build -o ./ravel ./cmd/ravel
bash verification/merge/check.sh "$PWD/ravel"
```

The CI check scans npm, Bun and Cargo fixtures, saves each native document
and merges those files with the CLI. It compares the result with the saved
inputs, including changed grouping and order, an opaque ID relabeling,
identical occurrences in separate scopes and empty inventories. Additional
inputs exercise containment, observations and upstream records. Another
40 pairings combine the same npm lock with explicitly listed fixtures,
including language lockfiles, archives and installed package databases.
These are preservation checks sharing an input, not independent samples
of scanner accuracy.

## Native graph contract

Each local occurrence belongs to one input and maps to one distinct output.
A named input root becomes an application with a direct link from the global
root. A document without that identity shares the global root. Component
payloads include the entire native record except the ID, including PURL,
basis and evidence. Each link keeps its directed endpoints, kind, condition
and evidence. An origin or development record is a tagged self-link on its
owner. Both nodes and links retain their multiplicities.

[Check.lean](Check.lean) checks a proposed mapping. Its equivalence theorem
covers the normalized collections for that mapping. Other theorems establish
that resolution honors each binding, output IDs are unique, and links have
input witnesses and valid output endpoints. CI audits the proofs and runs
this checker on both intact and deliberately altered projections.

[The Python adapter](native.py) reads JSON, expands roots, proposes matches
by full payload, and uses the scoped ID convention to break exact ties.
Ambiguous ties without this witness fail the check. A different valid
mapping might exist. The adapter also checks leaf coverage, aggregate states,
diagnostic references, sources, snapshots, Git and version declarations.
These tests use finalized inputs whose diagnostics need no new inference.
Go tests separately exercise downgrades during finalization.

## Interchange outputs

[The export checks](interchange.py) compare the actual native result against
separate CLI runs on the same inputs. They check package IDs, names, versions,
PURLs, directed dependencies, containment, conditional annotations and
reported conversion loss counts for these fixtures. Both formats carry
upstream evidence. The checks also cover SPDX source text for URL origins,
CycloneDX PURL basis, declared registries and scoped dependency completeness.
Observations become SPDX containment and do not create a CycloneDX dependency.
Repeated native roles
can collapse to one standard dependency.

The JSON adapter, coverage and interchange checks are ordinary executable
tests. The Lean proof starts at the projected rows. This CI suite makes no
claim about package discovery, every metadata field, image annotations,
arbitrary format conversions or the correctness of the original scans.

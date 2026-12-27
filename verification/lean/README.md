# Independent inventory verifier

The offline verifier checks the installed occurrences, record evidence and
installed edges of a single native Ravel JSON 0.1 document against one
status database. The [versioned profile](../../spec/dpkg-status-inventory-v1.md)
covers the recorded inventory only. Verification is a separate command.
Its version 2 report uses the stage `formal`. Historical pilot reports
retain their original scope and schema.

For npm, choose the [formal placement profile](../../spec/npm-lock-v2v3-inventory-v1.md)
or the [draft graph profile](../../spec/npm-lock-v2v3-graph-v1.md) for v2 and v3 locks.
The [pnpm graph draft](../../spec/pnpm-lock-v9-graph-v1.md) checks peer-specific
snapshot identities and edges in a bounded subset of lockfile format 9.0.
The [Yarn Berry graph draft](../../spec/yarn-berry-graph-v1.md) checks a
standalone revision 8 or 10 lock. It follows dependency descriptors from all
workspaces and distinguishes a patch from its base at the same version.
The [Python graph drafts](../../spec/python-lock-graphs-v1.md) check
standalone uv and Poetry lock occurrences, reference targets and condition
text. They retain alternative branches across interpreter versions.
The [draft OCI profile](../../spec/oci-layout-identity-v1.md) checks
image identity independently of package inventory. Use
[oci-tar-inventory-v1](../../spec/oci-tar-inventory-v1.md) for the same
checks plus the member names, links and byte ranges of each layer.
[oci-final-filesystem-v1](../../spec/oci-final-filesystem-v1.md) additionally
reconstructs the image tree before runtime mounts.
[oci-dpkg-status-inventory-v1](../../spec/oci-dpkg-status-inventory-v1.md)
also checks the installed packages recorded in the final main dpkg database.
[oci-lock-correlation-v1](../../spec/oci-lock-correlation-v1.md) checks
the final tree and compares observed package records with lock evidence in
dedicated npm, Python and Ruby fixtures. It reports observed packages, pin
records and matched occurrences separately. Its metadata readers and candidate
projection are trusted. General image inventory remains outside this claim.
Select any of these
profiles with the same OCI arguments. The archive and
reader retain their existing names for compatibility.

## Use the workflow artifact

For Linux amd64 the CI and release workflows retain a
`dpkg-verifier-linux-amd64` artifact for 14 days. Use the artifact for
the intended commit and Python 3.11 or later. After downloading and
unzipping it, run

```sh
tar -xzf dpkg-verifier-linux-amd64.tar.gz
(cd dpkg-verifier && cat COMMIT && shasum -a 256 -c SHA256SUMS)
./dpkg-verifier/ravel-verify --profile dpkg-status-inventory-v1 \
  --input status --sbom result.json --report verification.json
```

The archive contains the two executables, audited theorem list, profile,
schema, proof sources and build instructions. Its manifest detects changes
to the files inside the archive. Establish the origin of the archive
separately. The verifier has no automatic installation or release tag.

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

To include package relationships, use the separate
[draft graph profile](../../spec/dpkg-dependency-graph-v1.md) on the same files.

```sh
"$out/ravel-verify" --profile dpkg-dependency-graph-v1 \
  --input status --sbom result.json --report graph.json
```

`Dependency.verify_iff` combines the inventory theorem with exact, duplicate-free
edge equality. It checks all matching destinations, alternative labels, field
kinds and evidence against installed declarations. The syntax and comparison
functions are part of the specification. The checker makes no claim about
which alternative was used at runtime. Use the inventory profile alone when
relationship syntax is unsupported and only inventory verification is needed.

For a supported npm lockfile, run

```sh
ravel scan package-lock.json --format ravel-json --output result.json
"$out/ravel-verify" --profile npm-lock-v2v3-inventory-v1 \
  --input package-lock.json --sbom result.json --report verification.json
```

The npm inventory report uses stage `formal` and counts logical placements, including
separate occurrences of the same name and version. It requires a matching
input snapshot in every case. It leaves dependency edges, the root project
and installation status unchecked.

To check the [draft graph profile](../../spec/npm-lock-v2v3-graph-v1.md)
on a supported lock, run

```sh
"$out/ravel-verify" --profile npm-lock-v2v3-graph-v1 \
  --input package-lock.json --sbom result.json
```

This profile also checks the requesting and target occurrences, edge kind,
condition and evidence. It follows workspace links and checks the nearest
slot even when a more distant version would satisfy the request. An
unsatisfied request contributes no edge. A verified graph can therefore
contain unresolved requests. The profile does not check diagnostic messages.

For pnpm, scan a single lock and use the original bytes for verification.
Use a version of Ravel that emits a `pnpm-lock-file` input snapshot.

```sh
ravel scan pnpm-lock.yaml --format ravel-json > result.json
"$out/ravel-verify" --profile pnpm-lock-v9-graph-v1 \
  --input pnpm-lock.yaml --sbom result.json
```

For example, the [two-workspace fixture](../pnpm/workspace.yaml) pins
react-dom 18.2.0 twice. One occurrence uses React 18.2.0, the other 18.3.1.
Swapping the two importer targets must fail even though both package lists
are identical. The verifier checks the locked choices. It does not install
packages or decide if the peer versions meet their ranges. Local links,
nested peer suffixes and general YAML syntax are outside the draft.
To replay the fixture with pnpm 10.33.0, add `--replay` to the pnpm test
command below. It reads the pinned lock using `pnpm list --lockfile-only`.

For Python, use a directory containing only the chosen lock. For example,
to check a uv project lock (version 1), run

```sh
work=$(mktemp -d)
cp uv.lock "$work/uv.lock"
ravel scan "$work/uv.lock" --format ravel-json > "$work/result.json"
"$out/ravel-verify" --profile uv-lock-graph-v1 \
  --input "$work/uv.lock" --sbom "$work/result.json"
```

For Poetry lock version 2.1 substitute `poetry.lock` and
`poetry-lock-graph-v1`. Direct Poetry declarations from pyproject.toml
are outside this profile. In both profiles, unresolved or ambiguous
requests make the result `unsupported`. For example, a range covering
two locked releases cannot identify one of them on its own.
These checks preserve marker text without selecting an environment.

For Yarn Berry, isolate the lock before scanning. A sibling package.json
can change workspace versions or development scopes. Those facts require
additional inputs outside this profile.

```sh
work=$(mktemp -d)
cp yarn.lock "$work/yarn.lock"
ravel scan "$work/yarn.lock" --format ravel-json > "$work/result.json"
"$out/ravel-verify" --profile yarn-berry-graph-v1 \
  --input "$work/yarn.lock" --sbom "$work/result.json"
```

The [workspace example](../yarn/workspaces.lock) has two React versions
and one locked react-dom entry. Yarn 4.18.0 creates two virtual instances.
Add `--replay` to the Yarn test command below to check this with a cached
Yarn 4.18.0, with network access disabled. The test checks both peer
bindings in Yarn's output, maps each instance to its shared lock record
and compares all locked endpoints with the native document. The offline
verifier itself only checks information recorded in the lock.
The [alias fixture](../yarn/aliases.lock) was generated with Yarn 4.5.0
and the [patch fixture](../yarn/patch.lock) with Yarn 4.18.0.

Keep `ravel-verify`, `git_discovery.py`, `oci_identity.py`, `oci_correlation.py` and
`dpkg-reader` together. The [draft Git discovery profile](../../spec/git-tree-discovery-v1.md)
requires Git on PATH. From a clean repository root, put the output outside
the checkout and pin the commit before scanning.

```sh
commit=$(git rev-parse --verify HEAD)
ravel scan . --all --recursive --format ravel-json --output ../repository.json
"$out/ravel-verify" --profile git-tree-discovery-v1 --commit "$commit" \
  --input . --sbom ../repository.json
```

Check `tracked-input-routing` for coverage of the listed entrypoints. Only
`tracked-npm-placements` checks package contents, and only for supported npm
locks. Failed route checks identify the first missing or unexpected path and
manager. Untracked files and submodule contents are outside the comparison.

For an OCI layout, supply the manifest digest and exact platform separately.

```sh
"$out/ravel-verify" --profile oci-layout-identity-v1 --input layout \
  --platform linux/amd64 --manifest-digest "$MANIFEST_DIGEST" --sbom image.json
```

To check a relocated dpkg or npm snapshot,
pass `--source-path` with the exact original scan argument, including any
relative path segments. This is a logical name supplied independently of
the candidate. Only `--input` selects the file to read. For an empty dpkg inventory use a scan
that includes `inputSnapshots`. Older nonempty documents still have a
digest on each package and installed edge. Omit `--report`
to print JSON to stdout.

Exit 0 means `verified` for the requested profile under the profile assumptions.
Exit 3 covers `mismatch`, `invalid_input`, `unsupported` and `inconclusive`.
Exit 2 is an invocation error and exit 1 indicates an operational failure.
Always check the exit code. Discard previous reports after any failed run.
Treat missing results as inconclusive.

The [report schema](report.schema.json) includes SHA-256 digests of the
two snapshots and executable files. The dpkg spec revision hashes the concatenated
binary SHA-256 digests of Spec.lean, Candidate.lean, JsonLex.lean,
JsonGrammar.lean, NativeSpec.lean, the profile Markdown and the registry
in that order. The graph drafts extend the dpkg or npm inventory hash input with
OccurrenceGraph.lean and OccurrenceGraphProof.lean, in that order, before
any profile-specific additions. The dpkg graph then appends
DependencySpec.lean, Dependency.lean, DependencyProof.lean and the graph
profile Markdown. For npm the order is JsonLex.lean, JsonGrammar.lean,
NativeSpec.lean, Candidate.lean, NpmSpec.lean, the npm profile Markdown
and the registry. After the two shared files the JavaScript and Python graphs
append Npm.lean, LockGraph.lean and LockGraphProof.lean. The npm graph
then appends NpmGraphSpec.lean, NpmGraph.lean and NpmGraphProof.lean.
The pnpm graph instead appends PnpmLock.lean, PnpmGraphSpec.lean,
PnpmGraph.lean and PnpmGraphProof.lean. The Yarn graph appends YarnLock.lean,
YarnGraphSpec.lean, YarnGraph.lean and YarnGraphProof.lean. The Python profiles
append PythonLock.lean, PythonGraphSpec.lean, PythonGraph.lean and
PythonGraphProof.lean. Each finishes with its graph profile Markdown.
Both Python profiles share a contract and revision.
Git discovery extends the npm hash input with git_discovery.py
and the Git discovery profile Markdown. For OCI the order is JsonLex.lean, JsonGrammar.lean,
NativeSpec.lean, OciSpec.lean, the OCI identity profile Markdown and the registry. The tar revision
extends that hash input with TarSpec.lean and the tar profile Markdown.
The filesystem revision appends FsSpec.lean, Fs.lean and the filesystem
profile Markdown to the tar hash input. The OCI dpkg revision further appends
the binary dpkg revision and the binary SHA-256 digests of ImageDpkgSpec.lean
and the OCI dpkg profile Markdown. The correlation revision extends the
filesystem hash input with CorrelationSpec.lean, Correlation.lean and the
correlation profile Markdown. Its report also identifies the adapter by digest.
Digests may be absent when a file cannot
be read. Diagnostics report the first failure with a line hint where
available (zero otherwise). Reports never reuse an earlier decision.
On failure the implicated dimension can be marked `mismatch`. The others
remain `not_checked` without a claim of partial success.

## Regression tests

```sh
python3 -B verification/lean/test_reader.py "$out/dpkg-reader"
python3 -B verification/lean/test_native.py "$(command -v ravel)" "$out/dpkg-reader"
python3 -B verification/lean/test_verify.py "$(command -v ravel)" "$out/ravel-verify"
python3 -B verification/npm/test_graph.py "$(command -v ravel)" "$out/ravel-verify"
python3 -B verification/pnpm/test_graph.py "$(command -v ravel)" "$out/ravel-verify"
python3 -B verification/python/test_graph.py "$(command -v ravel)" "$out/ravel-verify"
python3 -B verification/yarn/test_graph.py "$(command -v ravel)" "$out/ravel-verify"
python3 -B verification/npm/test_inventory.py "$(command -v ravel)" "$out/ravel-verify" --mutations
python3 -B verification/oci/test_identity.py "$(command -v ravel)" "$out/ravel-verify"
```

The reader and verifier tests accept `--snapshots DIRECTORY` to replay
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

## OCI identity proof

[OciSpec.lean](OciSpec.lean) relates the original JSON documents and
independently measured bytes. [OciProof.lean](OciProof.lean) proves
`selected_iff` for exactly one matching descriptor, `manifest_iff` and
`config_iff` for ordered descriptors and DiffIDs, and `subject_iff` for
the native snapshot sequence. `verify_iff` combines the four results.
The launcher measures every layer, including repeated blobs, with a
separate stored and expanded byte budget. A valid result cannot establish
which files survive the layers or which packages belong in the SBOM.

## OCI tar inventory proof

[TarSpec.lean](TarSpec.lean) specifies the physical record boundaries,
local PAX overrides, logical members and zero tail. [TarProof.lean](TarProof.lean)
proves equivalence of the bounded scanner to contiguous coverage, as well as
member bounds, order and uniqueness. Header and PAX field interpretation
is shared. Manual replay compares all rows to the Go archive reader.
The profile reports the input inventory even when the SBOM has no packages.
It makes no claim about the filesystem after applying the layers.

## OCI final filesystem proof

[FsProof.lean](FsProof.lean) proves that folding accepted layer plans from
base to top enumerates exactly the paths and nodes visible when querying
[the specification](FsSpec.lean) from top to base. It also checks hard link
binding and successful symlink walks. The plan builder and individual path
steps are shared definitions. The launcher hashes the referenced byte spans.
Manual replay compares the result against independently flattened images.
The SBOM supplies image identity only. Package collection is outside this proof.

## OCI dpkg inventory proof

[ImageDpkgProof.lean](ImageDpkgProof.lean) connects the measured image and
the final regular file at `/var/lib/dpkg/status` to the existing dpkg checker.
A second tree walk binds the selected payload to a visible file. Lean checks
its exact header and size against the tar inventory and reads that span.
It parses the original SBOM, selecting dpkg IDs and evidence before checking
the installed occurrences and their root edges. Other collectors remain
outside the claim. The launcher supplies the payload digest and rejects
split or mixed databases. Missing and removed databases are unsupported.

## Shared dependency graph proof

[OccurrenceGraph.lean](OccurrenceGraph.lean) compares directed edges by
source occurrence, target occurrence, kind, condition and evidence. Two
declarations may justify the same edge. The document must contain that edge
once. A different condition or evidence makes a separate edge.

| Profile | Endpoint | Evidence | Resolution of one request |
| --- | --- | --- | --- |
| dpkg | Installed component ID | Status file identity, collector, method and line | All eligible alternatives and providers |
| npm | Lock record pointer | Declaring pointer after path, digest and method validation | At most one target after the nearest slot and peer checks |
| pnpm | Full snapshot pointer or root | Importer version pointer or snapshots section, with lock identity | Match the name, version and ordered peer suffixes |
| Yarn Berry | Complete lock key or root | First field line for components, dependency pointer for edges | Follow each reachable descriptor, including workspace-bound patches |
| uv | Package index or root | Package or dependency pointer with lock identity | Match explicit version and source kind and value, retain extra and group conditions |
| Poetry | Package index | Package or dependency pointer with lock identity | Resolve numeric alternatives separately and preserve conditions |

Each profile defines a declarative `Entails` relation and proves that its
resolver enumerates exactly those edges. [OccurrenceGraphProof.lean](OccurrenceGraphProof.lean)
lifts that proof to all requests. Its `check_iff` theorem establishes
soundness, completeness and duplicate rejection. The result is invariant
under document reordering and repeated justifications. The `map_check`
theorem requires an injective transformation on both edge lists. Collapsing
occurrences to package names and versions generally fails this requirement.

A new profile must also prove how its document decoder preserves endpoints
and evidence. See `Dependency.observed_iff` and
[`LockGraph.edge_iff`](LockGraphProof.lean). The latter covers npm, pnpm,
Yarn Berry, uv and Poetry. The shared proof alone establishes no package manager's resolution rules.

## npm placement proof

[NpmSpec.lean](NpmSpec.lean) defines the path grammar, population and
evidence relation. [NpmProof.lean](NpmProof.lean) connects these to
[Npm.lean](Npm.lean). Both JSON inputs pass through the same proved
byte parser. The [npm replay](../npm/observe.cjs) checks fixed expectations
with Arborist and npm-package-arg independently of the scanner and verifier.

- `leaf_iff` covers all ordinary and scoped ancestor steps.
- `inventory_iff` accounts for every non-root entry and checks the root.
- `component_iff` connects each component to its ID, name, version and
  single record pointer with the expected path and digest.
- `sort_iff` proves that comparing sorted triples is equivalent to
  permutation, preserving multiplicities regardless of output order.
- `verify_iff` combines the results and establishes the placement count.
  It assumes the configured lexical rules and JSON Pointer encoding.
  It does not prove external format conformance or error classification.

## dpkg inventory proof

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

[JsonGrammar.lean](JsonGrammar.lean) defines a grammar over byte offsets
and a stack of pending array items and object members. A derivation must end
with one value, an empty stack and only whitespace left. Closing an object
requires distinct decoded keys at every depth, including unscored metadata.
The grammar preserves numeric spellings and distinguishes true, false and
null. The npm graph profile accepts only the boolean true for a link.

[JsonProof.lean](JsonProof.lean) proves that the parser accepts exactly
these derivations. This includes maximal lexical runs, escape processing
against the shared escape definitions, key reuse, distinct keys and all
structural transitions. [NativeSpec.lean](NativeSpec.lean) specifies the
field mapping and element-by-element correspondence of both arrays.
[ProjectionProof.lean](ProjectionProof.lean) proves `Native.project_iff`
and the combined result `Native.verify_iff`. For any two byte sequences and
a supplied path and digest, the pure verifier succeeds if and only if the
document has a derivation and projection corresponding to the input
inventory. Both directions cover arbitrary documents under this contract.

The build treats warnings as errors and compares the full output of
[Audit.lean](Audit.lean) with the expected axioms. The only permitted
foundations are `propext`, `Classical.choice` and `Quot.sound`. Changes to
the grammar, theorems or axiom list require review.

## Boundaries

The specification and parser share lexical definitions, including UTF-8
decoding, field parsing, character classes, version checks and whitespace.
The proofs establish equivalence to those definitions. They cannot detect
a shared error in the interpretation of the external format. The reader
uses the profile's stricter subset even when a package tool accepts a value
with a warning. In particular a package name must have at least two
characters and the upstream version must start with a digit. Unsupported spellings
produce an explicit unsupported result. The document snapshot binds empty
inventories to the status bytes. It does not prove who generated the SBOM.

[JsonLex.lean](JsonLex.lean) defines the lexical rules, including escape
values, surrogate pairing, UTF-8 decoding, keywords and number syntax.
These definitions are part of the specification. A proof relative to
these rules cannot establish that the rules themselves interpret every
external JSON requirement correctly.

```text
status bytes -----> Lean status parser ------------------+
                                                         +--> comparison
SBOM bytes -------> Lean JSON parser --> field projection |
logical path and trusted SHA-256 ------------------------+
```

[The launcher](verify.py) copies and hashes immutable snapshots. It sends
the complete bytes to the reader. Python only decodes the small reply from
the reader. The file acquisition, supplied path, hashing, invocation,
error classification, report serialization, runtime and compiler remain
trusted. Each file has a 128 MiB limit and the reader has a 30 second
timeout. These operational bounds are separate from the pure theorem.
A missing result establishes no claim. The inventory-only theorem excludes dependency
semantics, origin, actual files, image reconstruction or other formats.

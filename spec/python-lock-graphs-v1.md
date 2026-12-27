# Python lock graphs v1

The draft profiles `uv-lock-graph-v1` and `poetry-lock-graph-v1` compare
one standalone project lock with one native Ravel JSON 0.1 document. They
answer which records and unconditional or conditional references are written
in the lock. A verified result says nothing about the active interpreter,
an installed environment, or the set selected for a particular machine.

## Reading the lock

The Lean reader consumes UTF-8 with LF or CRLF, comments, ASCII bare keys,
single-line quoted strings (including escaped double quotes and backslashes
in basic strings), unsigned decimal integers, booleans, arrays and inline
tables. Arrays may span lines and end in a comma. Nesting is limited to 12.
The reader recognizes a sequence of package array tables and selected
subtables. Unknown package fields, repeated keys, ambiguous selectors and
expressions outside the supported language are out of scope. This is a
projection of well-formed locks, not a general TOML or package manager
validator. Non-graph metadata such as artifact lists is not validated for
semantic consistency.

Each package has a name and nonempty version. Its zero-based index gives
the occurrence pointer `/package/i`. Names compare case-insensitively for
binding, with runs of dot, underscore and hyphen folded to one hyphen.
The original spelling and version must survive in the document. The set
of candidates for every request must contain exactly one occurrence.
Any missing or ambiguous target makes the entire graph unsupported,
even if omitting that edge would match the submitted document.

### uv

Project locks with integer version 1 have at least one package and at
most one application (editable or virtual source equal to a single dot).
The root links to that application with a project edge citing its record.
Other sources are registry, URL, Git, directory and path. An explicit
dependency version or source restricts candidates by literal equality.
A source comparison includes both its kind and value.

Read dependencies, optional dependencies and development or dependency
groups. Edges from the application are direct. Other package edges are
depends_on. Their evidence pointer is `/packages/dependencies/<name>`.
The ordered condition contains global resolution markers, owner marker
and resolution markers, dependency marker, target marker and resolution
markers, then any `extra=<key>` or `group=<key>`. Global and per-record
lists join with ` || ` inside `resolution=(...)` and
`resolution-package=(...)`. The project edge carries only the application's
condition. Script locks and manifest requirements are outside this scope.

### Poetry

Lock version 2.1 uses numeric dotted releases. A dependency may be a
string, an inline table with a version, or a list of these alternatives.
Each alternative is a separate request. Accept a wildcard or a comma
conjunction of numeric comparisons with =, ==, !=, <, <=, > or >=.
A bare release means equality. A caret followed by one to three release
segments requires at least that release, fixing the prefix through the
first nonzero segment (all supplied segments for an all-zero bound). Compare release segments numerically,
padding the shorter sequence with zeros. Other constraints are unsupported.

Only package-to-package depends_on edges are in scope. Poetry direct
dependencies require the manifest. Evidence uses
`/package/dependencies/<name>`. The condition combines the owner,
dependency and target conditions, dropping repeated whole parts in order.
A package condition contains optional, group names joined by a vertical
bar after `group=` when main is absent, and markers. Group-specific
markers form a parenthesized disjunction of `(group=<key> && (<marker>))`
in ascending key order. A dependency condition contains optional and
its marker. Both profiles join nonempty condition parts with ` && `.
Marker text is opaque. Requested extras do not activate another graph.

## Acceptance and limits

The input snapshot must bind the path and SHA-256 even for an empty
inventory. The manager, snapshot kind and collector are respectively
`uv`, `uv-lock-file`, `uv-lock` or `poetry`, `poetry-lock-file`,
`poetry-lock`. Require exactly one occurrence per input row, unique
component IDs, exact kinds and a single lockfile-analysis evidence record
per occurrence and edge with matching input, pointer and line zero.
Compare edges by resolved endpoint pointers, kind, condition and evidence.
Repeated identical requests justify a single fact. Missing, extra and
duplicate facts fail. Documents with companion sources or a root field
are unsupported. Origins, PURLs, hashes of distributions, runtime
requirements, diagnostics and project metadata are outside the claims.

`PythonGraph.verify_iff` relates the two byte inputs and supplied source
identity to this check. Its contract uses the bounded decoder and model
as definitions. The proof establishes unique reference binding and exact
projection relative to them. It does not establish conformance of these
definitions to every uv, Poetry or TOML implementation. The shared
launcher trusts file I/O, digest computation and reader execution.

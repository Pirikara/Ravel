# dpkg-dependency-graph-v1

Draft. For one status file and one native JSON 0.1 SBOM, require the entire
[installed inventory](dpkg-status-inventory-v1.md) and exactly the following
package edges. The original inventory profile retains its narrower scope.

## Input and population

Use each installed stanza once, at its verified first line. IDs name the
corresponding occurrences and have no ordering or spelling requirements.
Stop at the next blank line. Field names are case insensitive. Unfold
continuations of Depends, Pre-Depends and Provides with one space and keep
the header line. Trim horizontal whitespace around each field, continuation
and comma-separated group. Other statuses contribute neither offers nor
requests.

- Each occurrence offers its own name and version. Provides adds names
  with an optional exact version, independent of the provider's own version.
  A bare provision cannot satisfy a versioned request.
- Depends and Pre-Depends contain comma-separated groups of alternatives
  separated by pipes. Each alternative names a package and optionally
  specifies an architecture and a parenthesized version comparison.
  Use the inventory name and version grammar. Compare epoch, upstream and
  revision in order, with an omitted epoch or revision equivalent to zero.
  Compare digit runs numerically and other runs with tilde before the end
  of a segment, then letters, then punctuation. Support all five current
  Debian comparison operators.
- An unqualified request accepts the same architecture or a Multi-Arch
  foreign provider. An explicit architecture requests that architecture
  alone. With :any only Multi-Arch allowed can match. If differing
  architectures involve Architecture all, retain a possible match unless
  a previous rule settles it. Apply version constraints before counting
  possible matches. Assume no native architecture from the host.
- Unsupported relationship syntax in installed records, including :native,
  :all, qualified or non-equality provisions, unknown or continued Multi-Arch
  and empty alternatives, prevents a verified verdict. Multi-Arch may be
  absent, no, same, foreign or allowed.

## Graph equality

For each group emit one fact per distinct matching destination. An empty
candidate set contributes no edge. Mark the group conditional if more than
one destination matches or any matching offer is only possible. The condition
is then the literal `alternative=` followed by the trimmed, unfolded group.
Otherwise it is empty. Use `depends_on` or `pre_depends_on`, with the
owner's input evidence at the declaring field header. Collapse identical
facts across groups. Require every non-membership edge exactly once, in any
order, including its kind, endpoints, condition and evidence.

This describes potential relationships in a snapshot. It does not certify
which alternative was used, installation order, database consistency,
diagnostic messages, soft dependencies or package manager resolution.
The Lean equivalence proof composes the inventory theorem with candidate
selection and graph equality. Field extraction, relation syntax, version
ordering and architecture policy are shared definitions in this draft.
Their agreement with external semantics needs independent tests. The
reference implementation enumerates offers and compares sets directly.
Use small snapshots. Resource exhaustion is inconclusive.

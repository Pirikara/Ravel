# dpkg-status-inventory-v1

**Draft for semantic review.** The subject is one native Ravel JSON 0.1
document from one static dpkg status file. The claim covers what the database
records at that snapshot. It says nothing about files on disk, dependencies,
origins, source packages, PURLs, licenses or exported documents.

## Input

Use the field model from [Debian Policy 4.7.4.1, chapter 5](https://www.debian.org/doc/debian-policy/ch-controlfields.html)
and the state vocabulary from [dpkg 1.22.22](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html).
This profile deliberately defines a subset.

- Read the entire byte string. Accept UTF-8 without a BOM or NUL. LF and
  CRLF are line endings, including a final line without a terminator. CRLF
  is a compatibility extension. Reject isolated CR. Count physical lines
  from one. Hash the original bytes including all separators.
- Empty lines and lines containing only ASCII spaces or tabs separate stanzas.
  Ignore runs of separators. Require at least one stanza. EOF closes the last
  stanza. A nonblank indented line continues its preceding field in that stanza.
  An orphan continuation is invalid.
- A field starts with a nonempty printable ASCII name excluding space and
  colon, followed immediately by a colon. Names cannot start with `#` or
  `-`. Fold only ASCII case in names. Reject repeated names within a stanza.
  Strip surrounding ASCII spaces and tabs from simple values. Package,
  Version, Architecture and Status are single-line fields. Consume other
  fields with their continuations without interpreting their contents.
- Require one Status per stanza. Split it on runs of ASCII spaces or tabs.
  Require exactly one word from each column, in order, case sensitive.

| Selection | Error flag | State |
| --- | --- | --- |
| unknown, install, hold, deinstall, purge | ok, reinstreq | not-installed, config-files, half-installed, unpacked, half-configured, triggers-awaited, triggers-pending, installed |

Unknown words and missing or extra words are invalid. A record in
`triggers-awaited` or `triggers-pending` requires a nonempty first-line value
in the corresponding `Triggers-Awaited` or `Triggers-Pending` field. The profile
does not resolve trigger names or check other package database invariants.

Only the last word selects
membership. An installed record flagged `reinstreq` stays in the inventory.
The scanner should diagnose its health separately. Health is outside the claims.

- Each installed record requires Package, Architecture and Version. For this
  draft use full ASCII matches `[a-z0-9][a-z0-9+.-]+` for Package and
  `[a-z0-9][a-z0-9-]*` for Architecture, including `all`. Preserve spelling.
  For versions follow the dpkg 1.22.22 binary version grammar. The optional
  decimal epoch before the first colon ranges from 0 through 2147483647,
  including spellings with leading zeros. The upstream part must start with
  a digit. It can contain ASCII letters, digits, dots, plus signs, tildes
  and, after an explicit epoch, colons. This last rule follows deb-version(7)
  where the Policy character list differs. Split the optional nonempty revision
  at the last hyphen. An empty upstream part
  (`-1` or `1:-1`) is invalid. Earlier hyphens belong to the upstream part. The revision
  allows ASCII letters, digits, dots, plus signs and tildes. No whitespace.
  Spellings such as `v1` and `1_2` which dpkg reads with a warning are
  `unsupported` in this profile. The same applies to other unsupported
  upstream and revision characters. A missing version, whitespace,
  a nondecimal or overflowing epoch, and an empty revision are invalid.
  Compare version text exactly, including epoch and revision. No ordering or
  default epoch substitution is involved.
- Reject duplicate installed (Package, Architecture) keys even across versions.
  Non-installed records produce no occurrence. Their identity fields may be
  absent. In particular a database containing only removed records can have
  an empty inventory. An empty input cannot establish an empty inventory.
- Initial limits are 128 MiB of source, 200,000 stanzas and a physical line
  shorter than 2 MiB including its terminator. Exceeding a limit gives
  `inconclusive`, never a verified prefix. Other database layouts, status.d
  fragments, combined documents and OCI images are outside this profile.

## Native document grammar

Consume one complete UTF-8 JSON value without a byte order mark. Allow
space, tab, CR and LF between tokens. Decode escapes before comparing keys
by Unicode scalar sequence. Require valid surrogate pairs and reject lone
surrogates, unescaped controls and repeated keys in every object, including
objects outside the projection. A number has an optional minus, a zero or
a nonzero decimal digit followed by digits, an optional fraction and an
optional signed exponent. A decimal point or exponent marker requires digits.
Preserve number spelling until field interpretation.

Require string fields `schemaVersion` equal to `0.1`, `coverage.manager`
equal to `dpkg` and `source`. Read the complete `components` and `edges`
arrays. A component has string fields `id`, `kind`, `context`, `name`,
`version` and `platform` plus a singleton `evidence` array. An edge has
string fields `from`, `to` and nonempty `kind`. An omitted `condition`
means the empty string. If present it must be a string. An installed edge
has an evidence object. Each required evidence object has exactly four
strings (`collector`, `method`, `inputPath`, `inputDigest`) and a positive
integer `line` in decimal without fraction or exponent. Other fields must
parse but make no claims under this profile.

## Correspondence

Derive a row for every selected stanza with the exact name, version,
architecture and stanza's first field line. Include the independently supplied
source path and SHA-256 in every row. Compare against **all** candidate
components, irrespective of their claimed collector. Require a bijection.
Ordering and identifier spelling have no significance.

For a single status scan Ravel records exactly one `inputSnapshots` entry
at the top level of the native document. Its only fields are `kind` set to
`dpkg-status-file`, `path` set to the supplied logical source, and `digest`
set to `sha256:` followed by the lowercase hex digest of the original bytes.
If present it must match even for a nonempty inventory. Merged documents
can retain multiple entries but are outside the single-file contract.
A nonempty legacy inventory can
use the required evidence on every occurrence instead. An empty inventory has
no such evidence and requires the document digest. A missing or incorrect
binding fails the comparison. This binds the checked snapshots without
authenticating the creator of either file.

1. Require the supplied source path, a single dpkg scan and unique nonempty
   component IDs distinct from `root`. Reject duplicate JSON keys at every
   level after escape decoding. A missing array differs from an empty array.
2. For each row require one package with matching name, version, platform and
   `status=installed` context. Its evidence must identify the exact source path,
   `sha256:` plus lowercase hex digest, and the first field line of that row.
   Require collector `dpkg-status` and method `installed-database`.
3. Require exactly one unconditional `installed` edge from `root` to each ID,
   with the same record evidence. No other installed edge or root edge is
   allowed. Non-membership edges between packages cannot satisfy this claim.
4. A false extra, a missing row, a duplicate, or an evidence or endpoint swap
   is a mismatch even when the coordinate set is unchanged. An unreadable
   candidate cannot establish absence. The candidate must never select its
   own input snapshot or determine the supported subset.

## Examples for review

Two installed records for liba 1.0 on amd64 and arm64 require two components
and two installed edges. Changing the second record to config-files removes its
row. Reordering distinct stanzas preserves membership but changes evidence.
A record in a stripped image without Status may support a separate metadata
observation. It cannot prove installed membership under this contract.

# npm-lock-v2v3-inventory-v1

**Draft for semantic review.** This is a test oracle for one immutable
`package-lock.json` and one native Ravel JSON 0.1 result. It has no Lean
proof or verification report. It counts placements recorded by the lock.
It makes no claim about installed files, graph resolution, roots, metadata
from other manifests, registries, PURLs, or exported formats.

## Population

Use the [npm packages map](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#packages).
Require integer lockfileVersion 2 or 3 and an object at the empty key. The
empty key is the application. Exclude it from the inventory. The legacy
dependencies tree in v2 is a compatibility view and contributes no rows.

Every other key contributes one occurrence. Parse one or more consecutive
`node_modules/<name>` steps, separated by slashes. A name may be scoped
as `@scope/name`. Use the last step verbatim. Match each part against
`[a-z0-9][a-z0-9._~-]*` in ASCII. An explicit name must agree. The version
must be three decimal fields without leading zeros. An optional resolved
value must have the form of an HTTPS tarball URL ending in `.tgz`.
The profile does not validate the resource behind that address.

One unsupported entry excludes the entire case. This includes workspaces,
link records, bundled or patched records, aliases, Git and local resolutions,
other placements, version spellings and other lockfile generations.
For dependency selectors in the packages map, a colon, slash or leading
`git@` puts the whole lock outside the subset. Version ranges in these
declarations are never resolved or used to infer a package version.
Missing required structures, non-object records and missing versions are
invalid. Require complete UTF-8 JSON with unique decoded keys throughout
both files. Reject unpaired surrogates, non-finite numbers and a BOM.

## Evidence

Require source and manager to match and exactly one `npm-lock-file` input
snapshot with the supplied logical path and SHA-256 of all lock bytes,
even for an empty inventory. Each occurrence has one package component
with a distinct nonempty ID other than `root` and one npm-lock evidence
record. Require the same logical path and digest, method `lockfile-analysis`,
line zero and the JSON Pointer to the exact packages key. Escape tilde
before slash. Keep repeated names and versions at separate placements.
Every component must be accounted for, regardless of order.

## Reproduce

Run `python3 -B verification/npm/test_inventory.py /path/to/ravel`.
The test only scans isolated lockfiles. It uses Python JSON decoding and
SHA-256, ordinary filesystem reads, and the subprocess exit code. Input
sizes are bounded by the test fixtures. Failures to execute or decode
fail the test. No result is interpreted as a formal verification.

The v2 fixture was converted offline by npm 12.0.2 in a clean directory
containing the package and lock from `testdata/fixtures/npm-generated-12`.
To regenerate it, copy both files into an empty directory and run
`npm install --offline --ignore-scripts --package-lock-only --no-audit --no-fund --lockfile-version=2`.
The suite also uses the original v3 lock and synthetic nested placements.

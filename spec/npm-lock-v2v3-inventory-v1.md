# npm-lock-v2v3-inventory-v1

**Draft for semantic review.** The [offline verifier](../verification/lean/README.md)
checks one immutable `package-lock.json` and one native Ravel JSON 0.1
result. It counts placements recorded by the lock.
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

## Verification boundary

`Npm.verify_iff` characterizes acceptance and the reported number of
placements for arbitrary lock and document bytes under this contract.
The result depends on the shared JSON grammar, lexical rules, pointer
escaping and the independently supplied path and digest. The proof does
not establish that these rules capture every convention in npm. Rejection
diagnostics are tested separately. The launcher handles hashing and I/O.
Each file is limited to 128 MiB and the reader timeout is 30 seconds.

A report with stage `draft` and status `verified` covers only the two
registered claims. An unsupported lock, missing data or an execution
failure cannot establish those claims.

## Reproduce

Run `python3 -B verification/npm/test_inventory.py /path/to/ravel /path/to/ravel-verify`.
The independent test oracle uses Python JSON decoding and SHA-256. It
compares isolated lockfile scans and altered documents with the compiled
verifier. Omit the second argument to run the Python baseline alone.

Add `--mutations` with Go installed to rebuild the collector with six
isolated edits. These cover a lost nested placement, root inclusion, scope
loss, version changes, reused evidence and missing empty-inventory binding.
Each edit must produce an incorrect document that both checks reject.
A build or scan failure fails the experiment.

The v2 fixture was converted offline by npm 12.0.2 in a clean directory
containing the package and lock from `testdata/fixtures/npm-generated-12`.
To regenerate it, copy both files into an empty directory and run
`npm install --offline --ignore-scripts --package-lock-only --no-audit --no-fund --lockfile-version=2`.
The suite also uses the original v3 lock and synthetic nested placements.

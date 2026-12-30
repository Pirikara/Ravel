# npm resolution and installed dependencies

A lock can include a dependency that npm intentionally leaves off disk.
The [install check](../../scripts/check_npm_install.py) follows one controlled
project from a fresh resolution through clean installs to Ravel's OCI scan.
The [project comparison](npm-graphs.md) separately exercises existing locks.

## Reproduce

Use Go, Python 3.11+, Node 24.18.0 and curl. Run from the repository root.
The replay script fetches the pinned npm archive and verifies its digest.
The install check serves generated packages on an ephemeral IPv4 loopback
port. Each archive contains only a package manifest. npm uses a temporary
home and cache with lifecycle scripts, auditing and update checks disabled.

```sh
set -eu
work=$(mktemp -d)
work=$(cd "$work" && pwd -P)
go build -o "$work/ravel" ./cmd/ravel
bash verification/npm/replay.sh "$work/npm-replay"
python3 scripts/check_npm_install.py "$work/ravel" --npm-root "$work/npm-replay/package"
```

The same check runs in [manual CI](../../.github/workflows/ci.yml) with
`quality_evaluation`. Regular PRs run [offline controls](../../scripts/test_check_npm_install.py).
A setup error, command failure or disagreement fails the check. For local
investigation, retain measurements under the ignored `comparison/` directory.

## What the check distinguishes

1. **Fresh selection.** npm 12.0.2 resolves a manifest without a lock using
   the hoisted strategy. Repeat from scratch for lock versions 2 and 3.
   Compare Arborist 10.0.2's virtual tree with the fixture expectations.
   Scan only the generated lock and root manifest with Ravel. Compare every
   placement, request, condition and its source with the [graph checks](npm-graphs.md).
2. **Physical installation.** Close the registry. Run `npm ci --offline`
   in fresh directories with the same lock and cache, retaining all groups,
   omitting dev, optional or peer dependencies separately, and omitting all
   three together. Check that npm leaves the input files unchanged.
   For the fresh install and every clean install, move both lock indexes out
   of the project before [loading the actual tree](observe.cjs). Check the
   paths and contents of installed manifests independently. Verify the
   remaining requests and which targets are now missing.
3. **Image inventory.** Package only those installed manifests under
   `/app/node_modules` in a single OCI layer. Ravel must report one installed
   occurrence per path. Compare directed package dependencies with npm's
   actual tree and check conditions, evidence paths, digests and pointers.
   Root membership in the image means installed. Root project requests
   belong to the lock comparison. The two edge totals have different units.

## Cases and limits

- The root requests `shared` 2.x. Two children request `^1.0.0`, with two
  compatible versions available. Each needs its own copy of the highest
  compatible version. These [direct caret requests](../../docs/reference/output.md#installed-npm-ranges-in-oci-images)
  must produce ordinary dependencies on the correct private copies. Moving
  a dependency to the other copy or retaining a redundant condition must
  fail even if the package name, version and all totals stay the same.
- A hoisted package is needed by production and development requesters.
  The caret, exact and wildcard requests must link to the shared placement with
  ordinary dependencies. Omitting the development tool must preserve that
  package. A plugin requests one optional package and one peer. When npm omits either,
  the scanner must retain the unresolved conditional diagnostic.
- The expected projection of the lock onto installed paths is specific
  to these independent omissions. The fixture does not cover arbitrary
  pruning, workspaces, platform selection, real registry contents, runtime
  module loading or lifecycle scripts. The OCI layout is a metadata snapshot.
  The check makes no claim about files outside the projected manifests.

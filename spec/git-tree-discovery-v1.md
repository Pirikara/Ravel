# Git tree discovery v1 (draft)

Check native Ravel JSON 0.1 from a clean repository root scanned as
`ravel scan . --all --recursive` with default exclusions. Store the document
outside the checkout. Supply the repository and an independent full lowercase
commit ID to the verifier. It reads local Git objects without checkout, object
replacement, network fetch or scanning the host filesystem. The input SHA-256
is over the raw commit body. The commit pins the root tree and all descendants.
Object IDs use the repository's Git format. The report names both IDs.

## Population

Walk every tree occurrence, including repeated trees under distinct parents.
Count directory entries, regular and executable files, links and gitlinks.
Use exact case and UTF-8 names. Untracked files, submodule contents and
symlink targets are outside the population. A symlink at a candidate path is
unsupported. A dirty scan is unsupported. A later checkout cannot change the
pinned tree. Hidden directories are included except for named exclusions.

Exclude .git, .hg, .svn, node_modules, .pnpm-store, .yarn, .gradle, target,
build, dist, Pods, .venv, venv, __pycache__, .cache, testdata, fixtures, tmp,
vendor, obj and blobs beside oci-layout. Two parent inputs below are exceptions.
The include-test-vendor option and optional binary and archive scans are outside
this contract.

Select these routes independently in each remaining directory.

| Manager | Entrypoints in priority order |
| --- | --- |
| npm | npm-shrinkwrap.json then package-lock.json |
| Go | vendor/modules.txt then go.mod |
| Maven | dependency-tree.json then pom.xml |
| Helm | Chart.lock then Chart.yaml |
| NuGet | packages.lock.json then project.assets.json then obj/project.assets.json. Otherwise packages.config and all csproj, vbproj and fsproj files (case-insensitive extensions) |

If npm, Yarn, pnpm or Bun compete, require package.json to select one via
packageManager. Verify the recorded exclusions of the other managers.
Deno is independent. Check the following conventional inputs separately.

- bun.lock, deno.lock, pnpm-lock.yaml, yarn.lock, Package.resolved, Cargo.lock,
  composer.lock, poetry.lock, Pipfile.lock, pdm.lock and pubspec.lock
- conan.lock, mix.lock, rebar.lock, shard.lock, renv.lock, pixi.lock,
  Podfile.lock, gradle.lockfile and buildscript-gradle.lockfile
- Gemfile.lock and named Gemfile locks with an ASCII alphanumeric, underscore,
  dash or dot suffix without leading or trailing dots. uv.lock and script
  locks ending in .py.lock or .pyw.lock outside the Gemfile namespace
- requirements*.txt and *-requirements.txt. Check the lexically first path
  as primary and the other entrypoints as additional sources.

## Claims and assumptions

Compare the multiset of manager and primary source paths with coverage inputs,
or with the single document scope. Count only listed entrypoint names, including
unexpected routes for excluded and lower-priority paths. An unlisted legacy
Gradle lock can coexist with a unified lock. Read all selected blobs from Git and
validate their object IDs. Require at least one route. Unavailable objects
and resource limits are inconclusive. Limits are 500,000 entries, depth 128,
128 MiB of Git objects, 128 MiB of cumulative path bytes and 4,096 route
candidates including companions and selecting manifests. Git calls and the
sequence of child checks share a 120 second budget checked before each call.

For each selected npm input check its unique native snapshot and its package
components against the tracked bytes using the npm v2/v3 checker. Preserve
occurrence multiplicity, path, evidence, digest and globally distinct IDs.
Exclude merged application roots. Empty locks still require a snapshot.
An unsupported child prevents success. Only report Git npm placement
verification if at least one such lock was checked.

The Python tree reader, selection rules, candidate projection and local Git
object access are trusted. The npm checker proves its own contract on the
projected child documents. The discovery claim checks routing, including
empty scopes. It does not establish content correctness for other collectors,
completeness of unlisted formats, merge semantics, graph resolution, origins,
PURLs or the historical execution of a scan. No general repository inventory
claim follows from this draft.

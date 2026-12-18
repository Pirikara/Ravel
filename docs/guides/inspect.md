# Inspect and compare SBOMs

## Explain a package and view its graph

```sh
ravel scan path/to/project --format ravel-json --output project.ravel.json
ravel explain 'package-name' --input project.ravel.json
ravel graph --input project.ravel.json --format html --output project.graph.html
ravel graph --input project.ravel.json --format dot --focus package-name --depth 2 --output focused.dot
```

`explain` accepts a package name, PURL, or component ID. If multiple occurrences share a name, use the component ID.

`graph` reads the same Ravel JSON and produces a self-contained HTML graph, Graphviz DOT, or text. Its arrows run from the depender to its dependency; conditional relationships are dashed and retain their conditions and edge kinds. The HTML lists package identities and recorded origins, marks unlinked components, and shows graph coverage. It works offline and does not resolve additional dependencies. Use `--focus` with a unique name, PURL, component ID, or `root`; `--direction dependents` follows incoming relationships, and `--depth N` limits hops (`0` shows only the focus). A full graph is limited to 1,000 nodes and 5,000 edges; HTML is limited to 300 nodes and 1,500 edges. Use a focused graph or DOT for larger scans.

## Review a pull request

```sh
ravel diff https://github.com/OWNER/PROJECT/pull/123
ravel diff --pr 123
ravel diff main...HEAD --format json > changes.json
```

A GitHub.com pull request URL works outside a checkout. Inside a checkout, `--pr` reads the owner and repository from the GitHub `origin` remote. Both forms contact GitHub by default. Use `--network deny` to disallow PR requests. The REST API accepts an optional `RAVEL_GITHUB_TOKEN`. For private repositories, grant it read access to pull requests and contents, and configure your Git HTTPS credential helper separately for the fetch.

Ravel pins the PR base and head commits and asks GitHub for their merge base. The local `BASE...HEAD` form uses the same comparison with locally available commits and requires enough history to find a unique merge base. Neither staged nor unstaged edits participate. Changes made only on the target branch after the split stay out of the report.

Each side uses a fresh checkout and the static `--all --recursive` discovery rules. Git must be installed. Ravel runs no package managers, skips submodules and leaves Git LFS pointers unexpanded. The [Git checkout limits](repositories.md) apply per revision. If one side has no supported inputs, the report flags it so you can distinguish a first lockfile or a removed project from verified absence of dependencies. A failed checkout or parse stops the comparison.

The text report lists changed packages with their input paths, dependency edges, sources, runtimes and tools. A unique package within the same collector, input, platform and context can be paired across versions. npm lockfile placements are distinguished where present. Ambiguous versions remain separate additions and removals. A move to another input can also appear as removal and addition.

JSON includes `revisions.base`, `revisions.mergeBase`, `revisions.head` and the canonical `revisions.pullRequest` URL for GitHub. The compared snapshots are `mergeBase` and `head`. Matched version changes share the comparison ID from the earlier snapshot. The `endpoints` map labels occurrences referenced by edge and source changes, including unchanged packages. Check `beforeCoverage` and `afterCoverage` for unsupported or skipped inputs. A completed comparison exits successfully even when it finds changes.

## Compare two inventories

```sh
ravel diff before.ravel.json after.ravel.json --format json
```

`diff` compares package occurrences, dependency edges, recorded origins, development repositories, the declared root application, and repository runtime requirements. Evidence locations and digests alone do not count as changes. JSON includes `rootChange` with `before`/`after` values when the root is added, removed, renamed, or changes version, plus `addedRuntimes` and `removedRuntimes`. Distinct runtime requirements are compared by name, requirement, relation, scope, and policy; identical declarations from multiple evidence files do not create duplicate changes.

Supplier and manufacturer names, URLs, and assertion bases participate in both
root and package comparisons. Their evidence-only changes are ignored, including
a declaration file's digest changing after reformatting. Organization changes
also appear in the text report.

## Merge inventories

```sh
ravel merge --name my-app --format cyclonedx-json \
  --output combined.cdx.json npm.ravel.json cargo.ravel.json
```

`merge` takes at least two Ravel JSON inputs, preserves distinct occurrences, and rejects duplicate input scopes.

Merged occurrence IDs depend on the original occurrence and its manager/project/source scope. Adding, removing, or reordering other inputs preserves existing IDs, including when a merged input gains a nested project. Renaming or moving an input scope remains a scope change. The stable ID scheme replaces the position-based IDs used through beta.26: regenerate older merged baselines with the current version before comparing them with newly merged scans.
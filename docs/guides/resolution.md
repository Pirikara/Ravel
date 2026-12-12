# Resolve dependencies and enrich an SBOM

## Resolve a dependency graph

A normal `scan` does not execute a package manager. For **Go modules, Cargo, Maven, Gradle, or SwiftPM**, resolution is opt-in:

```sh
ravel scan path/to/cargo/project --manager cargo \
  --resolve --allow-exec --network deny
ravel scan path/to/gradle/project --manager gradle \
  --resolve --allow-exec --configuration runtimeClasspath --network deny
```

`--network deny` is the default for resolver commands. Package manager offline flags do **not** isolate build scripts or plugins at the operating system level. Use `--network allow` only when you intend to permit the resolver to fetch data.

For **Deno**, remote graph resolution reads source as data and does not execute Deno or project code. It needs network access but no `--allow-exec`:

```sh
ravel scan path/to/deno/project --manager deno \
  --resolve --network allow --format ravel-json --output deno.ravel.json
```

Ravel fetches HTTPS modules reached from local imports or previously verified remote imports, checks their SHA-256 against `deno.lock`, then records their import edges with source evidence. Verified remote imports of locked JSR or npm packages also include those packages and their lockfile dependency closure. Unreached lock entries stay unknown rather than being listed as active dependencies. Failed downloads, mismatched hashes, computed imports, and imports absent from the lockfile remain coverage issues. This mode has a two-minute deadline and size limits; the static scan remains offline.

## Enrich upstream repository evidence

`enrich` is a separate, explicit network operation. It reads Ravel JSON and adds development repository **candidates** from matched registry metadata without changing package identities, distribution origins, or dependency edges:

```sh
ravel enrich scan.ravel.json --ecosystem npm --network allow \
  --output enriched.ravel.json
```

The supported ecosystems are `rubygems`, `npm`, and `pypi`. Ravel checks the package name and version plus the applicable platform, tarball URL, or distribution digest before accepting a repository candidate. `--registry HTTPS_URL` selects an API origin; `--max-requests N` lowers the default 1,000-request limit. Requests use HTTPS, bounded responses and deadlines, and no redirects or credentials. Failed lookups and mismatches appear in coverage.

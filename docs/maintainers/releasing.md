# Releasing Ravel

Stable releases use `vX.Y.Z` tags and are published as normal GitHub Releases marked Latest. Beta releases use `vX.Y.Z-beta.N` tags and remain GitHub prereleases. The [Release workflow](../../.github/workflows/release.yml) handles the full release from one manual run.

See [SBOM checks and release decisions](../quality/release-gates.md) for the checks run at each stage and guidance on investigating a disagreement.

1. Merge the changes to `main`. The release checks the CI run triggered by that push.
2. In GitHub Actions, open **Release**, select **Run workflow** on `main`, and enter the new tag (for example `v0.1.0`). Alternatively, run `gh workflow run release.yml --ref main -f tag=v0.1.0`.
3. Watch the workflow. It runs the [full SBOM benchmark](../benchmarks/README.md) on the release commit alongside the five platform builds. Each target runs its packaged CLI on a native runner and checks the version and a sample SBOM. The workflow verifies the checksums and Homebrew formula, then requires a successful `test` job in the matching main push CI run. This includes the Lean, Go, Python and lint checks. A missing, skipped or unsuccessful check blocks publication. If CI failed, fix the cause or rerun the original push CI before retrying the release.
4. After verification the workflow publishes the GitHub release and both Linux container images, checks that the container is publicly pullable and updates the Homebrew tap.

To rehearse a release, select **dry_run** or append `-f dry_run=true` to the command above. The workflow checks the same source and produces the combined release artifact without pushing a tag, publishing a release or container, or updating Homebrew.

The workflow rejects an existing tag pointing to another commit and stops if `main` advances during verification. Rerunning the same tag is supported after a later publish step fails: the existing release assets must match the verified build. No release preparation commit or manual draft publication is needed. README and installation examples use a tag selected from [GitHub Releases](https://github.com/Pirikara/Ravel/releases), so they do not require a version edit for each release.

The tap update uses the `HOMEBREW_TAP_DEPLOY_KEY` Actions secret, a write-enabled deploy key scoped only to [`Pirikara/homebrew-tap`](https://github.com/Pirikara/homebrew-tap). If the secret is missing or the key is invalid, the workflow stops before publishing. The `GITHUB_TOKEN` writes the release tag and GitHub Release only in Ravel and pushes the GHCR image.

If `docs/releases/TAG.md` exists, its contents become the release notes; otherwise notes are generated from the preceding tagged commit. Publish increasing stable versions. Once the Homebrew formula has a stable version, beta releases leave it unchanged; older releases also cannot replace a newer formula in the same channel. Betas remain available as versioned GitHub downloads and GHCR images.

Before a stable release, confirm the [compatibility policy](../reference/compatibility.md), input matrix, and known limits describe the release. After publishing, verify the GitHub Latest release, versioned container, Homebrew installation, and `ravel update --channel stable` path.

# Releasing Ravel

Stable releases use `vX.Y.Z` tags and are published as normal GitHub Releases marked Latest. Beta releases use `vX.Y.Z-beta.N` tags and remain GitHub prereleases. The [Release workflow](../../.github/workflows/release.yml) handles the full release from one manual run.

1. Merge the changes to `main` and confirm its CI succeeds.
2. In GitHub Actions, open **Release**, select **Run workflow** on `main`, and enter the new tag (for example `v0.1.0`). Alternatively, run `gh workflow run release.yml --ref main -f tag=v0.1.0`.
3. Watch the single workflow. It runs tests and five platform builds in parallel. Once tests pass and all five archives, checksums, and the formula have been verified, it creates the tag and a published GitHub Release with the appropriate prerelease status and release notes, publishes the Linux amd64/arm64 container to GHCR, and updates the Homebrew tap formula. It also checks that the container is publicly pullable.

To rehearse a release, select **dry_run** or append `-f dry_run=true` to the command above. The workflow checks the same source and produces the combined release artifact without pushing a tag, publishing a release or container, or updating Homebrew.

The workflow rejects an existing tag pointing to another commit and stops if `main` advances during verification. Rerunning the same tag is supported after a later publish step fails: the existing release assets must match the verified build. No release preparation commit or manual draft publication is needed. README and installation examples use a tag selected from [GitHub Releases](https://github.com/Pirikara/Ravel/releases), so they do not require a version edit for each release.

The tap update uses the `HOMEBREW_TAP_DEPLOY_KEY` Actions secret, a write-enabled deploy key scoped only to [`Pirikara/homebrew-tap`](https://github.com/Pirikara/homebrew-tap). If the secret is missing or the key is invalid, the workflow stops before publishing. The `GITHUB_TOKEN` writes the release tag and GitHub Release only in Ravel and pushes the GHCR image.

If `docs/releases/TAG.md` exists, its contents become the release notes; otherwise notes are generated from the preceding tagged commit. Publish increasing stable versions. Once the Homebrew formula has a stable version, beta releases leave it unchanged; older releases also cannot replace a newer formula in the same channel. Betas remain available as versioned GitHub downloads and GHCR images.

Before a stable release, confirm the [compatibility policy](../reference/compatibility.md), input matrix, and known limits describe the release. After publishing, verify the GitHub Latest release, versioned container, Homebrew installation, and `ravel update --channel stable` path.

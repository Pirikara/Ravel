# Scan images, archives, and installed systems

## Container images

```sh
ravel scan ghcr.io/owner/image:tag --platform linux/amd64 \
  --output image.cdx.json --report image.coverage.json
ravel scan image:tag --image-source docker --output local-image.cdx.json
docker save --output image.docker.tar image:tag
ravel scan image.docker.tar --platform linux/amd64 \
  --output image.cdx.json --report image.coverage.json
```

An image reference uses the registry by default, with Docker credential configuration when authentication is required. `--image-source docker` reads only the local Docker daemon. Registry scans select `linux` on the host architecture by default; set `--platform os/architecture[/variant]` for another platform. Ravel records the selected manifest digest as the image source in Ravel JSON. An image reference permits downloading the image. Both `--allow-network` and the legacy combination `--network allow --enrich` enable public package metadata lookups. Omit both to download only the image. You can also scan an OCI layout directory, a `.oci.tar` archive, or a gzip-compressed `.docker.tar.gz` / `.oci.tar.gz` archive. For a generic `.tar` or `.tar.gz` file, specify `--manager oci`.

Final-layer lockfiles are correlated automatically with detected installed packages. This can supplement PURLs, declared source URLs and conditional dependency information; lock-only dependencies are excluded. Correlations remain labeled as unverified installation provenance in all output formats. See [matching rules and supported lockfiles](../reference/supported-inputs.md#image-lockfile-correlation).

Coverage issues identify the metadata that could not be read or the collector that reached its limit.
For example, `python_installed_metadata_invalid` names the affected metadata path.
An image with no recognized installed-package evidence reports `image_package_metadata_not_found`.
Component evidence records the paths that produced the inventory.

## Image analysis cache

Image scans cache the native analysis automatically, so repeat scans can skip layer decompression and package analysis while preserving evidence, origins, licenses, dependency information, and coverage. Output formatting and strict-mode checks still run on every invocation.

```sh
ravel scan image:tag --cache-dir .ravel-cache --output image.cdx.json
ravel scan image:tag --no-cache --output fresh-image.cdx.json
ravel scan image.docker.tar --cache-dir .ravel-cache --format spdx-json
```

`--cache-dir` takes precedence over `RAVEL_CACHE_DIR`. Otherwise Ravel uses its `ravel` directory under the operating system's user cache directory (for example, `$XDG_CACHE_HOME/ravel` or `$HOME/.cache/ravel` on Linux, and `$HOME/Library/Caches/ravel` on macOS). Persist that directory between CI jobs to reuse analyses with the same binary. These options apply to OCI images, including saved archives and layout directories.

Registry references are resolved and authenticated each time; a cache hit avoids downloading layers, but still requires access to the registry. Local Docker references still run `docker image save` to obtain the daemon's current image. Saved archives are hashed in full, and local layouts still verify their selected blobs. Reusing a tag, filename, size, or modification time alone does not reuse an analysis. The selected content, platform, source, project, cache format, and running binary identify an entry, so a new build invalidates previous analyses even when its version string is unchanged.

The cache stores compressed package metadata in `images-v1`, using private file permissions. Entries larger than 64 MiB before compression are skipped. Older entries are removed as new entries are saved to keep a best-effort 512 MiB disk budget across binary versions; concurrent writes can temporarily exceed that budget. Missing, incomplete, or incompatible entries are reanalyzed. An unavailable cache directory does not prevent scanning. `--no-cache` disables both reads and writes. To clear cached analyses, remove only the `images-v1` subdirectory of your chosen Ravel cache directory. Cache metadata can include information from private images; choose CI cache sharing accordingly.

## A package archive or installed system

```sh
ravel scan path/to/app.jar --output app.cdx.json
ravel scan path/to/package.whl --output wheel.cdx.json
ravel scan path/to/package.nupkg --output nuget.cdx.json
ravel scan path/to/package.deb --output debian-package.cdx.json
ravel scan path/to/package.rpm --output rpm-package.cdx.json
ravel scan path/to/debian-rootfs --manager dpkg --output debian.cdx.json
ravel scan path/to/alpine-rootfs --manager apk --output alpine.cdx.json
ravel scan path/to/fedora-rootfs --manager rpm --output fedora.cdx.json
```

`.war`, `.gem`, npm `.tgz`, Debian `.udeb`/`.ddeb`, and other supported archives are also accepted. Debian and RPM package names, versions, and architectures come from package metadata, not filenames. An archive proves the bytes Ravel read; it does not by itself prove which registry supplied them.

For a JDK, Ravel reports the Java runtime build and the `javac` launcher
version separately when the final filesystem contains the matching release file
and identifiable compiler executable. For .NET, the SDK version comes from
the installed SDK's `.version` file and its managed CLI entry point. Shared
frameworks retain the versions in their own runtime manifests. A runtime-only
installation can therefore contain framework components without an SDK.

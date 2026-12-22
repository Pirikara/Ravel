# Install Ravel

Use the [shell installer](#shell-installer) or [Homebrew](#install-with-homebrew) on macOS and Linux. For a manual installation, choose a tag from [GitHub Releases](https://github.com/Pirikara/Ravel/releases) and download the matching archive and `SHA256SUMS`.

| Platform | Target |
| --- | --- |
| macOS Apple silicon | `darwin_arm64` |
| macOS Intel | `darwin_amd64` |
| Linux x86-64 | `linux_amd64` |
| Linux ARM64 | `linux_arm64` |
| Windows x86-64 | `windows_amd64` |

## Shell installer

On macOS and Linux, run this command in Bash or Zsh. The installer uses Bash, curl, tar, awk and either `sha256sum` or `shasum`. The subshell enables `pipefail` so a failed download returns a nonzero status without changing your shell settings.

```sh
(set -o pipefail && curl -fsSL https://raw.githubusercontent.com/Pirikara/Ravel/main/install.sh | bash)
```

The [script](../install.sh) selects the archive for your OS and CPU, verifies its SHA-256 against the release manifest, then checks the binary's version before installing to `~/.local/bin/ravel`. It leaves shell profiles unchanged and never overwrites an existing file. Use `ravel update` to update an existing installation. If needed, add the first line below to your shell profile.

```sh
export PATH="$HOME/.local/bin:$PATH"
ravel version
```

To inspect the script first, download it and run it separately. Both the version and the destination are optional.

```sh
curl -fsSL https://raw.githubusercontent.com/Pirikara/Ravel/main/install.sh -o install.sh
less install.sh
bash install.sh --version v0.3.27 --dir "$HOME/bin"
"$HOME/bin/ravel" version
```

Use [`ravel update`](#update-ravel) for subsequent stable releases. For a fixed version in CI, keep the installer revision and the requested binary version pinned separately.

## macOS and Linux

Set `target` to the value for your machine from the table. This example uses macOS Apple silicon:

```sh
version=YOUR_RELEASE_TAG
target=darwin_arm64
archive="ravel_${version}_${target}.tar.gz"
base="https://github.com/Pirikara/Ravel/releases/download/${version}"

curl -fLO "${base}/${archive}"
curl -fLO "${base}/SHA256SUMS"
entry=$(awk -v name="$archive" '$2 == name { print }' SHA256SUMS)
test -n "$entry"
if command -v sha256sum >/dev/null 2>&1; then
  printf '%s\n' "$entry" | sha256sum -c -
else
  printf '%s\n' "$entry" | shasum -a 256 -c -
fi

tar -xzf "$archive"
mkdir -p "$HOME/.local/bin"
install -m 755 "ravel_${version}_${target}/ravel" "$HOME/.local/bin/ravel"
export PATH="$HOME/.local/bin:$PATH"
ravel version
```

Add `$HOME/.local/bin` to your shell's `PATH` configuration to keep the command available in future sessions. The archive also contains the license and third-party notices.

## Windows

In PowerShell, download and verify the Windows archive:

```powershell
$version = 'YOUR_RELEASE_TAG'
$archive = "ravel_${version}_windows_amd64.zip"
$base = "https://github.com/Pirikara/Ravel/releases/download/$version"

Invoke-WebRequest "$base/$archive" -OutFile $archive
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
$entry = Get-Content SHA256SUMS | Where-Object { $_.EndsWith("  $archive") }
if (@($entry).Count -ne 1) { throw 'Checksum entry missing or ambiguous' }
$expected = ($entry -split '\s+')[0]
if ((Get-FileHash $archive -Algorithm SHA256).Hash -ine $expected) {
    throw 'Checksum mismatch'
}

Expand-Archive $archive -DestinationPath .
New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
Copy-Item "ravel_${version}_windows_amd64\ravel.exe" "$env:USERPROFILE\bin\ravel.exe"
$env:PATH = "$env:USERPROFILE\bin;$env:PATH"
ravel version
```

Add `%USERPROFILE%\bin` to your user `Path` environment variable to keep the command available in future sessions.

## Install with Homebrew

On macOS and Linux, the [Pirikara tap](https://github.com/Pirikara/homebrew-tap) installs the release binary:

```sh
brew install pirikara/tap/ravel
ravel version
```

## Use the container image

For CI or other container-based workflows, the multi-platform Linux image is published as `ghcr.io/pirikara/ravel:<TAG>`:

```sh
tag=YOUR_RELEASE_TAG
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" "ghcr.io/pirikara/ravel:${tag}" \
  scan . --all --recursive --output sbom.cdx.json
```

The container bundles the CLI and its license files. It does not include Go, Swift, or other package managers for `--resolve --allow-exec`. Use the native binary for those workflows. When scanning a private registry image from within this container, mount an appropriate Docker credential configuration.

## Install with Go

With Go 1.27 or newer:

```sh
go install github.com/Pirikara/Ravel/cmd/ravel@YOUR_RELEASE_TAG
```

The binary is installed in `GOBIN`, or in `GOPATH/bin` when `GOBIN` is unset. Make sure that directory is on your `PATH`.

## Build from source

If Go is not installed, install [mise](https://mise.jdx.dev/), then run:

```sh
git clone https://github.com/Pirikara/Ravel.git
cd Ravel
mise trust
mise install
mise exec -- go build -o ravel ./cmd/ravel
./ravel version
```

With Go 1.27 or newer already available, build directly:

```sh
git clone https://github.com/Pirikara/Ravel.git
cd Ravel
go build -o ravel ./cmd/ravel
./ravel version
```

## Update Ravel

The `update` command contacts the public GitHub Releases API:

```sh
ravel update --check
ravel update
ravel update --channel stable
```

`--check` reports the newest published version without changing files. By default, a beta build considers beta and stable releases, so it can graduate to the stable release of the same version; a stable build follows stable releases. `--channel stable|beta` overrides that choice. Directly installed macOS and Linux release binaries download the matching archive, verify its GitHub asset SHA-256 digest and the release's `SHA256SUMS`, check the new binary's version, then replace the executable. A failed download or version check leaves the old executable in place. A Homebrew installation runs `brew upgrade pirikara/tap/ravel` and verifies the installed version. Go/source builds print a versioned `go install` command; container builds print a versioned `docker pull` command. Windows builds show the verified archive URL for manual installation. `update` needs network access and does not run during `scan`.

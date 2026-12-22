#!/usr/bin/env bash
# Keep installation inside main so a truncated download cannot run half a script.
set -euo pipefail

fail() {
  printf 'ravel: %s\n' "$*" >&2
  exit 1
}

download() {
  curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
    --connect-timeout 15 --max-time 180 -o "$2" "$1" || fail "could not download $1"
}

main() {
  local dir="" version="" os arch release sums entry digest archive stem actual binary
  local tag_pattern='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.(0|[1-9][0-9]*))?$'
  while (( $# )); do
    case "$1" in
      --dir) [[ -n "${2:-}" ]] || fail "missing directory"; dir=$2; shift 2 ;;
      --version) [[ "${2:-}" =~ $tag_pattern ]] || fail "expected vX.Y.Z or vX.Y.Z-beta.N"; version=$2; shift 2 ;;
      -h|--help) echo 'Usage: bash install.sh [--version vX.Y.Z] [--dir DIRECTORY]'; return ;;
      *) fail "unknown argument: $1" ;;
    esac
  done

  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail "supported operating systems: macOS and Linux" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail "supported architectures: x86_64 and arm64" ;;
  esac

  dir=${dir:-${HOME:?set HOME or pass --dir}/.local/bin}
  [[ "$dir" == /* ]] || dir="$PWD/$dir"
  binary="$dir/ravel"
  if [[ -L "$binary" || -e "$binary" ]]; then
    fail "$binary already exists; use 'ravel update' or choose another directory with --dir"
  fi
  mkdir -p "$dir"
  staging=$(mktemp -d "$dir/.ravel-install.XXXXXXXX")
  trap 'rm -rf "$staging"' EXIT
  trap 'exit 1' HUP INT TERM

  # Use one manifest to select both the version and the checksum. Even if a
  # release is published mid-install, the archive URL uses the selected tag.
  release=https://github.com/Pirikara/Ravel/releases
  sums="$release/latest/download/SHA256SUMS"
  if [[ -n "$version" ]]; then
    sums="$release/download/$version/SHA256SUMS"
  fi
  download "$sums" "$staging/SHA256SUMS"
  entry=$(awk -v target="${os}_${arch}" '
    NF == 2 && $2 ~ ("_" target "[.]tar[.]gz$") {print $1, $2; count++}
    END {if (count != 1) exit 1}
  ' "$staging/SHA256SUMS") || fail "missing or ambiguous checksum for ${os}_${arch}"
  read -r digest archive <<< "$entry"
  [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || fail "invalid SHA-256 checksum"
  if [[ -z "$version" ]]; then
    version=${archive#ravel_}
    version=${version%%_*}
    [[ "$version" =~ $tag_pattern && "$version" != *-beta.* ]] || fail "invalid stable release tag"
  fi
  stem="ravel_${version}_${os}_${arch}"
  [[ "$archive" == "$stem.tar.gz" ]] || fail "unexpected release archive name"

  printf 'Downloading %s\n' "$archive"
  download "$release/download/$version/$archive" "$staging/archive.tar.gz"
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum < "$staging/archive.tar.gz")
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 < "$staging/archive.tar.gz")
  else
    fail "install sha256sum or shasum to verify the download"
  fi
  [[ "${actual%% *}" == "$digest" ]] || fail "SHA-256 mismatch for $archive"

  tar -xOzf "$staging/archive.tar.gz" "$stem/ravel" > "$staging/ravel"
  chmod 755 "$staging/ravel"
  actual=$("$staging/ravel" version </dev/null) || fail "could not run downloaded binary"
  [[ "$actual" == "ravel $version" ]] || fail "downloaded binary does not report $version"
  # Link into the parent by basename. The filesystem refuses an existing
  # entry, including a symlink or directory created during the download.
  ln "$staging/ravel" "$dir/" || fail "could not create $binary without overwriting an existing entry"
  printf 'Installed ravel %s at %s\n' "$version" "$binary"
  if [[ "$(command -v ravel || true)" != "$binary" ]]; then
    printf "To use this installation, put its directory first on PATH:\n  export PATH=%q:\"\$PATH\"\n" "$dir"
  fi
}

main "$@"

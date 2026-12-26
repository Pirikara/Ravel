#!/usr/bin/env bash
set -euo pipefail
lean_dir=${1:?provide an empty temporary directory}
archive="$lean_dir/lean.tar.zst"
curl --fail --location --silent --show-error --retry 3 \
  https://github.com/leanprover/lean4/releases/download/v4.25.0/lean-4.25.0-linux.tar.zst \
  --output "$archive"
echo "97bee7bda676ca54f4b1cebe323242a08323d75134fecd1ba31cee4db66abb8a  $archive" | sha256sum --check
tar --zstd -xf "$archive" -C "$lean_dir" --strip-components=1

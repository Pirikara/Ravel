#!/usr/bin/env bash
# Keep the Lean compiler and all intermediate files out of the Go build.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export LEAN_PATH="$work"
lean -DwarningAsError=true -o "$work/Closure.olean" Closure.lean
lean -DwarningAsError=true --run Oracle.lean "$work"
case "${1:-check}" in
  check)
    for table in reach3 reach4 export2; do
      cmp "$work/$table.hex" "testdata/$table.hex"
    done
    ;;
  generate) cp "$work"/*.hex testdata/ ;;
  *) echo "usage: bash oracle.sh [check|generate]" >&2; exit 2 ;;
esac

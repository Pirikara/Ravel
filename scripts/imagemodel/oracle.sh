#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

lean -DwarningAsError=true --run Image.lean > "$work/layers.txt"
for table in ownership sources; do
  lean -DwarningAsError=true --run Evidence.lean "$table" > "$work/$table.txt"
done
case "${1:-check}" in
  check)
    for table in layers ownership sources; do
      cmp "$work/$table.txt" "testdata/$table.txt"
    done
    ;;
  generate) cp "$work"/*.txt testdata/ ;;
  *) echo "usage: bash oracle.sh [check|generate]" >&2; exit 2 ;;
esac

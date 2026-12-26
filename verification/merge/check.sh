#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
if grep -nE '(^|[^[:alnum:]_])(sorry|admit|axiom|unsafe|native_decide|implemented_by|extern)([^[:alnum:]_]|$)' ./*.lean; then
  echo "Disallowed declaration or proof shortcut" >&2
  exit 1
fi
export LEAN_PATH="$out"
lean -DwarningAsError=true -o "$out/Check.olean" Check.lean
lean -DwarningAsError=true Audit.lean > "$out/axioms.txt"
diff -u axioms.expected "$out/axioms.txt"
python3 -B test_merge.py "${1:?provide the absolute Ravel CLI path}"

#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=${1:?provide an absolute output directory}
[[ "$out" = /* ]] || { echo "Output directory must be absolute" >&2; exit 2; }
[[ "$(lean --version)" == "Lean (version 4.25.0,"* ]] || { echo "Expected Lean 4.25.0" >&2; exit 2; }
if grep -nE '(^|[^[:alnum:]_])(sorry|admit|axiom|unsafe|native_decide|implemented_by|extern)([^[:alnum:]_]|$)' ./*.lean; then
  echo "Disallowed declaration or proof shortcut" >&2
  exit 1
fi
mkdir -p "$out"
export LEAN_PATH="$out"
for module in Spec Parser CLI; do
  lean -DwarningAsError=true -o "$out/$module.olean" -c "$out/$module.c" "$module.lean"
done
lean -DwarningAsError=true -o "$out/Proof.olean" Proof.lean
lean -DwarningAsError=true Audit.lean > "$out/axioms.txt"
cat "$out/axioms.txt"
diff -u axioms.expected "$out/axioms.txt"
leanc -O2 "$out"/{Spec,Parser,CLI}.c -o "$out/dpkg-reader"

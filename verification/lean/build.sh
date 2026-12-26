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
for module in Spec Parser Candidate Checker CLI; do
  lean -DwarningAsError=true -o "$out/$module.olean" -c "$out/$module.c" "$module.lean"
done
lean -DwarningAsError=true -o "$out/Proof.olean" Proof.lean
lean -DwarningAsError=true -o "$out/CheckerProof.olean" CheckerProof.lean
lean -DwarningAsError=true Audit.lean > "$out/axioms.txt"
cat "$out/axioms.txt"
diff -u axioms.expected "$out/axioms.txt"
leanc -O2 "$out"/{Spec,Parser,Candidate,Checker,CLI}.c -o "$out/dpkg-reader"
python3 - "$out" <<'PYTHON'
import hashlib
from pathlib import Path
import sys

spec = hashlib.sha256()
for name in ('Spec.lean', 'Candidate.lean', '../../spec/dpkg-status-inventory-v1.md', '../../spec/profiles.json'):
    spec.update(hashlib.sha256(Path(name).read_bytes()).digest())
launcher = Path(sys.argv[1])/'ravel-verify'
launcher.write_text(Path('verify.py').read_text().replace('@SPEC_SHA256@', spec.hexdigest()))
launcher.chmod(0o755)
PYTHON

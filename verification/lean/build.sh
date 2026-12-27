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
modules=(Spec Parser Candidate Checker JsonLex JsonGrammar JsonParser NativeSpec Projection NpmSpec Npm OciSpec Oci TarSpec Tar FsSpec Fs ImageDpkgSpec ImageDpkg CorrelationSpec Correlation OccurrenceGraph DependencySpec Dependency LockGraph NpmGraphSpec NpmGraph PnpmLock PnpmGraphSpec PnpmGraph YarnLock YarnGraphSpec YarnGraph PythonLock PythonGraphSpec PythonGraph CLI)
for module in "${modules[@]}"; do
  lean -DwarningAsError=true -o "$out/$module.olean" -c "$out/$module.c" "$module.lean"
done
lean -DwarningAsError=true -o "$out/Proof.olean" Proof.lean
lean -DwarningAsError=true -o "$out/CheckerProof.olean" CheckerProof.lean
for module in JsonProof ProjectionProof NpmProof OciProof TarProof FsProof ImageDpkgProof CorrelationProof OccurrenceGraphProof DependencyProof LockGraphProof NpmGraphProof PnpmGraphProof YarnGraphProof PythonGraphProof; do
  lean -DwarningAsError=true -o "$out/$module.olean" "$module.lean"
done
lean -DwarningAsError=true Audit.lean > "$out/axioms.txt"
cat "$out/axioms.txt"
diff -u axioms.expected "$out/axioms.txt"
sources=()
for module in "${modules[@]}"; do sources+=("$out/$module.c"); done
leanc -O2 "${sources[@]}" -o "$out/dpkg-reader"
toolchain=$(lean --print-prefix)
cp "$toolchain/LICENSE" "$out/Lean-LICENSE"
cp "$toolchain/LICENSES" "$out/Lean-LICENSES"
python3 - "$out" <<'PYTHON'
import hashlib
from pathlib import Path
import sys

spec = hashlib.sha256()
for name in ('Spec.lean', 'Candidate.lean', 'JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean',
             '../../spec/dpkg-status-inventory-v1.md', '../../spec/profiles.json'):
    spec.update(hashlib.sha256(Path(name).read_bytes()).digest())
shared_graph = ('OccurrenceGraph.lean', 'OccurrenceGraphProof.lean')
graph = spec.copy()
for name in (*shared_graph, 'DependencySpec.lean', 'Dependency.lean', 'DependencyProof.lean',
             '../../spec/dpkg-dependency-graph-v1.md'):
    graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
npm = hashlib.sha256()
for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'Candidate.lean', 'NpmSpec.lean',
             '../../spec/npm-lock-v2v3-inventory-v1.md', '../../spec/profiles.json'):
    npm.update(hashlib.sha256(Path(name).read_bytes()).digest())
lock_graph = npm.copy()
for name in (*shared_graph, 'Npm.lean', 'LockGraph.lean', 'LockGraphProof.lean'):
    lock_graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
python_graph = lock_graph.copy()
for name in ('PythonLock.lean', 'PythonGraphSpec.lean', 'PythonGraph.lean', 'PythonGraphProof.lean',
             '../../spec/python-lock-graphs-v1.md'):
    python_graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
yarn_graph = lock_graph.copy()
for name in ('YarnLock.lean', 'YarnGraphSpec.lean', 'YarnGraph.lean', 'YarnGraphProof.lean',
             '../../spec/yarn-berry-graph-v1.md'):
    yarn_graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
pnpm_graph = lock_graph.copy()
for name in ('PnpmLock.lean', 'PnpmGraphSpec.lean', 'PnpmGraph.lean', 'PnpmGraphProof.lean',
             '../../spec/pnpm-lock-v9-graph-v1.md'):
    pnpm_graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
npm_graph = lock_graph.copy()
for name in ('NpmGraphSpec.lean', 'NpmGraph.lean', 'NpmGraphProof.lean',
             '../../spec/npm-lock-v2v3-graph-v1.md'):
    npm_graph.update(hashlib.sha256(Path(name).read_bytes()).digest())
discovery = npm.copy()
for name in ('git_discovery.py', '../../spec/git-tree-discovery-v1.md'):
    discovery.update(hashlib.sha256(Path(name).read_bytes()).digest())
oci = hashlib.sha256()
for name in ('JsonLex.lean', 'JsonGrammar.lean', 'NativeSpec.lean', 'OciSpec.lean',
             '../../spec/oci-layout-identity-v1.md', '../../spec/profiles.json'):
    oci.update(hashlib.sha256(Path(name).read_bytes()).digest())
tar = oci.copy()
for name in ('TarSpec.lean', '../../spec/oci-tar-inventory-v1.md'):
    tar.update(hashlib.sha256(Path(name).read_bytes()).digest())
fs = tar.copy()
for name in ('FsSpec.lean', 'Fs.lean', '../../spec/oci-final-filesystem-v1.md'):
    fs.update(hashlib.sha256(Path(name).read_bytes()).digest())
lock = fs.copy()
for name in ('CorrelationSpec.lean', 'Correlation.lean', '../../spec/oci-lock-correlation-v1.md'):
    lock.update(hashlib.sha256(Path(name).read_bytes()).digest())
image_dpkg = fs.copy()
image_dpkg.update(spec.digest())
image_dpkg.update(hashlib.sha256(Path('ImageDpkgSpec.lean').read_bytes()).digest())
image_dpkg.update(hashlib.sha256(Path('../../spec/oci-dpkg-status-inventory-v1.md').read_bytes()).digest())
launcher = Path(sys.argv[1])/'ravel-verify'
launcher.write_text(Path('verify.py').read_text().replace(
    '@SPEC_SHA256@', spec.hexdigest()).replace('@GRAPH_SHA256@', graph.hexdigest()).replace(
    '@NPM_SHA256@', npm.hexdigest()).replace('@NPM_GRAPH_SHA256@', npm_graph.hexdigest()).replace(
    '@PNPM_GRAPH_SHA256@', pnpm_graph.hexdigest()).replace(
    '@YARN_GRAPH_SHA256@', yarn_graph.hexdigest()).replace(
    '@PYTHON_GRAPH_SHA256@', python_graph.hexdigest()).replace(
    '@OCI_SHA256@', oci.hexdigest()).replace('@TAR_SHA256@', tar.hexdigest()).replace(
    '@FS_SHA256@', fs.hexdigest()).replace('@IMAGE_DPKG_SHA256@', image_dpkg.hexdigest()).replace(
    '@LOCK_SHA256@', lock.hexdigest()).replace(
    '@GIT_SHA256@', discovery.hexdigest()))
(launcher.parent/'git_discovery.py').write_bytes(Path('git_discovery.py').read_bytes())
(launcher.parent/'oci_correlation.py').write_bytes(Path('oci_correlation.py').read_bytes())
(launcher.parent/'oci_identity.py').write_bytes(Path('oci_identity.py').read_bytes())
launcher.chmod(0o755)
PYTHON

#!/usr/bin/env bash
# Assemble the verifier companion, then test only the unpacked files.
set -euo pipefail
cli=${1:?provide the Ravel CLI path}
tools=${2:?provide the verifier build directory}
archive=${3:?provide an absolute .tar.gz destination}
[[ "$archive" = /* ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/dpkg-verifier"
mkdir -p "$root/spec" "$root/verification/lean" "$root/licenses" "$work/extracted"
cp "$tools"/{dpkg-reader,ravel-verify,oci_identity.py,oci_correlation.py,git_discovery.py,axioms.txt} "$root/"
cp LICENSE "$root/"
cp "$tools"/{Lean-LICENSE,Lean-LICENSES} "$root/licenses/"
cp spec/profiles.json spec/python-lock-graphs-v1.md spec/yarn-berry-graph-v1.md spec/pnpm-lock-v9-graph-v1.md spec/npm-lock-v2v3-graph-v1.md spec/dpkg-dependency-graph-v1.md spec/git-tree-discovery-v1.md spec/*-inventory-v*.md spec/oci-layout-identity-v1.md spec/oci-final-filesystem-v1.md spec/oci-lock-correlation-v1.md "$root/spec/"
cp verification/lean/{*.lean,README.md,report.schema.json,axioms.expected,build.sh,verify.py,oci_identity.py,oci_correlation.py,git_discovery.py} "$root/verification/lean/"
git rev-parse HEAD > "$root/COMMIT"
(
  cd "$root"
  shasum -a 256 COMMIT LICENSE licenses/* dpkg-reader ravel-verify oci_identity.py oci_correlation.py git_discovery.py axioms.txt spec/* verification/lean/* > SHA256SUMS
)
tar -czf "$archive" -C "$work" dpkg-verifier
tar -xzf "$archive" -C "$work/extracted"
unpacked="$work/extracted/dpkg-verifier"
(cd "$unpacked" && shasum -a 256 -c SHA256SUMS >/dev/null)
cmp "$unpacked/axioms.txt" verification/lean/axioms.expected
python3 -B verification/lean/test_native.py "$cli" "$unpacked/dpkg-reader"
python3 -B verification/lean/test_verify.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/dpkg/graph_check.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/oci/test_identity.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/git/test_discovery.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/npm/test_graph.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/pnpm/test_graph.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/python/test_graph.py "$cli" "$unpacked/ravel-verify"
python3 -B verification/yarn/test_graph.py "$cli" "$unpacked/ravel-verify"
shift 3
python3 -B verification/npm/test_inventory.py "$cli" "$unpacked/ravel-verify" "$@"

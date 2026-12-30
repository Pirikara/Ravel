#!/usr/bin/env bash
# Only this bootstrap needs a network. npm itself runs offline.
set -euo pipefail
cd "$(dirname "$0")"
if (( $# == 0 )); then
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
else
  # A manual quality run reuses this exact npm build for new observations.
  work=$1
  [[ $# == 1 && "$work" == /* ]] || exit 2
  mkdir "$work"
fi
curl -fsSL --retry 3 --max-time 90 https://registry.npmjs.org/npm/-/npm-12.0.2.tgz -o "$work/npm.tgz"
echo "b885e890b9418fa1693544d05f53e64f9a73ec194837d4258b15fecdd692347b1dd2a517b1b0cbaf9d31cd8e92c3b70956bd2ecc72833a57b4b3098f5bfa7943  $work/npm.tgz" | shasum -a 512 -c - >/dev/null
tar -xzf "$work/npm.tgz" -C "$work"
node observe.cjs "$work/package"

#!/usr/bin/env bash
# Prepare an evidence bundle from an explicitly selected successful workflow run.
set -euo pipefail

if [[ $# != 3 || ! $1 =~ ^[0-9]+$ || ! $2 =~ ^[0-9]+$ ]]; then
  echo "usage: $0 RUN_ID ATTEMPT NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi

run_id=$1
attempt=$2
output=$3
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=Pirikara/Ravel
name="sbom-coordinate-comparison-$run_id-$attempt"
archive="$name.zip"

mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
gh api "repos/$repo/actions/runs/$run_id/attempts/$attempt" > "$output/run.json"
gh api "repos/$repo/actions/runs/$run_id/attempts/$attempt/jobs" > "$output/jobs.json"
gh api "repos/$repo/actions/runs/$run_id/artifacts" --paginate --jq \
  '.artifacts[]' | jq -e -s --arg name "$name" \
  'map(select(.name == $name and .expired == false)) | select(length == 1) | .[0]' > "$output/artifact.json"
jq -e '.conclusion == "success" and .path == ".github/workflows/benchmark-compare.yml"' "$output/run.json" > /dev/null
artifact_id=$(jq -er '.id | select(type == "number")' "$output/artifact.json")
digest=$(jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$")) | sub("^sha256:"; "")' "$output/artifact.json")
gh api "repos/$repo/actions/artifacts/$artifact_id/zip" > "$output/$archive"
printf '%s  %s\n' "$digest" "$archive" > "$output/GITHUB-ARTIFACT-SHA256"
(cd "$output" && shasum -a 256 -c GITHUB-ARTIFACT-SHA256)

gh run view "$run_id" --repo "$repo" --attempt "$attempt" --log > "$output/workflow.log"
cp "$script_dir/replay_benchmark_comparison.py" "$output/"
(
  cd "$output"
  shasum -a 256 "$archive" GITHUB-ARTIFACT-SHA256 artifact.json run.json jobs.json \
    workflow.log replay_benchmark_comparison.py > SHA256SUMS
)

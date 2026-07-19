#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
baseline_dir=${ARCHV_COMPAT_BASELINE:-"$script_dir/../../testdata/compat/go-baseline"}
manifest="$baseline_dir/manifest.json"

fail() {
  printf 'compatibility baseline verification failed: %s\n' "$*" >&2
  exit 1
}

command -v jq >/dev/null || fail 'jq is required'
command -v sha256sum >/dev/null || fail 'sha256sum is required'
[[ -f "$manifest" ]] || fail "missing manifest: $manifest"
jq -e '
  .format_version == "1" and
  .normalization_version == "1" and
  (.reference.repository == "elements-viewer") and
  (.reference.commit | type == "string" and length == 40) and
  (.cases | type == "array" and length > 0) and
  (all(.cases[];
    (.id | type == "string" and length > 0) and
    (.comparison_tier == "exact" or .comparison_tier == "semantic" or .comparison_tier == "diagnostic" or .comparison_tier == "intentional") and
    (.normalization == "json-v1" or .normalization == "text-v1") and
    (.exit_code | type == "number") and
    ([.stdout, .stderr, .normalized] | all(.[];
      (.file | type == "string" and length > 0) and
      (.sha256 | test("^[0-9a-f]{64}$"))))))
' "$manifest" >/dev/null || fail 'manifest structure or version is invalid'

duplicate_ids=$(jq -r '[.cases[].id] | group_by(.) | map(select(length > 1) | .[0]) | join(",")' "$manifest")
[[ -z "$duplicate_ids" ]] || fail "duplicate case IDs: $duplicate_ids"

while IFS=$'\t' read -r case_id kind file expected; do
  [[ "$file" != /* && "$file" != *"../"* ]] || fail "$case_id $kind has unsafe path: $file"
  path="$baseline_dir/$file"
  [[ -f "$path" ]] || fail "$case_id $kind file is missing: $file"
  actual=$(sha256sum "$path" | cut -d' ' -f1)
  [[ "$actual" == "$expected" ]] || fail "$case_id $kind hash mismatch for $file"
done < <(jq -r '.cases[] | .id as $id | to_entries[] | select(.key == "stdout" or .key == "stderr" or .key == "normalized") | [$id, .key, .value.file, .value.sha256] | @tsv' "$manifest")

printf 'verified %s compatibility cases from elements-viewer %s\n' \
  "$(jq '.cases | length' "$manifest")" \
  "$(jq -r '.reference.commit' "$manifest")"

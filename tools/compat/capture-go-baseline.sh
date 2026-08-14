#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
rust_repo=$(cd -- "$script_dir/../.." && pwd)
go_repo=${ELEMENTS_VIEWER_GO_REPO:-"$(cd -- "$rust_repo/../elements-viewer" && pwd)"}
case_file=${ARCHV_COMPAT_CASES:-"$script_dir/cases.tsv"}
output_dir=${ARCHV_COMPAT_OUTPUT:-"$rust_repo/testdata/compat/go-baseline"}

if [[ -n $(git -C "$go_repo" status --porcelain --untracked-files=no) ]]; then
  printf 'refusing to capture from a Go worktree with tracked changes: %s\n' "$go_repo" >&2
  exit 2
fi

go_commit=$(git -C "$go_repo" rev-parse HEAD)
go_version=$(go version)
mkdir -p "$output_dir"
binary="$output_dir/.reference-binary"
manifest_rows="$output_dir/.manifest-rows.jsonl"
(cd "$go_repo" && go build -tags legacy -trimpath -o "$binary" ./cmd/elv)
binary_sha256=$(sha256sum "$binary" | cut -d' ' -f1)
: >"$manifest_rows"

while IFS=$'\t' read -r case_id tier normalization cwd_name input_paths arguments; do
  [[ -z "$case_id" || "$case_id" == \#* ]] && continue
  case "$cwd_name" in
    go_repo) case_cwd=$go_repo ;;
    rust_repo) case_cwd=$rust_repo ;;
    *) printf 'unknown cwd name %s in case %s\n' "$cwd_name" "$case_id" >&2; exit 2 ;;
  esac

  stdout_file="$case_id.stdout"
  stderr_file="$case_id.stderr"
  normalized_file="$case_id.normalized"
  read -r -a argv <<< "$arguments"
  set +e
  (cd "$case_cwd" && "$binary" "${argv[@]}") >"$output_dir/$stdout_file" 2>"$output_dir/$stderr_file"
  exit_code=$?
  set -e

  case "$normalization" in
    json-v1)
      if [[ -s "$output_dir/$stdout_file" ]] && jq -e . "$output_dir/$stdout_file" >/dev/null 2>&1; then
        jq -S . "$output_dir/$stdout_file" >"$output_dir/$normalized_file"
      else
        sed -e "s|$go_repo|<GO_REPO>|g" -e "s|$rust_repo|<RUST_REPO>|g" "$output_dir/$stderr_file" >"$output_dir/$normalized_file"
      fi
      ;;
    text-v1)
      {
        sed -e "s|$go_repo|<GO_REPO>|g" -e "s|$rust_repo|<RUST_REPO>|g" "$output_dir/$stdout_file"
        sed -e "s|$go_repo|<GO_REPO>|g" -e "s|$rust_repo|<RUST_REPO>|g" "$output_dir/$stderr_file"
      } >"$output_dir/$normalized_file"
      ;;
    *) printf 'unknown normalization %s in case %s\n' "$normalization" "$case_id" >&2; exit 2 ;;
  esac

  input_json='[]'
  if [[ "$input_paths" != "-" ]]; then
    IFS=',' read -r -a paths <<< "$input_paths"
    for input_path in "${paths[@]}"; do
      if [[ "$input_path" = /* ]]; then resolved=$input_path; else resolved="$case_cwd/$input_path"; fi
      input_json=$(jq -c --arg path "$input_path" --arg sha "$(sha256sum "$resolved" | cut -d' ' -f1)" '. + [{path:$path,sha256:$sha}]' <<< "$input_json")
    done
  fi
  jq -cn \
    --arg id "$case_id" --arg tier "$tier" --arg normalization "$normalization" \
    --arg cwd "$cwd_name" --arg command "archv $arguments" \
    --arg stdout "$stdout_file" --arg stderr "$stderr_file" --arg normalized "$normalized_file" \
    --arg stdout_sha "$(sha256sum "$output_dir/$stdout_file" | cut -d' ' -f1)" \
    --arg stderr_sha "$(sha256sum "$output_dir/$stderr_file" | cut -d' ' -f1)" \
    --arg normalized_sha "$(sha256sum "$output_dir/$normalized_file" | cut -d' ' -f1)" \
    --argjson exit_code "$exit_code" --argjson inputs "$input_json" \
    '{id:$id,comparison_tier:$tier,normalization:$normalization,cwd:$cwd,command:$command,inputs:$inputs,exit_code:$exit_code,stdout:{file:$stdout,sha256:$stdout_sha},stderr:{file:$stderr,sha256:$stderr_sha},normalized:{file:$normalized,sha256:$normalized_sha}}' >>"$manifest_rows"
done <"$case_file"

jq -s \
  --arg format_version "1" --arg normalization_version "1" \
  --arg go_commit "$go_commit" --arg go_version "$go_version" --arg binary_sha256 "$binary_sha256" \
  '{format_version:$format_version,normalization_version:$normalization_version,reference:{repository:"elements-viewer",commit:$go_commit,go_version:$go_version,binary_sha256:$binary_sha256,build_command:"go build -tags legacy -trimpath -o <OUTPUT_DIR>/.reference-binary ./cmd/elv"},cases:.}' \
  "$manifest_rows" >"$output_dir/manifest.json"

printf 'captured %s cases from elements-viewer %s in %s\n' "$(jq '.cases | length' "$output_dir/manifest.json")" "$go_commit" "$output_dir"

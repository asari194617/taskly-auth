#!/usr/bin/env bash
# Installed on the QA VM. Only deploy the current dev SHA after its CI succeeds.
set -euo pipefail

root=/srv/taskly-auth-qa
repo=https://github.com/asari194617/taskly-auth.git
runs=https://api.github.com/repos/asari194617/taskly-auth/actions/workflows/build.yml/runs
env_file=/etc/taskly-auth-qa/qa.env
mkdir -p "$root/releases"
exec 9>"$root/deploy.lock"
flock -n 9 || exit 0

candidate=$(git ls-remote --exit-code "$repo" refs/heads/dev | cut -f1)
[[ "$candidate" =~ ^[0-9a-f]{40}$ ]]
previous=
if [[ -L "$root/current" ]]; then
  previous=$(basename "$(readlink "$root/current")")
fi
[[ "$candidate" != "$previous" ]] || exit 0

curl -fsS --max-time 20 "$runs?branch=dev&event=push&head_sha=$candidate&per_page=1" |
  python3 -c 'import json, sys; runs = json.load(sys.stdin)["workflow_runs"]; sys.exit(0 if runs and runs[0]["conclusion"] == "success" else 1)' || {
    printf 'Waiting for a successful build of dev SHA %s\n' "$candidate"
    exit 0
  }

if [[ ! -d "$root/repository.git" ]]; then
  git init --bare "$root/repository.git"
fi
git --git-dir="$root/repository.git" fetch --no-tags "$repo" refs/heads/dev
[[ $(git --git-dir="$root/repository.git" rev-parse FETCH_HEAD) == "$candidate" ]] || exit 0

temporary=$(mktemp -d "$root/releases/.candidate.XXXXXXXX")
trap 'rm -rf -- "$temporary"' EXIT
release="$root/releases/$candidate"
if [[ ! -d "$release" ]]; then
  git --git-dir="$root/repository.git" archive "$candidate" | tar -x -C "$temporary"
  mv -- "$temporary" "$release"
fi

compose() {
  local revision=$1
  shift
  QA_REVISION="$revision" docker compose --env-file "$env_file" \
    -f "$root/releases/$revision/deploy/qa/compose.yaml" "$@"
}

printf 'Preparing QA release %s\n' "$candidate"
compose "$candidate" pull --ignore-buildable
compose "$candidate" build
[[ $(git ls-remote --exit-code "$repo" refs/heads/dev | cut -f1) == "$candidate" ]] || exit 0
if compose "$candidate" up -d --wait --wait-timeout 240 --no-build &&
   python3 "$release/deploy/qa/smoke.py"; then
  ln -sfn "$release" "$root/current"
  printf 'Validated and deployed dev SHA %s\n' "$candidate"
else
  printf 'QA release %s failed validation\n' "$candidate" >&2
  compose "$candidate" ps >&2
  if [[ -n "$previous" ]]; then
    compose "$previous" up -d --wait --wait-timeout 240 --no-build
  else
    compose "$candidate" down
  fi
  exit 1
fi

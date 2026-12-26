#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (with gcloud CLI authenticated)
# Shared helpers for V-WISE GCP scripts: .env loading, placeholder rejection, --dry-run.
set -euo pipefail

DRY_RUN=0
ASSUME_YES=0

parse_common_flags() {
  for arg in "$@"; do
    case "$arg" in
      --dry-run)
        DRY_RUN=1
        ;;
      --yes|-y)
        ASSUME_YES=1
        ;;
      --help|-h)
        if declare -f usage >/dev/null 2>&1; then
          usage
        fi
        exit 0
        ;;
      *)
        echo "ERROR: Unknown flag: $arg" >&2
        exit 1
        ;;
    esac
  done
}

load_env() {
  local repo_root
  repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  local env_file="${ENV_FILE:-${repo_root}/.env}"
  if [[ -f "$env_file" ]]; then
    echo "INFO: Loading environment from $env_file"
    # shellcheck disable=SC1090
    set -a
    source "$env_file"
    set +a
  else
    echo "ERROR: Missing .env file at $env_file. Copy .env.example to .env and configure it." >&2
    exit 1
  fi
}

require_var() {
  local name="$1"
  local val="${!name:-}"
  if [[ -z "$val" ]]; then
    echo "ERROR: Required variable $name is empty or unset." >&2
    exit 1
  fi
  if [[ "$val" == CHANGE_ME_* ]]; then
    echo "ERROR: Variable $name still contains placeholder value ($val). Update .env first." >&2
    exit 1
  fi
}

require_gcloud() {
  if [[ "$DRY_RUN" -eq 0 ]] && ! command -v gcloud >/dev/null 2>&1; then
    echo "ERROR: gcloud CLI not found on PATH." >&2
    exit 1
  fi
}

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: VM-WIDS-MON (10.20.60.10, Ubuntu 22.04 LTS, as root)
# Installs Grafana OSS and frser-sqlite-datasource, then deploys V-WISE dashboards (read-only SQLite).
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash monitoring/grafana/install.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"

if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "$ENV_FILE"
  set +a
else
  echo "ERROR: Missing .env at $ENV_FILE" >&2
  exit 1
fi

if [[ -z "${GRAFANA_ADMIN_PASSWORD:-}" || "${GRAFANA_ADMIN_PASSWORD}" == CHANGE_ME_* ]]; then
  echo "ERROR: GRAFANA_ADMIN_PASSWORD is missing or still a CHANGE_ME_ placeholder." >&2
  exit 1
fi

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor -o /etc/apt/keyrings/grafana.gpg
  echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" \
    > /etc/apt/sources.list.d/grafana.list
else
  echo "+ add apt.grafana.com GPG key and repository"
fi

run_cmd apt-get update
run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y grafana apt-transport-https curl gpg
run_cmd grafana-cli plugins install frser-sqlite-datasource

if [[ "$DRY_RUN" -eq 0 ]]; then
  install -d -m 0755 /etc/grafana/provisioning/datasources /etc/grafana/provisioning/dashboards/json
  install -m 0644 "${SCRIPT_DIR}/provisioning/datasources/vwise-sqlite.yaml" /etc/grafana/provisioning/datasources/
  install -m 0644 "${SCRIPT_DIR}/provisioning/dashboards/vwise.yaml" /etc/grafana/provisioning/dashboards/
  install -m 0644 "${SCRIPT_DIR}/dashboards/"*.json /etc/grafana/provisioning/dashboards/json/

  python3 -c '
import os, pathlib
tmpl = pathlib.Path(os.environ["TMPL"]).read_text(encoding="utf-8")
rendered = tmpl.replace("${GRAFANA_ADMIN_USER}", os.environ.get("GRAFANA_ADMIN_USER", "vwise-admin"))
rendered = rendered.replace("${GRAFANA_ADMIN_PASSWORD}", os.environ["GRAFANA_ADMIN_PASSWORD"])
pathlib.Path("/etc/grafana/grafana.ini").write_text(rendered, encoding="utf-8")
' TMPL="${SCRIPT_DIR}/grafana.ini.tmpl"
  chown root:grafana /etc/grafana/grafana.ini
  chmod 0640 /etc/grafana/grafana.ini
  usermod -aG vwise grafana || true
  systemctl enable --now grafana-server
  systemctl restart grafana-server
else
  echo "+ install provisioning YAML and 5 dashboard JSON files"
  echo "+ render /etc/grafana/grafana.ini (mode 0640 root:grafana) without echoing password"
  echo "+ systemctl enable --now grafana-server"
fi

echo "Done (DRY_RUN=${DRY_RUN}). Access via IAP tunnel: http://127.0.0.1:3000"

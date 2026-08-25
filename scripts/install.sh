#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# CLM automation installer for Linux hosts.
#
# Installs the package into a dedicated virtualenv, lays down the config/state/
# log directories with safe permissions, drops a `clm` launcher on PATH, and
# installs the systemd service + timer. Idempotent: safe to re-run for upgrades.
#
# Usage:  sudo ./scripts/install.sh
# -----------------------------------------------------------------------------
set -euo pipefail

PREFIX="${PREFIX:-/opt/clm}"
CONFIG_DIR="/etc/clm"
STATE_DIR="/var/lib/clm"
LOG_DIR="/var/log/clm"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "This installer must run as root (it writes to /etc, /var, /opt)." >&2
  exit 1
fi

echo "==> Creating directories"
install -d -m 0755 "${CONFIG_DIR}"
install -d -m 0700 "${STATE_DIR}"      # holds the account key
install -d -m 0750 "${LOG_DIR}"
install -d -m 0750 "${CONFIG_DIR}/hooks"

echo "==> Building virtualenv at ${PREFIX}"
python3 -m venv "${PREFIX}/venv"
"${PREFIX}/venv/bin/pip" install --upgrade pip >/dev/null
"${PREFIX}/venv/bin/pip" install "${SRC_DIR}" >/dev/null

echo "==> Installing 'clm' launcher to /usr/bin/clm"
cat > /usr/bin/clm <<EOF
#!/usr/bin/env bash
exec "${PREFIX}/venv/bin/clm" "\$@"
EOF
chmod 0755 /usr/bin/clm

if [[ ! -f "${CONFIG_DIR}/clm-config.yaml" ]]; then
  echo "==> Installing example config (edit before first run!)"
  install -m 0640 "${SRC_DIR}/config/clm-config.example.yaml" "${CONFIG_DIR}/clm-config.yaml"
fi

echo "==> Installing systemd units"
install -m 0644 "${SRC_DIR}/deploy/systemd/clm.service" /etc/systemd/system/clm.service
install -m 0644 "${SRC_DIR}/deploy/systemd/clm.timer" /etc/systemd/system/clm.timer
systemctl daemon-reload
systemctl enable --now clm.timer

cat <<EOF

Done. Next steps:
  1. Edit ${CONFIG_DIR}/clm-config.yaml (start with the Let's Encrypt STAGING URL).
  2. Put any secrets in ${CONFIG_DIR}/clm.env (chmod 600), referenced by *_env keys.
  3. Validate:  clm --config ${CONFIG_DIR}/clm-config.yaml validate-config
  4. Dry run :  clm --config ${CONFIG_DIR}/clm-config.yaml run --dry-run
  5. First run: clm --config ${CONFIG_DIR}/clm-config.yaml run
  The timer (clm.timer) now runs the check twice daily.
EOF

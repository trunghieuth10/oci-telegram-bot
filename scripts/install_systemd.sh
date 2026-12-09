#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/oci-telegram-bot}"
SERVICE_NAME="teleoci-bot.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo ./scripts/install_systemd.sh)."
  exit 1
fi

if ! id -u teleoci >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin teleoci
fi

mkdir -p "${APP_DIR}"
cp -r "${SCRIPT_DIR}/." "${APP_DIR}/"
bash "${APP_DIR}/scripts/setup_venv.sh"

chown -R teleoci:teleoci "${APP_DIR}"
chmod 600 "${APP_DIR}/.env"

cp "${APP_DIR}/deploy/systemd/${SERVICE_NAME}" "/etc/systemd/system/${SERVICE_NAME}"
systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl restart "${SERVICE_NAME}"

echo "Installed and started ${SERVICE_NAME}. Check logs with: journalctl -u ${SERVICE_NAME} -f"

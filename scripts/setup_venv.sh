#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "[1/4] Creating isolated Python virtual environment at ${VENV_DIR}..."
"${PYTHON_BIN}" -m venv "${VENV_DIR}"

echo "[2/4] Upgrading pip and installing runtime dependencies..."
"${VENV_DIR}/bin/pip" install --upgrade pip
"${VENV_DIR}/bin/pip" install -r "${PROJECT_DIR}/requirements.txt"
"${VENV_DIR}/bin/pip" install -e "${PROJECT_DIR}" --no-deps

echo "[3/4] Preparing data directory and .env file..."
mkdir -p "${PROJECT_DIR}/data"
if [ ! -f "${PROJECT_DIR}/.env" ]; then
  cp "${PROJECT_DIR}/.env.example" "${PROJECT_DIR}/.env"
  echo "Created .env from .env.example. Please set BOT_TOKEN, VAULT_MASTER_KEY, and ADMIN_USER_IDS."
fi

echo "[4/4] Setup complete. Test manually with:"
echo "  set -a && source ${PROJECT_DIR}/.env && set +a && ${VENV_DIR}/bin/python -m oci_bot.main"

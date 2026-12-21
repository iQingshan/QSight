#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "[QSight] Python 3.11+ not found. Please install Python first." >&2
  exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
  echo "[QSight] Creating virtual environment..."
  "$PYTHON_BIN" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -e .
fi

if [ ! -f ".env" ]; then
  cp .env.example .env
  echo "[QSight] Created .env from .env.example. Edit it before production use."
fi

HOST="${QS_HOST_BIND:-127.0.0.1}"
PORT="${QS_PORT:-8787}"
echo "[QSight] Starting on http://${HOST}:${PORT}"
exec .venv/bin/python -m qsight --host "$HOST" --port "$PORT"

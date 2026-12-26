#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -x ".venv/bin/python" ]; then
  echo "[setup] Creating virtual environment in .venv..."
  python3 -m venv .venv
  echo "[setup] Installing dependencies from requirements.txt..."
  .venv/bin/python -m pip install --upgrade pip -q
  .venv/bin/python -m pip install -r requirements.txt
fi

exec .venv/bin/python run.py

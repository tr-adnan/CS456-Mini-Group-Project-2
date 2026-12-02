#!/bin/sh
# One-command setup + run for macOS and Linux: ./run.sh
# Creates a virtual environment on first run, installs dependencies, then starts the app.
# Extra arguments are passed to app.py (for example: ./run.sh --reset).
set -e
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi
if [ ! -x venv/bin/python ]; then
  echo "Creating virtual environment..."
  "$PY" -m venv venv
fi
venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
exec venv/bin/python app.py "$@"

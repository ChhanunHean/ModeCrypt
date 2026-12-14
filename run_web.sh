#!/bin/bash
# Launch the local ModeCrypt web console (authorized targets only).
#
# Usage:
#   ./run_web.sh                 # http://127.0.0.1:8000/
#   ./run_web.sh --port 8080
#   ./run_web.sh --no-browser

set -euo pipefail
cd "$(dirname "$0")"

export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
exec "${PYTHON:-python3}" web_app.py "$@"

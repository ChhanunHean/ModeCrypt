#!/bin/bash
# Start the deliberately vulnerable local GCM lab (authorized demos only).
#
# Usage:
#   ./run_gcm_lab.sh                  # http://127.0.0.1:8070/
#   ./run_gcm_lab.sh --port 8071
#   ./run_gcm_lab.sh --tag-bytes 4

set -euo pipefail
cd "$(dirname "$0")"

export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
exec "${PYTHON:-python3}" -m modecrypt.labs.gcm_lab "$@"

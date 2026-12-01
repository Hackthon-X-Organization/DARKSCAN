#!/usr/bin/env bash
#
# DARKSCAN — local launcher (used by the desktop entry).
#
# Runs DARKSCAN from /opt/darkscan/venv. Refuses to run as root.

set -euo pipefail

INSTALL_DIR="/opt/darkscan"
VENV_DIR="${INSTALL_DIR}/venv"

if [[ $EUID -eq 0 ]]; then
    echo "[!] DARKSCAN must not be run as root." >&2
    exit 1
fi

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
    echo "[!] DARKSCAN is not installed. Run install.sh first." >&2
    exit 1
fi

exec "${VENV_DIR}/bin/python" "${INSTALL_DIR}/run.py" "$@"

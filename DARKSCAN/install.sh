#!/usr/bin/env bash
#
# DARKSCAN — Kali Linux installer
# Idempotent: safe to rerun. Never runs the GUI as root.
#
# Steps:
#   1. Detect Linux distribution.
#   2. Check Python 3.10+.
#   3. Check required system dependencies.
#   4. Create /opt/darkscan and copy application files.
#   5. Create a Python virtual environment.
#   6. Install Python dependencies into the venv.
#   7. Install application assets (icon, desktop entry).
#   8. Create the `darkscan` terminal command.
#   9. Set appropriate permissions.
#  10. Display installation results.

set -euo pipefail

APP_NAME="darkscan"
APP_PRETTY="DARKSCAN"
INSTALL_DIR="/opt/darkscan"
VENV_DIR="${INSTALL_DIR}/venv"
BIN_LINK="/usr/local/bin/darkscan"
DESKTOP_FILE="/usr/share/applications/darkscan.desktop"
ICON_DIR="/usr/share/icons/hicolor/256x256/apps"

# Must NOT be root when the GUI starts, but installation itself needs root
# to write under /opt and /usr/share. We use sudo for those steps if needed.

if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo -E bash "$0" "$@"
    else
        echo "[!] Install requires root to write under /opt and /usr/share." >&2
        echo "[!] Re-run as root or install sudo." >&2
        exit 1
    fi
fi

echo "=========================================="
echo "  $APP_PRETTY — Kali Linux installer"
echo "=========================================="

# ----- 1. Detect distribution -----
echo "[1/10] Detecting distribution…"
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    DISTRO="${ID:-unknown}"
    echo "      Detected: $DISTRO (${PRETTY_NAME:-})"
else
    DISTRO="unknown"
    echo "      /etc/os-release not found — continuing anyway."
fi

# ----- 2. Check Python -----
echo "[2/10] Checking Python…"
if ! command -v python3 >/dev/null 2>&1; then
    echo "      Python3 not found. Installing…"
    apt-get update -y
    apt-get install -y python3 python3-venv python3-pip python3-dev
fi
PY_VER=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)
if [[ $PY_MAJOR -lt 3 ]] || { [[ $PY_MAJOR -eq 3 ]] && [[ $PY_MINOR -lt 10 ]]; }; then
    echo "      ERROR: Python 3.10+ required, found $PY_VER." >&2
    exit 1
fi
echo "      Python $PY_VER OK."

# ----- 3. System dependencies -----
echo "[3/10] Checking system dependencies…"
NEEDED_PKGS=()
for pkg in python3-venv python3-pip pkg-config libgl1 libxkbcommon0 libdbus-1-3 \
           libegl1 libfontconfig1 libxrender1 libxcb-cursor0 xvfb; do
    if ! dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
        NEEDED_PKGS+=("$pkg")
    fi
done
if [[ ${#NEEDED_PKGS[@]} -gt 0 ]]; then
    echo "      Installing: ${NEEDED_PKGS[*]}"
    apt-get update -y
    apt-get install -y "${NEEDED_PKGS[@]}"
else
    echo "      All system dependencies already installed."
fi

# ----- 4. Copy application files -----
echo "[4/10] Installing application files to ${INSTALL_DIR}…"
mkdir -p "$INSTALL_DIR"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "$SCRIPT_DIR/run.py" ]]; then
    echo "      ERROR: run.py not found next to install.sh." >&2
    echo "      Run this script from the DARKSCAN project root." >&2
    exit 1
fi
# Copy everything except dev/local artifacts.
rsync -a --delete \
    --exclude '__pycache__' \
    --exclude '*.pyc' \
    --exclude '.pytest_cache' \
    --exclude '.mypy_cache' \
    --exclude 'venv' \
    --exclude '.venv' \
    --exclude '.git' \
    --exclude 'tests/fixtures/projects' \
    "$SCRIPT_DIR"/ "$INSTALL_DIR"/
echo "      Files copied."

# ----- 5. Virtual environment -----
echo "[5/10] Creating virtual environment…"
if [[ ! -d "$VENV_DIR" ]]; then
    python3 -m venv "$VENV_DIR"
fi
echo "      venv at $VENV_DIR"

# ----- 6. Python dependencies -----
echo "[6/10] Installing Python dependencies…"
"$VENV_DIR/bin/pip" install --upgrade pip wheel >/dev/null 2>&1 || true
"$VENV_DIR/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"
echo "      Python dependencies installed."

# ----- 7. Application assets -----
echo "[7/10] Installing assets (icon + desktop entry)…"
mkdir -p "$ICON_DIR"
if [[ -f "${INSTALL_DIR}/assets/icon.png" ]]; then
    cp "${INSTALL_DIR}/assets/icon.png" "${ICON_DIR}/darkscan.png"
    chmod 0644 "${ICON_DIR}/darkscan.png"
fi
# Also install a 48x48 fallback if provided.
if [[ -d "${INSTALL_DIR}/assets/icons" ]]; then
    find "${INSTALL_DIR}/assets/icons" -name 'darkscan-*.png' | while read -r icn; do
        size=$(basename "$icn" | sed -n 's/darkscan-\([0-9]*\)x[0-9]*.png/\1/p')
        if [[ -n "$size" ]]; then
            tgt_dir="/usr/share/icons/hicolor/${size}x${size}/apps"
            mkdir -p "$tgt_dir"
            cp "$icn" "${tgt_dir}/darkscan.png"
            chmod 0644 "${tgt_dir}/darkscan.png"
        fi
    done
fi

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=DARKSCAN
GenericName=Application Security Intelligence
Comment=Advanced Code Analysis. Vulnerability Detection. Security Intelligence.
Exec=${INSTALL_DIR}/launch.sh
Icon=darkscan
Terminal=false
Categories=Development;Security;
Keywords=security;scanner;vulnerability;sast;static-analysis;
EOF
chmod 0644 "$DESKTOP_FILE"

# Refresh icon cache if gtk-update-icon-cache exists.
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f /usr/share/icons/hicolor 2>/dev/null || true
fi
# Update desktop database.
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications 2>/dev/null || true
fi
echo "      Desktop entry installed."

# ----- 8. Create launcher + terminal command -----
echo "[8/10] Creating launch.sh and `darkscan` command…"
cat > "${INSTALL_DIR}/launch.sh" <<EOF
#!/usr/bin/env bash
# Wrapper that runs DARKSCAN as the invoking user (never as root).
if [[ \$EUID -eq 0 ]]; then
    echo "[!] DARKSCAN must not be run as root. Re-run as your normal user." >&2
    exit 1
fi
exec "${VENV_DIR}/bin/python" "${INSTALL_DIR}/run.py" "\$@"
EOF
chmod 0755 "${INSTALL_DIR}/launch.sh"

ln -sf "${INSTALL_DIR}/launch.sh" "$BIN_LINK"
chmod 0755 "$BIN_LINK"
echo "      Terminal command: darkscan"

# ----- 9. Permissions -----
echo "[9/10] Setting permissions…"
chown -R root:root "$INSTALL_DIR"
find "$INSTALL_DIR" -type d -exec chmod 0755 {} \;
find "$INSTALL_DIR" -type f -exec chmod 0644 {} \;
# Re-enable execute bits on scripts.
for exe in "$INSTALL_DIR/run.py" "$INSTALL_DIR/launch.sh" \
           "$INSTALL_DIR/install.sh" "$INSTALL_DIR/uninstall.sh"; do
    [[ -f "$exe" ]] && chmod 0755 "$exe"
done
echo "      Permissions set."

# ----- 10. Summary -----
echo "[10/10] Done."
echo
echo "=========================================="
echo "  $APP_PRETTY installed successfully."
echo "=========================================="
echo
echo "  Launch from terminal:    darkscan"
echo "  Launch from Kali menu:   Applications → Development → DARKSCAN"
echo "                           (or Applications → Security → DARKSCAN)"
echo
echo "  User data:               ~/.local/share/darkscan/"
echo "  Reports:                 ~/.local/share/darkscan/reports/"
echo "  Logs:                    ~/.local/share/darkscan/logs/"
echo
echo "  To uninstall:            sudo ${INSTALL_DIR}/uninstall.sh"
echo

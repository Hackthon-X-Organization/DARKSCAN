#!/usr/bin/env bash
#
# DARKSCAN — uninstaller
#
# Removes:
#   - /opt/darkscan application directory.
#   - /usr/local/bin/darkscan symlink.
#   - /usr/share/applications/darkscan.desktop desktop entry.
#   - installed icon(s).
#
# Optionally (after explicit confirmation) removes user data under
# ~/.local/share/darkscan/. This NEVER deletes source project files.

set -euo pipefail

APP_NAME="darkscan"
INSTALL_DIR="/opt/darkscan"
BIN_LINK="/usr/local/bin/darkscan"
DESKTOP_FILE="/usr/share/applications/darkscan.desktop"

if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo -E bash "$0" "$@"
    else
        echo "[!] Uninstall requires root." >&2
        exit 1
    fi
fi

echo "=========================================="
echo "  DARKSCAN — uninstaller"
echo "=========================================="
echo

echo "This will remove:"
echo "  - $INSTALL_DIR"
echo "  - $BIN_LINK"
echo "  - $DESKTOP_FILE"
echo "  - icons under /usr/share/icons/hicolor/*/apps/darkscan.png"
echo
echo "Source project files you have scanned in the past will NOT be touched."
echo

read -r -p "Proceed with uninstall? [y/N] " ans
if [[ ! "$ans" =~ ^[Yy]$ ]]; then
    echo "Aborted."
    exit 0
fi

echo "[1/4] Removing application files…"
rm -rf "$INSTALL_DIR"
echo "      Removed $INSTALL_DIR"

echo "[2/4] Removing terminal command…"
rm -f "$BIN_LINK"
echo "      Removed $BIN_LINK"

echo "[3/4] Removing desktop entry + icons…"
rm -f "$DESKTOP_FILE"
find /usr/share/icons -name 'darkscan.png' -delete 2>/dev/null || true
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications 2>/dev/null || true
fi
echo "      Removed desktop entry + icons"

echo "[4/4] User data…"
USER_DATA="${HOME}/.local/share/darkscan"
if [[ -d "$USER_DATA" ]]; then
    echo "  User data is present at: $USER_DATA"
    echo "  This contains scan history, databases, reports and logs."
    read -r -p "Delete user data too? [y/N] " ans2
    if [[ "$ans2" =~ ^[Yy]$ ]]; then
        rm -rf "$USER_DATA"
        echo "      Removed $USER_DATA"
    else
        echo "      User data kept at $USER_DATA"
    fi
fi

echo
echo "=========================================="
echo "  DARKSCAN uninstalled."
echo "=========================================="

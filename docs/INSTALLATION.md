# DARKSCAN — Installation Guide

## System requirements

- Kali Linux (or any Debian-based Linux with GTK and Qt 6 support).
- Python 3.10 or newer (Python 3.11+ recommended because `tomllib` is
  stdlib).
- ~150 MB free disk space for the application + virtual environment.
- A display (X11 or Wayland). The GUI cannot run headless.

## Install

```bash
unzip DARKSCAN_KALI_LINUX.zip
cd DARKSCAN
chmod +x install.sh
./install.sh
```

The installer will:

1. Detect your distribution via `/etc/os-release`.
2. Check Python 3.10+.
3. Install missing system packages (`python3-venv`, `python3-pip`, Qt 6
   runtime libraries, Xvfb for headless testing) via `apt-get`.
4. Copy the application to `/opt/darkscan`.
5. Create a Python virtual environment at `/opt/darkscan/venv`.
6. Install Python dependencies (`PySide6`, `reportlab`, `Jinja2`).
7. Install the application icon at
   `/usr/share/icons/hicolor/256x256/apps/darkscan.png`.
8. Create a desktop entry at `/usr/share/applications/darkscan.desktop`
   (`Categories=Development;Security;`).
9. Create the `/usr/local/bin/darkscan` symlink.
10. Set permissions so the GUI never runs as root.

The installer is **idempotent**: you can re-run it safely.

## Launch

- From the **Kali Linux Applications menu**: look under Development or
  Security for **DARKSCAN**.
- From a terminal:

  ```bash
  darkscan
  ```

- From the desktop entry's Exec (used by the menu):

  ```sh
  /opt/darkscan/launch.sh
  ```

`launch.sh` refuses to run as root and forwards all arguments to `run.py`.

## Headless / CLI mode

For CI pipelines or scripts that don't need the GUI:

```bash
darkscan --cli /path/to/project --profile standard --report-dir ./reports
```

Outputs JSON and SARIF reports to `--report-dir`. The scan record and
findings are still persisted to the SQLite database at
`~/.local/share/darkscan/darkscan.db`.

## Optional external scanners

DARKSCAN detects these tools at runtime. None are required, but installing
them unlocks more rules:

| Tool         | Install command                                            |
|--------------|------------------------------------------------------------|
| Bandit       | `pip install bandit`  (or `sudo apt install bandit`)       |
| Semgrep      | `pip install semgrep`                                       |
| Ruff         | `pip install ruff`                                          |
| ESLint       | `npm install -g eslint`                                     |
| Gitleaks     | https://github.com/gitleaks/gitleaks/releases              |
| OSV Scanner  | https://github.com/google/osv-scanner/releases             |

DARKSCAN will never install them for you. Use the **Scanner Tools** page
inside the app to see which are detected and their versions.

## User data

| Path                                  | Purpose                                  |
|---------------------------------------|------------------------------------------|
| `~/.local/share/darkscan/darkscan.db` | SQLite database (scans + findings)       |
| `~/.local/share/darkscan/reports/`    | Default output directory for reports     |
| `~/.local/share/darkscan/logs/`       | Rotating log files                       |

You can change the database path, report directory and log directory in the
**Settings** page.

## Troubleshooting

### The GUI does not start

- Run `darkscan` from a terminal to see the error message.
- If you see `Could not load the Qt platform plugin "xcb"`, install the
  Qt 6 runtime libraries: `sudo apt install libgl1 libxkbcommon0
  libdbus-1-3 libegl1 libfontconfig1 libxrender1 libxcb-cursor0`.
- If you see `cannot connect to X server`, make sure `DISPLAY` is set
  (X11) or that you are running in a graphical session (Wayland).

### The app refuses to launch as root

This is intentional. The desktop application should never run as root.
Use your normal user account. If you absolutely must run scans as root
(in a container, for example), use the CLI mode:

```bash
sudo darkscan --cli /path/to/project
```

### A scanner reports "unavailable" in the GUI

That scanner is not installed on PATH. Use the **Scanner Tools** page to
see the install hint for each missing tool.

### Reports are not being written

Check the **Output directory** in the **Security Reports** page. The
directory must be writable by your user. Logs are written to
`~/.local/share/darkscan/logs/darkscan.log`.

### Database is locked

This happens if two DARKSCAN instances are open at once. Close one and
retry. SQLite supports concurrent reads but only one writer at a time.

## Uninstall

```bash
sudo /opt/darkscan/uninstall.sh
```

The uninstaller removes `/opt/darkscan`, the `/usr/local/bin/darkscan`
symlink, the desktop entry and the icons. It will optionally (after an
explicit confirmation) remove user data at `~/.local/share/darkscan/`.

Uninstalling **never** deletes any source project files you have scanned.

## Reinstall / upgrade

Re-extract the new DARKSCAN archive and re-run `./install.sh`. The
installer is idempotent and will overwrite the previous installation. User
data in `~/.local/share/darkscan/` is preserved.

---

## What changed in 1.0.1

- No new mandatory Python dependencies. Python 3.10 installs now work
  correctly (the `tomli` polyfill is used when `tomllib` is unavailable).
- Git is an OPTIONAL external tool: it is only used by the deep-profile git
  history secret scan and is skipped gracefully when missing.
- Optional external scanners (bandit, semgrep, ruff, eslint, gitleaks,
  osv-scanner) remain optional; every scan reports which engines actually
  ran. A missing tool never fails the scan.
- Nothing about the install process, directory layout, launch scripts or
  user-data locations changed. Existing databases from 1.0.0 keep working
  without migration.

# DARKSCAN test fixtures

This directory contains intentionally vulnerable AND secure code samples
used by the pytest suite under `tests/`. DO NOT copy these files into a
real project — they exist only to validate DARKSCAN's detection rules.

- `vulnerable.py`  — a Python file with many obvious security issues.
- `secure.py`      — a Python file with the same intent but safer patterns.
- `vulnerable.js`  — a JavaScript file with XSS / SQL injection patterns.
- `Dockerfile.bad` — a Dockerfile that runs as root.
- `requirements.bad.txt` — a requirements file with a known-vulnerable pin.

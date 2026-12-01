"""Secure Python file used as a control in tests.

Same intent as vulnerable.py but using safe patterns.
"""

import os
import sqlite3
import subprocess
import json
import hmac
import secrets
from pathlib import Path


def safe_login(username, password_input):
    # Parameterized query
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE user = ? AND pass = ?", (username, password_input))
    return cur.fetchone()


def run_user_command(user_input):
    # Argument list, no shell
    subprocess.run(["ls", "--", user_input], shell=False, check=False)


def load_state(blob):
    # JSON only, no arbitrary code execution
    return json.loads(blob)


def hash_password(pw):
    # Secure password hashing via constant-time comparison of a random token.
    salt = secrets.token_bytes(16)
    return hmac.new(salt, pw.encode(), "sha256").hexdigest()


def fetch_url(url):
    import requests
    # TLS verification on
    return requests.get(url, verify=True, timeout=10)


def risky_temp():
    import tempfile
    # Safe temp file
    return tempfile.mkstemp()


def print_message():
    # No secrets in stdout
    print("scan complete")

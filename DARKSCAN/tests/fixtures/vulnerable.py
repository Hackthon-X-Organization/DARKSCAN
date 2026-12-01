"""Intentionally vulnerable Python file used by tests.

DO NOT COPY INTO A REAL PROJECT.
"""

import os
import pickle
import hashlib
import subprocess
import yaml
import requests

# Hardcoded credentials (CWE-798)
password = "supersecretpassword123"
api_key = "sk-1234567890abcdef1234567890abcdef"
AWS_SECRET_ACCESS_KEY = "DarkScanAwsSecretKeyFixtureValue12345678"

# AWS access key in code
AWS_ACCESS_KEY = "AKIADARKSCANTESTKEY1"


def bad_login(username, password_input):
    # SQL injection (CWE-89)
    import sqlite3
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE user='{username}' AND pass='{password_input}'"
    cur.execute(query)
    return cur.fetchone()


def run_user_command(user_input):
    # Command injection (CWE-78)
    os.system(f"echo {user_input}")
    subprocess.run(f"ls {user_input}", shell=True)


def load_state(blob):
    # Insecure deserialization (CWE-502)
    return pickle.loads(blob)


def parse_yaml(data):
    # Insecure YAML load (CWE-502)
    return yaml.load(data)


def hash_password(pw):
    # Weak hash (CWE-327)
    return hashlib.md5(pw.encode()).hexdigest()


def fetch_url(url):
    # TLS verification disabled (CWE-295)
    return requests.get(url, verify=False)


def risky_temp():
    # Insecure temp file (CWE-377)
    import tempfile
    return tempfile.mktemp()


def debug_app():
    # Flask debug mode (CWE-489)
    from flask import Flask
    app = Flask(__name__)
    app.run(debug=True, host="0.0.0.0")


def eval_user_input(expr):
    # Use of eval (CWE-95)
    return eval(expr)


def chmod_everyone():
    # World-writable permission (CWE-732)
    os.chmod("/tmp/data", 0o777)


def print_password():
    secret = "AKIADARKSCANTESTKEY1"
    print(f"password={password}")


def race_condition(path):
    # TOCTOU (CWE-367)
    if os.path.exists(path):
        with open(path) as fh:
            return fh.read()

"""Regression tests for the v1.2.1 fix round.

1. Attack surface: tls_inspection crashed with "not enough values to unpack
   (expected 2, got 1)" on any live TLS certificate — the certificate
   RDNSequence shape was mis-unpacked when extracting commonName. Mocked at
   the socket/ssl layer so no network is used.
2. Sidebar collapse: the in-panel Collapse button vanished together with the
   panel, leaving no way to reopen it. A rail button outside the sidebar now
   reopens it; this pins that behavior.
"""

import os
import sys

import pytest

PROJECT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from darkscan.scanner import attack_surface as asmod  # noqa: E402

FAKE_CERT = {
    "subject": (
        (("commonName", "hackthon.store"),),
        (("organizationName", "Test Org"),),
    ),
    "issuer": (
        (("countryName", "US"),),
        (("commonName", "R3"),),
    ),
    "notAfter": "Jan 01 00:00:00 2030 GMT",
    "subjectAltName": (
        ("DNS", "hackthon.store"),
        ("DNS", "www.hackthon.store"),
    ),
}


class _FakeTls:
    def __init__(self):
        self._cert = FAKE_CERT

    def getpeercert(self):
        return self._cert

    def version(self):
        return "TLSv1.3"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeCtx:
    def wrap_socket(self, sock, server_hostname=None):
        return _FakeTls()


def test_tls_inspection_extracts_cn_from_real_cert_shape(monkeypatch):
    """The pre-fix code raised ValueError('not enough values to unpack
    (expected 2, got 1)') on every live TLS certificate."""
    monkeypatch.setattr(asmod.socket, "create_connection",
                        lambda *a, **k: _FakeSock())
    monkeypatch.setattr(asmod.ssl, "create_default_context", lambda: _FakeCtx())
    findings, info = asmod.tls_inspection("hackthon.store")
    assert info["subject_cn"] == "hackthon.store"
    assert info["issuer_cn"] == "R3"
    assert info["protocol"] == "TLSv1.3"
    assert info["days_to_expiry"] > 0


def test_assess_domain_completes_on_resolvable_domain(monkeypatch):
    """assess_domain must not raise while inspecting TLS (the user-visible
    'Attack surface assessment failed' error). DNS and HTTP paths are mocked
    offline; only the TLS fix behavior is asserted."""
    import json as _json

    monkeypatch.setattr(asmod.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(asmod, "which", lambda cmd: None)
    monkeypatch.setattr(asmod.socket, "create_connection",
                        lambda *a, **k: _FakeSock())
    monkeypatch.setattr(asmod.ssl, "create_default_context", lambda: _FakeCtx())

    class _Resp:
        headers = {"Server": "nginx", "X-Powered-By": "Test"}
        status = 200

        def read(self, n=-1):
            return b""

        def getcode(self):
            return self.status

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(asmod.urllib.request, "urlopen",
                        lambda req, timeout=0, context=None: _Resp())
    monkeypatch.setattr(
        asmod, "security_header_checks", lambda *a, **k: [])
    monkeypatch.setattr(asmod, "cookie_checks", lambda *a, **k: [])
    findings, inventory = asmod.assess_domain("hackthon.store", authorized=True)
    assert inventory["tls"]["subject_cn"] == "hackthon.store"
    assert isinstance(findings, list)
    assert _json.dumps(inventory.get("http", {}))  # JSON-serializable


def test_sidebar_reopen_after_collapse(qapp=None):
    """Collapse must leave a clickable rail button that reopens the panel."""
    try:
        from PySide6.QtWidgets import QApplication
    except Exception:
        pytest.skip("PySide6 unavailable")
    from darkscan.config import Settings
    from darkscan.database import Database
    from darkscan.main import MainWindow

    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="darkscan_sidebar_")
    os.environ["XDG_DATA_HOME"] = tmpdir
    app = QApplication.instance() or QApplication(sys.argv)

    win = MainWindow(Settings(), Database(os.path.join(tmpdir, "t.db")))
    win.show()
    app.processEvents()
    assert win.sidebar.isVisible()
    assert not win.expand_rail_btn.isVisible()

    win.toggle_sidebar()
    app.processEvents()
    assert not win.sidebar.isVisible()
    assert win.expand_rail_btn.isVisible(), \
        "reopen rail must be visible while the sidebar is collapsed"

    win.expand_rail_btn.click()
    app.processEvents()
    assert win.sidebar.isVisible(), "clicking the rail must reopen the sidebar"
    assert not win.expand_rail_btn.isVisible()
    win.close()

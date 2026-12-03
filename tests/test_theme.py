"""Regression tests: theme system (additive in v1.1)."""

import re

import pytest

from darkscan.gui import theme
from darkscan.gui.theme import ThemeManager


def test_build_qss_dark_uses_original_colors():
    qss = theme.build_qss(theme.THEME_DARK)
    # The dark palette must use exactly the colors of the original 1.0.x sheet.
    assert "#0a0e14" in qss  # background
    assert "#00ff88" in qss  # accent
    assert "#131922" in qss  # surface


def test_build_qss_light_differs():
    dark = theme.build_qss(theme.THEME_DARK)
    light = theme.build_qss(theme.THEME_LIGHT)
    assert dark != light
    assert "#f2f4f8" in light
    assert "#00995c" in light


def test_no_unresolved_tokens_outside_comments():
    qss = theme.build_qss(theme.THEME_DARK) + theme.build_qss(theme.THEME_LIGHT)
    # ${token} must be replaced everywhere except inside the header comment.
    body = "\n".join(line for line in qss.splitlines() if not line.strip().startswith("*")
                     and not line.strip().startswith("/*"))
    assert not re.search(r"\$\{[a-z_0-9]+\}", body), "unresolved style tokens remain"


def test_palettes_have_identical_token_sets():
    dark = set(theme.PALETTES[theme.THEME_DARK])
    light = set(theme.PALETTES[theme.THEME_LIGHT])
    assert dark == light
    assert len(dark) >= 20


def test_severity_color_maps_all_severities():
    for sev in ("critical", "high", "medium", "low", "informational"):
        color = theme.severity_color(theme.THEME_DARK, sev)
        assert color.startswith("#")


def test_theme_manager_persists_choice(tmp_path):
    from darkscan.database import Database

    db = Database(str(tmp_path / "t.db"))
    mgr = ThemeManager(db=db, settings=None)
    assert mgr.current == theme.THEME_DARK  # default

    class FakeApp:
        def __init__(self):
            self.stylesheet = None

        def setStyleSheet(self, qss):
            self.stylesheet = qss

    app = FakeApp()
    mgr.set_theme(app, theme.THEME_LIGHT)
    assert mgr.current == theme.THEME_LIGHT
    assert db.get_setting("ui.theme") == theme.THEME_LIGHT
    assert "#f2f4f8" in app.stylesheet

    # A fresh manager loads the persisted choice
    mgr2 = ThemeManager(db=db, settings=None)
    assert mgr2.current == theme.THEME_LIGHT


def test_theme_toggle_roundtrip(tmp_path):
    db = Database = __import__("darkscan.database", fromlist=["Database"]).Database(str(tmp_path / "t.db"))
    mgr = ThemeManager(db=db)
    first = mgr.toggle(None)
    second = mgr.toggle(None)
    assert {first, second} == {theme.THEME_DARK, theme.THEME_LIGHT}


def test_unknown_theme_rejected(tmp_path):
    db = __import__("darkscan.database", fromlist=["Database"]).Database(str(tmp_path / "t.db"))
    mgr = ThemeManager(db=db)
    with pytest.raises(ValueError):
        mgr.set_theme(None, "does-not-exist")

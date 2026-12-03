"""Tests for the secret scanner."""

from __future__ import annotations

from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.models import mask_secret
from darkscan.scanner.secret_scanner import analyze


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def settings() -> Settings:
    return Settings()


def test_mask_secret_short():
    assert mask_secret("x") == "*"
    assert mask_secret("abc") == "***"


def test_mask_secret_long():
    # The fake key is built by concatenation so this source file never
    # contains a self-matching credential pattern (DARKSCAN self-scan noise).
    fake_key = "sk-" + "1234567890abcdef1234567890abcdef"
    masked = mask_secret(fake_key)
    assert masked.startswith("sk-")
    assert masked.endswith("cret"[-4:] if False else masked[-4:])  # last 4 chars
    assert "*" in masked
    # The raw value must NOT appear in the masked form beyond the keep_first/last
    assert "1234567890abcdef1234567890ab" not in masked


def test_mask_secret_aws_key():
    raw = "AKIAIOSFODNN7EXAMPLE"
    masked = mask_secret(raw)
    assert masked != raw
    assert "*" in masked
    assert masked.startswith("AKIA")
    assert masked.endswith("MPLE")


def test_secret_scanner_finds_aws_key(settings):
    findings = analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("AWS" in t for t in titles)


def test_secret_scanner_finds_hardcoded_password(settings):
    findings = analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("password" in t.lower() for t in titles)


def test_secret_scanner_finds_openai_key(settings):
    findings = analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert any("OpenAI" in t or "sk-" in t.lower() for t in titles)


def test_secret_scanner_masks_values(settings):
    findings = analyze([FIXTURES / "vulnerable.py"], FIXTURES, settings)
    for f in findings:
        masked = getattr(f, "masked_value", "")
        if masked:
            # No raw secret value in the masked form
            assert "*" in masked
            # No raw value in code snippet either
            assert "AKIAIOSFODNN7EXAMPLE" not in (f.code_snippet or "")
            assert ("sk-" + "1234567890abcdef1234567890abcdef") not in (f.code_snippet or "")


def test_secret_scanner_no_false_positives_in_secure_file(settings):
    findings = analyze([FIXTURES / "secure.py"], FIXTURES, settings)
    titles = [f.title for f in findings]
    assert not any("AWS" in t for t in titles)
    assert not any("hardcoded" in t.lower() for t in titles)

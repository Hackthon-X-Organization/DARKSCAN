"""Tests for git history secret scanning (deleted-secret detection).

These tests create a real temporary git repository, commit a secret, delete
it in a second commit, and verify DARKSCAN still finds it in history with a
masked value. Skipped automatically when git is not installed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from darkscan.config import Settings
from darkscan.scanner import git_history

pytestmark = pytest.mark.skipif(
    subprocess.run(["which", "git"], capture_output=True).returncode != 0,
    reason="git is not installed",
)

FAKE_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    proj = tmp_path / "repo"
    proj.mkdir()
    _git("init", "-q", cwd=proj)
    _git("config", "user.email", "test@example.com", cwd=proj)
    _git("config", "user.name", "Test", cwd=proj)
    # Commit 1: secret present
    (proj / "config.py").write_text(f'github_token = "{FAKE_TOKEN}"\n')
    _git("add", ".", cwd=proj)
    _git("commit", "-qm", "add config", cwd=proj)
    # Commit 2: secret removed from the working tree (but history keeps it)
    (proj / "config.py").write_text("github_token = os.environ['GITHUB_TOKEN']\nimport os\n")
    _git("add", ".", cwd=proj)
    _git("commit", "-qm", "remove secret", cwd=proj)
    return proj


def test_is_available_in_repo(repo):
    assert git_history.is_available(repo)


def test_history_scan_finds_deleted_secret(repo):
    findings = git_history.analyze(repo, Settings())
    matches = [f for f in findings if f.secret_type == "GITHUB-PAT"]
    assert matches, "the deleted secret must be found in git history"
    f = matches[0]
    # The raw value must never appear anywhere on the finding.
    assert FAKE_TOKEN not in (f.code_snippet or "")
    assert FAKE_TOKEN not in f.description
    assert FAKE_TOKEN not in f.technical_explanation
    assert "*" in getattr(f, "masked_value", "")
    assert "(git history)" == f.file_path


def test_history_findings_mention_commit_reference(repo):
    findings = git_history.analyze(repo, Settings())
    assert findings
    assert any("commit" in (f.description or "").lower() for f in findings)


def test_non_repo_raises_gracefully(tmp_path):
    plain = tmp_path / "notarepo"
    plain.mkdir()
    with pytest.raises(RuntimeError):
        git_history.analyze(plain, Settings())

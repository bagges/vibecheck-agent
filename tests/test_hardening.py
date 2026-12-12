import os
import sys

import pytest

from vibecheck.core.config import Manifest
from vibecheck.core.context import Context
from vibecheck.scanners import base


def _symlink(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")


def test_context_never_reads_through_symlinks(tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("AWS_SECRET_ACCESS_KEY=leak")
    repo = tmp_path / "repo"
    repo.mkdir()
    _symlink(secret, repo / "README.md")
    (repo / "docs").mkdir()
    ctx = Context(repo_path=repo, manifest=Manifest())
    assert ctx.find_root_file("readme") is None
    assert ctx.read(repo / "README.md") == ""
    (repo / "real.md").write_text("hello")
    assert ctx.read(repo / "real.md") == "hello"


def test_scanner_env_drops_credentials(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "x")
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setenv("OPENROUTER_API_KEY", "x")
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/tmp/trivy")
    env = base.scanner_env()
    assert not {"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN",
                "OPENROUTER_API_KEY"} & set(env)  # fmt: skip
    assert env["TRIVY_CACHE_DIR"] == "/tmp/trivy" and "PATH" in {k.upper() for k in env}


def test_scanner_deadline(monkeypatch):
    monkeypatch.setattr(base.shutil, "which", lambda _: sys.executable)
    base.set_deadline(2)
    try:
        with pytest.raises(base.ScannerUnavailable, match="budget"):
            base.run_scanner("python", ["-c", "pass"])
    finally:
        base.set_deadline(None)


@pytest.mark.parametrize("bad", ["o/r\n", "o/r/x"])
def test_slug_pattern_is_anchored(bad):
    from vibecheck import github

    assert not github.SLUG.match(bad)

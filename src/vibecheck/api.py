"""Stable API for programs that embed vibecheck, such as a web service.

Only the names in `__all__` are public. They change only with a new `API_VERSION`; every other
module is internal and may change in any release.

    from vibecheck import api

    slug = api.parse_github_repo("https://github.com/octocat/Spoon-Knife")
    report = api.scan_github(slug, "d0dd1f61b33d64e29d8bc1372a94ef6a2fee76a9",
                             time_budget_seconds=600)
    html, pdf = api.render_html(report), api.render_pdf(report)
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from vibecheck import __version__
from vibecheck.core.models import CheckResult, Finding, Report, Score, Severity, Status, Verdict
from vibecheck.github import RepoTooLarge
from vibecheck.report.render import POWERED_BY, PdfUnavailable
from vibecheck.report.render import to_html as render_html
from vibecheck.report.render import to_pdf as render_pdf

API_VERSION = 1

__all__ = [
    "API_VERSION", "POWERED_BY", "CheckResult", "Finding", "PdfUnavailable", "RepoTooLarge",
    "Report", "Score", "Severity", "Status", "Verdict", "__version__", "llm_model_id",
    "parse_github_repo", "render_html", "render_pdf", "scan_github",
]  # fmt: skip

_PART = r"[A-Za-z0-9_.-]{1,100}"
_SLUG = re.compile(rf"({_PART})/({_PART})")
_URL = re.compile(rf"https://github\.com/({_PART})/({_PART}?)(?:\.git)?/?")


def parse_github_repo(text: str) -> str | None:
    """'owner/name' for a GitHub slug or https://github.com URL, else None.

    Stricter than the CLI: never treats the input as a local path, and rejects '.', '..' and
    names starting with '-', so the result is safe to pass to git and to put in URLs.
    """
    text = (text or "").strip()
    m = _URL.fullmatch(text) or _SLUG.fullmatch(text)
    if not m:
        return None
    owner, name = m.group(1), m.group(2)
    if any(p in (".", "..") or p.startswith("-") for p in (owner, name)):
        return None
    return f"{owner}/{name}"


def _config_path(config_path: str | Path | None) -> Path | None:
    path = config_path or os.environ.get("VIBECHECK_CONFIG")
    return Path(path) if path else None


def scan_github(
    repo: str,
    commit: str,
    *,
    config_path: str | Path | None = None,
    clone_depth: int = 100,
    max_clone_mb: int | None = None,
    time_budget_seconds: float | None = None,
    use_llm: bool | None = None,
    github_token: str | None = None,
    private: bool = False,
) -> Report:
    """Clone `repo` at the exact `commit` and run every check. Report-only.

    `config_path` is the org config (default: env VIBECHECK_CONFIG). `time_budget_seconds`
    caps the total scanner time. Raises RepoTooLarge, ValueError (bad input) or RuntimeError
    (clone failed).

    `github_token` reads a private repository (explicit, never taken from the environment's
    scope); `private=True` also keeps the code out of external searches (GitHub/CNCF).
    """
    from vibecheck.core.config import load_org_config
    from vibecheck.scanners.base import set_deadline
    from vibecheck.service import ScanOptions, scan

    slug = parse_github_repo(repo)
    if not slug:
        raise ValueError(f"not a GitHub repository: {repo!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("commit must be a full 40-character SHA")
    opts = ScanOptions(
        org=load_org_config(_config_path(config_path)), ref=commit, use_llm=use_llm,
        clone_depth=clone_depth, max_clone_mb=max_clone_mb,
        github_token=github_token, private=private,
    )  # fmt: skip
    set_deadline(time_budget_seconds)
    try:
        return scan(slug, opts)
    finally:
        set_deadline(None)


def llm_model_id(config_path: str | Path | None = None) -> str | None:
    """Model that sees repository content under this config, or None if the LLM is off."""
    from vibecheck.core.config import load_org_config

    org = load_org_config(_config_path(config_path))
    return (org.model.model_id or "unknown model") if org.llm_enabled else None


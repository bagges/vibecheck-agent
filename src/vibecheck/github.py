"""Clone repositories and read GitHub metadata (read-only)."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from vibecheck.core.context import GitHubInfo
from vibecheck.netsafe import open_https

SLUG = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
REF = re.compile(r"^[A-Za-z0-9_./-]+$")


def parse_slug(target: str) -> str | None:
    """Return 'owner/name' for a GitHub slug or URL, else None (e.g. a local path)."""
    if m := URL.match(target):
        return m.group(1)
    if SLUG.match(target) and not Path(target).exists():
        return target
    return None


def token() -> str | None:
    if t := os.environ.get("GITHUB_TOKEN"):
        return t
    if shutil.which("gh"):
        proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
        return proc.stdout.strip() or None
    return None


def _auth_args(tok: str | None) -> list[str]:
    if not tok:
        return []
    basic = base64.b64encode(f"x-access-token:{tok}".encode()).decode()
    return ["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"]


@contextmanager
def clone(slug: str, ref: str | None = None, depth: int = 500):
    """Shallow-clone into a temp dir that is removed afterwards. Token never goes in the URL."""
    if ref and not REF.match(ref):
        raise ValueError(f"invalid ref: {ref!r}")
    with tempfile.TemporaryDirectory(prefix="vibecheck-") as tmp:
        dest = Path(tmp) / "repo"
        cmd = ["git", *_auth_args(token()), "clone", "--depth", str(depth)]
        if ref:
            cmd += ["--branch", ref]
        cmd += ["--", f"https://github.com/{slug}.git", str(dest)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed: {proc.stderr.strip().splitlines()[-1:]}")
        yield dest


def fetch_info(slug: str) -> GitHubInfo | None:
    """Repo metadata via the GitHub REST API. Returns None if it cannot be read."""

    def get(path: str) -> dict | None:
        req = urllib.request.Request(
            f"https://api.github.com/{path}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "vibecheck"},
        )
        if tok := token():
            req.add_header("Authorization", f"Bearer {tok}")
        try:
            with open_https(req, 20) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError, ValueError):
            return None

    repo = get(f"repos/{slug}")
    if not repo:
        return None
    branch = get(f"repos/{slug}/branches/{repo['default_branch']}")
    return GitHubInfo(
        slug=slug,
        default_branch=repo.get("default_branch"),
        archived=repo.get("archived"),
        visibility=repo.get("visibility"),
        branch_protected=branch.get("protected") if branch else None,
    )


def read_default_branch_file(repo: Path, default_branch: str | None, name: str) -> str | None:
    """Read `name` from the default branch, so a scanned PR/branch cannot waive its own findings."""
    if not default_branch or not REF.match(default_branch):
        return None
    fetch = subprocess.run(
        ["git", *_auth_args(token()), "-C", str(repo), "fetch", "--depth", "1", "origin",
         default_branch],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    if fetch.returncode != 0:
        return None
    show = subprocess.run(
        ["git", "-C", str(repo), "show", f"FETCH_HEAD:{name}"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    return show.stdout if show.returncode == 0 else None

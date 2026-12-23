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

SLUG = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?\Z")
REF = re.compile(r"^[A-Za-z0-9_./-]+\Z")
SHA = re.compile(r"^[0-9a-f]{40}\Z")


def parse_slug(target: str) -> str | None:
    """Return 'owner/name' for a GitHub slug or URL, else None (e.g. a local path)."""
    if m := URL.match(target):
        return m.group(1)
    if SLUG.match(target) and not Path(target).exists():
        return target
    return None


def _env_token() -> str | None:
    return token()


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


# Hardening for cloning untrusted repos: symlinks become plain files (a link to
# /proc/self/environ must not be readable through the checkout), no system/global git config,
# no prompts, no LFS or other filters, no submodules.
_SAFE_GIT = ["-c", "core.symlinks=false", "-c", "protocol.file.allow=never",
             "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=",
             "-c", "filter.lfs.required=false"]  # fmt: skip


def git_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "LANG", "LC_ALL",
            "SSL_CERT_FILE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")  # fmt: skip
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_LFS_SKIP_SMUDGE="1")  # fmt: skip
    return env


def _git(cmd: list[str], what: str) -> None:
    proc = subprocess.run(
        ["git", *_SAFE_GIT, *cmd], capture_output=True, text=True, timeout=600, check=False,
        env=git_env(),
    )  # fmt: skip
    if proc.returncode != 0:
        raise RuntimeError(f"git {what} failed: {proc.stderr.strip().splitlines()[-1:]}")


def _size_mb(path: Path) -> float:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink()) / 1e6


@contextmanager
def clone(slug: str, ref: str | None = None, depth: int = 500, max_mb: int | None = None,
          token: str | None = None):
    """Shallow-clone into a temp dir that is removed afterwards. Token never goes in the URL.

    `token` is an explicit access token (private repositories); default: the environment's.
    It is passed to git as a one-off `-c` option, so it is not written to the clone's config.
    """
    if ref and not REF.match(ref):
        raise ValueError(f"invalid ref: {ref!r}")
    with tempfile.TemporaryDirectory(prefix="vibecheck-") as tmp:
        dest = Path(tmp) / "repo"
        url = f"https://github.com/{slug}.git"
        auth = _auth_args(token or _env_token())
        if ref and SHA.match(ref):  # an exact commit cannot be passed to `clone --branch`
            _git(["init", "-q", str(dest)], "init")
            _git(["-C", str(dest), "remote", "add", "origin", url], "remote")
            _git([*auth, "-C", str(dest), "fetch", "-q", "--depth", str(depth), "origin", ref],
                 "fetch")  # fmt: skip
            _git(["-C", str(dest), "checkout", "-q", "--detach", "FETCH_HEAD"], "checkout")
        else:
            cmd = [*auth, "clone", "-q", "--depth", str(depth), "--no-recurse-submodules"]
            if ref:
                cmd += ["--branch", ref]
            _git([*cmd, "--", url, str(dest)], "clone")
        if max_mb and _size_mb(dest) > max_mb:
            raise RepoTooLarge(f"repository checkout is larger than {max_mb} MB")
        yield dest


class RepoTooLarge(RuntimeError):
    pass

def fetch_info(slug: str, token: str | None = None) -> GitHubInfo | None:
    """Repo metadata via the GitHub REST API. Returns None if it cannot be read."""

    def get(path: str) -> dict | None:
        req = urllib.request.Request(
            f"https://api.github.com/{path}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "vibecheck"},
        )
        if tok := token or _env_token():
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
    # GitHub shows an organisation's default SECURITY.md (in its `.github` repo) on every repo.
    owner = slug.split("/", 1)[0]
    org_policy = next(
        (f"{owner}/.github/{p}" for p in ("SECURITY.md", ".github/SECURITY.md")
         if get(f"repos/{owner}/.github/contents/{p}")),
        None,
    )
    return GitHubInfo(
        slug=slug,
        default_branch=repo.get("default_branch"),
        archived=repo.get("archived"),
        visibility=repo.get("visibility"),
        owner_type=(repo.get("owner") or {}).get("type"),
        branch_protected=branch.get("protected") if branch else None,
        org_security_policy=org_policy,
    )


def read_default_branch_file(
    repo: Path, default_branch: str | None, name: str, token: str | None = None
) -> str | None:
    """Read `name` from the default branch, so a scanned PR/branch cannot waive its own findings."""
    if not default_branch or not REF.match(default_branch) or default_branch.startswith("-"):
        return None
    remote = subprocess.run(
        ["git", "-C", str(repo), "remote", "get-url", "origin"],
        capture_output=True, text=True, check=False, timeout=30, env=git_env(),
    )  # fmt: skip
    url = remote.stdout.strip()
    if remote.returncode != 0 or not url or url.startswith("-"):
        return None
    # Fetch into a separate, throw-away repository. `fetch --depth 1` into the scanned clone moves
    # its shallow boundary to the fetched tip, which is usually the scanned commit itself: the
    # history then shrinks to one commit and gitleaks, contributors and activity see only that.
    with tempfile.TemporaryDirectory(prefix="vibecheck-cfg-") as tmp:
        def git(*args: str, auth: bool = False, timeout: int = 60) -> subprocess.CompletedProcess[str]:
            extra = _auth_args(token or _env_token()) if auth else []
            return subprocess.run(
                ["git", *_SAFE_GIT, *extra, "--git-dir", tmp, *args],
                capture_output=True, text=True, check=False, timeout=timeout, env=git_env(),
            )  # fmt: skip

        if git("init", "-q", "--bare", tmp).returncode != 0:
            return None
        fetch = git("fetch", "-q", "--depth", "1", url, default_branch, auth=True, timeout=120)
        if fetch.returncode != 0:
            return None
        show = git("show", f"FETCH_HEAD:{name}")
        return show.stdout if show.returncode == 0 else None

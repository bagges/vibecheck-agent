"""Everything a check may look at. Checks never touch the network or LLM directly."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from vibecheck.core.config import DuplicationConfig, Manifest
from vibecheck.core.models import Finding, Severity, Status

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "target", "dist", "build", ".venv", "venv",
    "__pycache__", ".gradle", ".idea", ".next",
}  # fmt: skip

LANGUAGE_MARKERS = {
    "java": ["pom.xml", "build.gradle", "build.gradle.kts"],
    "python": ["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
    "rust": ["Cargo.toml"],
    "typescript": ["tsconfig.json"],
    "javascript": ["package.json"],
    "go": ["go.mod"],
}


class LLM(Protocol):
    """Minimal interface the checks need. Implemented in vibecheck.agent.llm."""

    def ask[T: BaseModel](self, system: str, user: str, schema: type[T]) -> T: ...


@dataclass
class GitHubInfo:
    slug: str
    default_branch: str | None = None
    branch_protected: bool | None = None
    archived: bool | None = None
    visibility: str | None = None
    org_security_policy: str | None = None  # SECURITY.md in the owner's `.github` repository
    owner_type: str | None = None  # 'User' or 'Organization'


@dataclass
class Outcome:
    status: Status
    summary: str
    findings: list[Finding] = field(default_factory=list)
    # Raise the check's severity for this result (never lowers it), e.g. when the evidence is
    # much worse than the check usually means.
    severity: Severity | None = None


@dataclass
class Context:
    repo_path: Path
    manifest: Manifest
    languages: set[str] = field(default_factory=set)
    github: GitHubInfo | None = None
    llm: LLM | None = None
    duplication: DuplicationConfig = field(default_factory=DuplicationConfig)
    external_search: bool = True  # False for `confidential` apps: nothing derived from them leaves

    def files(self, max_bytes: int = 1_000_000):
        """Yield regular files below the repo, skipping vendored/build directories."""
        for path in self.repo_path.rglob("*"):
            rel = path.relative_to(self.repo_path)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= max_bytes:
                yield path

    def tracked_files(self) -> list[Path]:
        """Files committed to git (ignores local untracked/ignored files); falls back to a walk."""
        out = self.git("ls-files", "-z")
        if out is None:
            return list(self.files())
        paths = (self.repo_path / p for p in out.split("\0") if p)
        return [p for p in paths if p.is_file() and not p.is_symlink()]

    def find_root_file(self, *prefixes: str) -> Path | None:
        for path in sorted(self.repo_path.iterdir()):
            if (
                path.is_file()
                and not path.is_symlink()
                and any(path.name.lower().startswith(p.lower()) for p in prefixes)
            ):
                return path
        return None

    def is_inside(self, path: Path) -> bool:
        """True for a regular file inside the repo. A symlink in a scanned repo could point at
        /proc/self/environ or other host files, so no check may read through one."""
        if path.is_symlink() or not path.is_file():
            return False
        return path.resolve().is_relative_to(self.repo_path.resolve())

    def read(self, path: Path, limit: int = 50_000) -> str:
        if not self.is_inside(path):
            return ""
        with path.open(errors="replace") as fh:
            return fh.read(limit)

    def git(self, *args: str) -> str | None:
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.repo_path), *args],
                capture_output=True, text=True, timeout=60, check=False, env=_git_env(),
                stdin=subprocess.DEVNULL,  # some commands read stdin when it is not a terminal
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return None
        return proc.stdout if proc.returncode == 0 else None


def _git_env() -> dict[str, str]:
    from vibecheck.scanners.base import scanner_env

    return {**scanner_env(), "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def detect_languages(repo: Path) -> set[str]:
    found: set[str] = set()
    for path in repo.rglob("*"):
        rel = path.relative_to(repo)
        if any(part in SKIP_DIRS for part in rel.parts) or not path.is_file():
            continue
        for lang, markers in LANGUAGE_MARKERS.items():
            if path.name in markers:
                found.add(lang)
        if path.suffix in {".ts", ".tsx"}:
            found.add("typescript")
    # package.json alone means JS; tsconfig/.ts upgrades it to TypeScript.
    if "typescript" in found:
        found.discard("javascript")
    return found

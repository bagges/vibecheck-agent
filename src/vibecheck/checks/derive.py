"""Facts a repository tells without a `.vibecheck.yaml`: who owns it, and how to declare it."""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass

from vibecheck.checks.documentation import CONTACT, OWNER_WORDS, _docs_text
from vibecheck.core.context import Context

# Template leftovers are not owners ("Your Name <you@example.com>").
PLACEHOLDER = re.compile(
    r"^(your[ _.-]?(name|email)|name|author|authors?|unknown|todo|tbd|n/?a|me|admin|root|user|"
    r"username|none)$|example\.(com|org|net)|\byour[\w.-]*@|@your",
    re.IGNORECASE,
)
HANDLE = re.compile(r"(?:^|\s)(@[\w./-]+|[\w.+-]+@[\w-]+\.[\w.-]+)")


@dataclass
class Owner:
    name: str
    source: str
    strong: bool = True  # False: only the GitHub account, nobody named as accountable


def _clean(value: object) -> str | None:
    """A person or team from a package field ('Name <mail> (url)' or {name, email}), if real."""
    if isinstance(value, dict):
        value = value.get("name") or value.get("email")
    if not isinstance(value, str):
        return None
    text = re.sub(r"\s*[(<].*$", "", value).strip() or value.strip()
    if not text or PLACEHOLDER.search(text) or PLACEHOLDER.search(value):
        return None
    return text[:80]


def _names(values: object) -> list[str]:
    items = values if isinstance(values, list) else [values]
    return [n for v in items if (n := _clean(v))][:3]


def _codeowners(ctx: Context) -> Owner | None:
    for rel in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        path = ctx.repo_path / rel
        if not path.is_file():
            continue
        found: list[str] = []
        for line in ctx.read(path).splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                for handle in HANDLE.findall(" ".join(line.split()[1:])):
                    if handle not in found and not PLACEHOLDER.search(handle):
                        found.append(handle)
        if found:
            return Owner(", ".join(found[:3]), rel)
    return None


def _package_metadata(ctx: Context) -> Owner | None:
    def load(name: str) -> object | None:
        path = ctx.repo_path / name
        if not path.is_file():
            return None
        try:
            text = ctx.read(path, limit=200_000)
            return json.loads(text) if name.endswith(".json") else tomllib.loads(text)
        except (ValueError, tomllib.TOMLDecodeError):
            return None

    pkg = load("package.json")
    if isinstance(pkg, dict):
        names = _names(pkg.get("maintainers") or []) + _names(pkg.get("author"))
        if names:
            return Owner(", ".join(dict.fromkeys(names)), "package.json")
    project = load("pyproject.toml")
    if isinstance(project, dict):
        meta = project.get("project") or {}
        poetry = (project.get("tool") or {}).get("poetry") or {}
        names = _names(meta.get("maintainers") or []) + _names(meta.get("authors") or [])
        names += _names(poetry.get("authors") or [])
        if names:
            return Owner(", ".join(dict.fromkeys(names)), "pyproject.toml")
    cargo = load("Cargo.toml")
    if isinstance(cargo, dict):
        names = _names((cargo.get("package") or {}).get("authors") or [])
        if names:
            return Owner(", ".join(names), "Cargo.toml")
    return None


def _readme(ctx: Context) -> Owner | None:
    lines = _docs_text(ctx)[0].splitlines()  # same rule as DOC-005
    for i, line in enumerate(lines):
        if OWNER_WORDS.search(line) and CONTACT.search("\n".join(lines[i : i + 2])):
            text = re.sub(r"[#*_`>|]+", " ", line)
            return Owner(" ".join(text.split())[:80] or "named in the README", "README")
    return None


BOTS = re.compile(r"\[bot\]|dependabot|renovate|github-actions", re.IGNORECASE)
REMOTE = re.compile(r"github\.com[:/]+([\w.-]+)/")


def _git_owner(ctx: Context) -> Owner | None:
    """Local scans have no GitHub metadata: use the remote's account, else the main author."""
    if (remote := ctx.git("remote", "get-url", "origin")) and (m := REMOTE.search(remote)):
        return Owner(f"{m.group(1)} (GitHub account)", "git remote", strong=False)
    authors = [a for a in (ctx.git("log", "-n", "200", "--format=%an") or "").splitlines()
               if a and not BOTS.search(a)]  # fmt: skip
    if authors:
        top = max(set(authors), key=authors.count)
        return Owner(f"{top} (most commits)", "git history", strong=False)
    return None


def find_owner(ctx: Context) -> Owner | None:
    """Most explicit source first. The GitHub account or git history alone is a weak answer:
    it identifies someone, but nobody has said who is accountable."""
    if ctx.manifest.owner:
        return Owner(ctx.manifest.owner, ".vibecheck.yaml")
    for source in (_codeowners, _package_metadata, _readme):
        if found := source(ctx):
            return found
    if ctx.github and "/" in ctx.github.slug:
        login = ctx.github.slug.split("/", 1)[0]
        kind = (ctx.github.owner_type or "account").lower()
        return Owner(f"{login} ({kind})", "GitHub account", strong=False)
    return _git_owner(ctx)


def manifest_hint(owner: str | None = None, classification: str = "internal") -> str:
    """One-line flow-style YAML to paste into .vibecheck.yaml (indented YAML breaks the report)."""
    who = owner or "<name, team or email>"
    return (
        "Add this to .vibecheck.yaml in the repository root: "
        f"manifest: {{owner: {who}, data_classification: {classification}}} "
        "(classification: public, internal, personal or confidential)"
    )

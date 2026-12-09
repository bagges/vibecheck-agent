"""Candidate sources for GOV-001: CNCF Landscape, GitHub search, internal catalogs."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

from vibecheck import github
from vibecheck.netsafe import open_https

CNCF_URL = "https://landscape.cncf.io/data/full.json"
CACHE_MAX_AGE_DAYS = 7

STOP = {
    "the", "and", "for", "with", "that", "this", "from", "into", "your", "you", "are", "can",
    "app", "application", "tool", "tools", "based", "using", "use", "simple", "easy", "new",
    "open", "source", "platform", "service", "services", "system", "manage", "management",
}  # fmt: skip


@dataclass
class Candidate:
    name: str
    url: str
    description: str
    source: str  # e.g. "CNCF graduated project", "github:12345 stars", "internal"
    context: str = ""  # category / subcategory, used for ranking
    score: float = 0.0


def tokens(text: str) -> set[str]:
    out = set()
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        if len(word) < 3 or word in STOP:
            continue
        out.add(word[:-1] if len(word) > 4 and word.endswith("s") else word)
    return out


def _ratio(needle: set[str], hay: set[str]) -> float:
    return len(needle & hay) / len(needle) if needle else 0.0


def rank(candidates: list[Candidate], keywords: list[str], limit: int) -> list[Candidate]:
    """Keyword overlap ranking. Name hits weigh most, then category, then description."""
    kws = [t for k in keywords if (t := tokens(k))]
    scored: list[Candidate] = []
    for c in candidates:
        name_t, ctx_t, desc_t = tokens(c.name), tokens(c.context), tokens(c.description)
        score = sum(3 * _ratio(k, name_t) + 2 * _ratio(k, ctx_t) + 2 * _ratio(k, desc_t) for k in kws)
        if score >= 1.5:
            scored.append(Candidate(**{**c.__dict__, "score": round(score, 2)}))
    return sorted(scored, key=lambda c: c.score, reverse=True)[:limit]


# ------------------------------------------------------------------------------ CNCF


def _cache_path(cache_dir: Path | None) -> Path:
    return (cache_dir or Path.home() / ".cache" / "vibecheck") / "cncf-landscape.json"


def _download_cncf() -> list[dict]:
    req = urllib.request.Request(CNCF_URL, headers={"User-Agent": "vibecheck"})
    with open_https(req, 60) as resp:
        items = json.load(resp)["items"]
    keep = ("name", "description", "category", "subcategory", "homepage_url", "maturity",
            "repositories")  # fmt: skip
    return [{k: i.get(k) for k in keep} for i in items]


def load_cncf(cache_dir: Path | None = None) -> list[Candidate]:
    """CNCF Landscape items (projects and products). Cached; a stale cache beats no data."""
    path = _cache_path(cache_dir)
    fresh = path.is_file() and time.time() - path.stat().st_mtime < CACHE_MAX_AGE_DAYS * 86400
    items: list[dict] | None = json.loads(path.read_text()) if fresh else None
    if items is None:
        try:
            items = _download_cncf()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(items))
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError):
            if not path.is_file():
                raise
            items = json.loads(path.read_text())
    result = []
    for i in items:
        repos = i.get("repositories") or []
        url = (repos[0].get("url") if repos else None) or i.get("homepage_url") or ""
        result.append(
            Candidate(
                name=i.get("name") or "",
                url=url,
                description=i.get("description") or "",
                source=f"CNCF {i['maturity']} project" if i.get("maturity") else "CNCF landscape",
                context=f"{i.get('category') or ''} {i.get('subcategory') or ''}",
            )
        )
    return result


# ---------------------------------------------------------------------------- GitHub


def sanitize_query(text: str) -> str:
    """Queries derive from untrusted repo text: drop everything that could be a search qualifier."""
    return re.sub(r"\s+", " ", re.sub(r"[^A-Za-z0-9 _.-]", " ", text)).strip()[:80]


def github_search(queries: list[str], per_query: int = 5) -> list[Candidate]:
    found: dict[str, Candidate] = {}
    for raw in queries:
        query = sanitize_query(raw)
        if not query:
            continue
        q = urllib.parse.quote(f"{query} in:name,description,readme archived:false fork:false")
        url = f"https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page={per_query}"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "vibecheck"}
        if tok := github.token():
            headers["Authorization"] = f"Bearer {tok}"
        with open_https(urllib.request.Request(url, headers=headers), 20) as r:
            for repo in json.load(r).get("items", []):
                found.setdefault(
                    repo["html_url"],
                    Candidate(
                        name=repo["full_name"],
                        url=repo["html_url"],
                        description=repo.get("description") or "",
                        source=f"github:{repo.get('stargazers_count', 0)} stars",
                    ),
                )
    return list(found.values())


# ---------------------------------------------------------------------------- internal


def load_internal(files: list[Path]) -> list[Candidate]:
    """Internal catalog: a YAML/JSON list (or {apps: [...]}) of {name, description, url, owner}."""
    result = []
    for path in files:
        data = yaml.safe_load(path.read_text())
        entries = data.get("apps", []) if isinstance(data, dict) else data or []
        for e in entries:
            owner = f" (owner: {e['owner']})" if e.get("owner") else ""
            result.append(
                Candidate(
                    name=str(e.get("name", "")),
                    url=str(e.get("url", "")),
                    description=f"{e.get('description', '')}{owner}",
                    source="internal",
                    context=str(e.get("category", "")),
                )
            )
    return result

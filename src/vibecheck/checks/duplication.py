"""GOV-001: is there already an application that offers the same features?

Flow: (1) the LLM derives a purpose and search terms from the README, (2) deterministic code
retrieves candidates from the CNCF Landscape, GitHub search and internal catalogs and ranks them,
(3) the LLM judges the overlap per candidate. The result is advice: it never fails the check.
"""

from __future__ import annotations

import urllib.error
from typing import Literal

from pydantic import BaseModel, Field

from vibecheck import catalog
from vibecheck.agent.prompts import SYSTEM_BASE, untrusted
from vibecheck.catalog import Candidate
from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status

MAX_CANDIDATES = 25
PER_SOURCE = {"cncf": 12, "internal": 8}


class AppProfile(BaseModel):
    purpose: str
    capabilities: list[str] = Field(default_factory=list, max_length=8)
    keywords: list[str] = Field(default_factory=list, max_length=10)
    search_queries: list[str] = Field(default_factory=list, max_length=3)


class OverlapItem(BaseModel):
    id: int
    level: Literal["same", "similar", "partial", "unrelated"]
    reason: str = ""


class OverlapJudgement(BaseModel):
    results: list[OverlapItem] = Field(default_factory=list)


def _gather(ctx: Context, profile: AppProfile) -> tuple[list[Candidate], list[str], list[str]]:
    """Returns (candidates, sources that worked, failure notes)."""
    cfg, found, used, errors = ctx.duplication, [], [], []

    def attempt(name: str, fn) -> None:
        try:
            found.extend(fn())
            used.append(name)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
            errors.append(f"{name} unavailable: {type(exc).__name__}")

    if cfg.cncf:
        attempt("CNCF Landscape", lambda: catalog.rank(
            catalog.load_cncf(cfg.cache_dir), profile.keywords, PER_SOURCE["cncf"]))  # fmt: skip
    if cfg.catalog_files:
        attempt("internal catalog", lambda: catalog.rank(
            catalog.load_internal(cfg.catalog_files), profile.keywords, PER_SOURCE["internal"]))  # fmt: skip
    if cfg.github and ctx.external_search:
        attempt("GitHub search", lambda: catalog.github_search(profile.search_queries))

    own = ctx.github.slug.lower() if ctx.github else None
    unique: dict[str, Candidate] = {}
    for c in found:
        if own and own in c.url.lower():
            continue
        unique.setdefault((c.url or c.name).lower(), c)
    return list(unique.values())[:MAX_CANDIDATES], used, errors


@register("existing_applications")
def existing_applications(ctx: Context) -> Outcome:
    assert ctx.llm is not None
    readme = ctx.find_root_file("README")
    if readme is None:
        return Outcome(Status.SKIPPED, "no README to derive the app's purpose from")

    tree = sorted(str(p.relative_to(ctx.repo_path)) for p in ctx.tracked_files())[:150]
    profile = ctx.llm.ask(
        SYSTEM_BASE,
        "Describe what this application does so that existing software with the same features "
        "can be found.\n\n"
        + untrusted("README", ctx.read(readme, 20_000))
        + "\n\n"
        + untrusted("FILE LIST", "\n".join(tree))
        + "\n\nReply with JSON: purpose (one sentence), capabilities (up to 8 short phrases), "
        "keywords (up to 10 terms a software catalog would use, e.g. 'secret management'), "
        "search_queries (up to 3 short plain-word GitHub search queries).",
        AppProfile,
    )

    candidates, used, errors = _gather(ctx, profile)
    if not used:
        return Outcome(Status.ERROR, "no candidate source reachable: " + "; ".join(errors))
    searched = ", ".join(used) + (f" ({'; '.join(errors)})" if errors else "")
    if not candidates:
        return Outcome(Status.PASS, f"no similar applications found. Searched: {searched}")

    listing = "\n".join(
        f"[{i}] {c.name} ({c.source}) {c.url}\n    {c.description[:300]}"
        for i, c in enumerate(candidates)
    )
    judgement = ctx.llm.ask(
        SYSTEM_BASE,
        "Decide for each candidate whether it already offers the features of the application "
        "under review. Levels: same = covers essentially all features; similar = covers the "
        "core purpose; partial = overlaps some features; unrelated. Judge only from the given "
        "descriptions. If unsure, choose the lower level.\n\n"
        + untrusted("APPLICATION UNDER REVIEW", profile.model_dump_json(indent=1))
        + "\n\n"
        + untrusted("CANDIDATES", listing)
        + '\n\nReply with JSON: {"results": [{"id": <number>, "level": "same|similar|partial|'
        'unrelated", "reason": "<max 25 words>"}]}',
        OverlapJudgement,
    )

    severity = {"same": Severity.MEDIUM, "similar": Severity.LOW, "partial": Severity.INFO}
    findings, strong = [], 0
    for item in sorted(judgement.results, key=lambda r: ["same", "similar", "partial"].index(r.level)
                       if r.level != "unrelated" else 9):  # fmt: skip
        if item.level == "unrelated" or not 0 <= item.id < len(candidates):
            continue  # unknown ids are ignored: the model cannot invent candidates
        c = candidates[item.id]
        strong += item.level in ("same", "similar")
        findings.append(Finding(
            title=f"{item.level}: {c.name} ({c.source})",
            severity=severity[item.level], location=c.url, detail=item.reason,
        ))  # fmt: skip
    findings = findings[:15]

    purpose = f"App purpose: {profile.purpose} Searched: {searched}."
    if strong:
        return Outcome(Status.NEEDS_REVIEW,
                       f"{strong} existing application(s) with same or similar features. {purpose}",
                       findings)  # fmt: skip
    return Outcome(Status.PASS, f"no same or similar application among {len(candidates)} candidates. "
                   f"{purpose}", findings)  # fmt: skip

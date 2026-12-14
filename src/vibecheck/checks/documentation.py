from __future__ import annotations

import json
import re
import urllib.error
from pathlib import Path

from pydantic import BaseModel

from vibecheck.agent.prompts import SYSTEM_BASE, untrusted
from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.netsafe import UnsafeURL, fetch_text

MIN_README_CHARS = 200


@register("readme_present")
def readme_present(ctx: Context) -> Outcome:
    readme = ctx.find_root_file("README")
    if readme is None:
        return Outcome(Status.FAIL, "no README")
    size = len(ctx.read(readme).strip())
    if size < MIN_README_CHARS:
        return Outcome(Status.FAIL, f"{readme.name} has only {size} characters")
    return Outcome(Status.PASS, f"{readme.name} present ({size} characters)")


class ReadmeAssessment(BaseModel):
    has_setup_instructions: bool
    has_usage_instructions: bool
    describes_data_handling: bool
    consistent_with_code: bool
    issues: list[str] = []


README_LIMIT = 20_000


@register("readme_quality")
def readme_quality(ctx: Context) -> Outcome:
    assert ctx.llm is not None
    readme = ctx.find_root_file("README")
    if readme is None:
        return Outcome(Status.SKIPPED, "no README to assess")
    tree = sorted(str(p.relative_to(ctx.repo_path)) for p in ctx.files())[:200]
    readme_text = ctx.read(readme, README_LIMIT)
    if readme.stat().st_size > README_LIMIT:
        readme_text += "\n[README cut here to fit the limit. The rest was not provided: do not report it as missing.]"
    user = (
        "Assess whether this README lets a new maintainer set up, run and operate the app, "
        "and whether it matches the repository contents.\n\n"
        + untrusted("README", readme_text)
        + "\n\n"
        + untrusted("FILE LIST", "\n".join(tree))
        + "\n\nReply with JSON: has_setup_instructions, has_usage_instructions, "
        "describes_data_handling, consistent_with_code (booleans) and issues (list of short strings)."
    )
    result = ctx.llm.ask(SYSTEM_BASE, user, ReadmeAssessment)
    findings = [Finding(title=i, severity=Severity.LOW) for i in result.issues]
    ok = (
        result.has_setup_instructions
        and result.has_usage_instructions
        and result.consistent_with_code
    )
    # LLM judgments never fail a check by themselves; they ask for a human look.
    status = Status.PASS if ok else Status.NEEDS_REVIEW
    return Outcome(status, "LLM assessment of README", findings)


@register("security_policy")
def security_policy(ctx: Context) -> Outcome:
    for rel in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"):
        if (ctx.repo_path / rel).is_file():
            return Outcome(Status.PASS, f"found {rel}")
    if ctx.github and ctx.github.org_security_policy:
        return Outcome(
            Status.PASS, f"found {ctx.github.org_security_policy} (organisation-wide policy)"
        )
    return Outcome(Status.FAIL, "no SECURITY.md (how to report vulnerabilities)")


OPS_DOC = re.compile(r"(architecture|runbook|operations|deploy|design|(?<![a-z])adr(?![a-z])|onboarding)", re.IGNORECASE)


@register("operations_docs")
def operations_docs(ctx: Context) -> Outcome:
    for path in ctx.tracked_files():
        rel = path.relative_to(ctx.repo_path)
        is_doc = path.suffix.lower() in {".md", ".rst", ".adoc", ".txt"} and rel != Path("README.md")
        if is_doc and OPS_DOC.search(str(rel)):
            return Outcome(Status.PASS, f"found {rel}")
    return Outcome(Status.FAIL, "no architecture, runbook, deployment or ADR documents")


# ------------------------------------------------------------------ owner and support

EMAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
HANDLE = r"(?<![\w@.])@[A-Za-z][\w-]+"
CONTACT = re.compile(rf"({EMAIL}|{HANDLE}|https?://\S+|\]\()", re.IGNORECASE)
CHANNEL = re.compile(
    r"\b(slack|teams|discord|matrix|zulip|mattermost|help ?desk|servicenow|jira|ticket|issues?|"
    r"on-?call|pager)\b",
    re.IGNORECASE,
)
OWNER_WORDS = re.compile(r"\b(owner|owned by|maintainers?|maintained by|responsible|team|author)\b", re.IGNORECASE)
SUPPORT_WORDS = re.compile(
    r"\b(support|help|contact|questions?|get in touch|reach us|report (a )?(bug|issue|problem))\b", re.IGNORECASE
)
DOC_FILES = ("README", "SUPPORT", "CONTRIBUTING")


def _docs_text(ctx: Context) -> tuple[str, bool]:
    """Concatenated text of README/SUPPORT/CONTRIBUTING, and whether a SUPPORT file exists."""
    texts, has_support_file = [], False
    for rel in ("SUPPORT.md", ".github/SUPPORT.md", "docs/SUPPORT.md"):
        if (ctx.repo_path / rel).is_file():
            has_support_file = True
            texts.append(ctx.read(ctx.repo_path / rel))
    for prefix in DOC_FILES:
        if (f := ctx.find_root_file(prefix)) and prefix != "SUPPORT":
            texts.append(ctx.read(f))
    return "\n".join(texts), has_support_file


@register("owner_support_documented")
def owner_support_documented(ctx: Context) -> Outcome:
    text, has_support_file = _docs_text(ctx)
    lines = text.splitlines()

    owner = any(
        OWNER_WORDS.search(line) and CONTACT.search("\n".join(lines[i : i + 2]))
        for i, line in enumerate(lines)
    )
    support = has_support_file and bool(CONTACT.search(text))
    support = support or any(
        SUPPORT_WORDS.search(line)
        and (m := "\n".join(lines[i : i + 4]))
        and (CONTACT.search(m) or CHANNEL.search(m))
        for i, line in enumerate(lines)
    )

    findings = []
    if not owner:
        findings.append(Finding(
            title="Documentation does not name an owner or maintaining team with a contact",
            severity=Severity.MEDIUM,
            detail="Add e.g. 'Owner: Team X (team-x@example.com)' to the README.",
        ))  # fmt: skip
    if not support:
        findings.append(Finding(
            title="Documentation does not say how to get support",
            severity=Severity.MEDIUM,
            detail="Add a 'Support' section with a channel (email, chat, issue tracker or ticket link).",
        ))  # fmt: skip
    if findings:
        return Outcome(Status.FAIL, "; ".join(f.title for f in findings), findings)
    return Outcome(Status.PASS, "owner and support channel are documented")


WEB_FRAMEWORKS = {
    "react", "react-dom", "vue", "next", "nuxt", "svelte", "@sveltejs/kit", "@angular/core",
    "astro", "solid-js", "preact", "gatsby", "@remix-run/react",
}  # fmt: skip
UI_SUFFIXES = {".html", ".htm", ".tsx", ".jsx", ".vue", ".svelte", ".astro", ".hbs", ".ejs",
               ".njk", ".jinja", ".jinja2", ".erb", ".mustache", ".twig"}  # fmt: skip
NOT_UI_DIRS = {"docs", "doc", "coverage", "htmlcov", "test", "tests", "__tests__", "e2e"}
WEB_SUPPORT = re.compile(
    r"(mailto:|href=[\"'][^\"']*(support|contact|help|kontakt|hilfe)|>\s*(support|contact( us)?|help|"
    r"kontakt|hilfe)\b|\bsupport@|help ?desk)",
    re.IGNORECASE,
)
WEB_OWNER = re.compile(
    r"(impressum|imprint|legal notice|operated by|provided by|owned by|maintained by|published by|"
    r"about us|&copy;|\u00a9|\bcopyright\b)",
    re.IGNORECASE,
)


def _web_sources(ctx: Context) -> tuple[bool, str]:
    """(app has a web UI, concatenated UI source text)."""
    chunks: list[str] = []
    has_web = False
    for path in ctx.tracked_files():
        rel = path.relative_to(ctx.repo_path)
        if path.name == "package.json":
            try:
                pkg = json.loads(ctx.read(path))
            except ValueError:
                continue
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            has_web = has_web or bool(WEB_FRAMEWORKS & deps.keys())
        elif path.suffix in UI_SUFFIXES and not (NOT_UI_DIRS & set(rel.parts[:-1])):
            has_web = True
            chunks.append(ctx.read(path, 200_000))
    return has_web, "\n".join(chunks)


@register("web_owner_support")
def web_owner_support(ctx: Context) -> Outcome:
    has_web, ui_text = _web_sources(ctx)
    homepage = ctx.manifest.homepage
    if not has_web and not homepage:
        return Outcome(Status.NOT_APPLICABLE, "no web UI detected and no manifest.homepage")

    sources, notes = ["repository UI sources"] if ui_text else [], []
    if homepage:
        try:
            ui_text += "\n" + fetch_text(homepage)
            sources.append("live homepage")
        except (UnsafeURL, urllib.error.URLError, OSError, ValueError) as exc:
            notes.append(f"homepage not checked: {exc}")

    support, owner = bool(WEB_SUPPORT.search(ui_text)), bool(WEB_OWNER.search(ui_text))
    findings = []
    if not owner:
        findings.append(Finding(
            title="Web page does not identify its owner/operator (e.g. imprint, 'operated by')",
            severity=Severity.MEDIUM,
        ))  # fmt: skip
    if not support:
        findings.append(Finding(
            title="Web page has no visible support or contact link",
            severity=Severity.MEDIUM,
        ))  # fmt: skip
    findings += [Finding(title=n, severity=Severity.INFO) for n in notes]
    if not sources:
        return Outcome(Status.NEEDS_REVIEW, "; ".join(notes) or "no web content to inspect", findings)
    if not (owner and support):
        missing = " and ".join(n for n, ok in (("owner", owner), ("support", support)) if not ok)
        return Outcome(Status.FAIL, f"{missing} missing on web page "
                       f"(checked: {', '.join(sources)})", findings)  # fmt: skip
    return Outcome(Status.PASS, f"owner and support found (checked: {', '.join(sources)})", findings)

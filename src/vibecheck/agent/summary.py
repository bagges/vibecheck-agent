from __future__ import annotations

from pydantic import BaseModel

from vibecheck.agent.prompts import SYSTEM_BASE
from vibecheck.core.context import LLM
from vibecheck.core.models import Report, Status


class Summary(BaseModel):
    summary: str


def summarize(report: Report, llm: LLM) -> str:
    """Short executive summary. Only scanner/check output goes in, not repository text."""
    lines = [
        f"- {r.check_id} [{r.severity}] {r.status}: {r.title} - {r.summary}"
        for r in report.results
        if r.status in (Status.FAIL, Status.NEEDS_REVIEW, Status.ERROR)
    ]
    user = (
        f"Verdict: {report.verdict}. Write a summary of at most 120 words for the app owner: "
        "what blocks approval and what to fix first. Do not invent findings.\n\n"
        + ("\n".join(lines) or "No open findings.")
        + '\n\nReply with JSON: {"summary": "..."}'
    )
    return llm.ask(SYSTEM_BASE, user, Summary).summary


class CoverageComment(BaseModel):
    comment: str


def comment_on_coverage(report: Report, llm: LLM) -> str | None:
    """2-3 sentence comment on NIS2 / CRA / ISO 27001 coverage. Only the computed table goes in."""
    lines = []
    for fw in report.coverage:
        counts: dict[str, int] = {}
        for c in fw.controls:
            counts[c.status.value] = counts.get(c.status.value, 0) + 1
        gaps = [f"{c.control} ({c.title or c.status.value})" for c in fw.controls if c.status.value in ("gap", "needs_review")]
        lines.append(f"- {fw.name}: {counts}; open: {', '.join(gaps) or 'none'}")
    if not lines:
        return None
    user = (
        "Below is the evidence coverage of automated repository checks per framework. Write 2 or 3 "
        "sentences for the app owner on how well the evidence supports NIS2, the Cyber Resilience "
        "Act and ISO/IEC 27001, and what to fix first. Use wording like 'evidence supports' or "
        "'gaps against'. Never say the app is compliant or certified; most obligations (processes, "
        "risk assessment, conformity assessment) cannot be seen in a repository, and controls "
        "marked no_automated_check or not_evaluated are unknown. Do not invent findings.\n\n"
        + "\n".join(lines)
        + '\n\nReply with JSON: {"comment": "..."}'
    )
    return llm.ask(SYSTEM_BASE, user, CoverageComment).comment

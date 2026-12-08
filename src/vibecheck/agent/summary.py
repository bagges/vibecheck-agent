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

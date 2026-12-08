from __future__ import annotations

from vibecheck.core.models import Report, Status

ICON = {
    Status.PASS: "PASS", Status.FAIL: "FAIL", Status.NEEDS_REVIEW: "REVIEW",
    Status.NOT_APPLICABLE: "n/a", Status.WAIVED: "WAIVED", Status.DISABLED: "disabled",
    Status.SKIPPED: "skipped", Status.ERROR: "ERROR",
}  # fmt: skip


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(report: Report) -> str:
    out = [
        f"# vibecheck report: {report.app}",
        "",
        f"**Verdict: {report.verdict.value}**",
        "",
        f"- Commit: `{report.commit or 'unknown'}`",
        f"- Generated: {report.generated_at:%Y-%m-%d %H:%M UTC}",
        f"- Frameworks: {', '.join(report.frameworks) or 'none'}",
        f"- Languages: {', '.join(report.languages) or 'none detected'}",
        f"- Policy version: `{report.policy_version}`, tool version: {report.tool_version}",
        "- LLM: "
        + (f"{report.llm.provider} / {report.llm.model_id}" if report.llm else "not used"),
        "",
    ]
    if report.summary:
        out += ["## Summary", "", report.summary, ""]
    if report.warnings:
        out += ["## Warnings", "", *[f"- {w}" for w in report.warnings], ""]

    out += ["## Results", "", "| ID | Check | Severity | Status | Summary |", "|---|---|---|---|---|"]
    for r in report.results:
        summary = r.summary or r.note or ""
        out.append(
            f"| {r.check_id} | {_cell(r.title)} | {r.severity.value} | {ICON[r.status]} "
            f"| {_cell(summary)} |"
        )

    waived = [r for r in report.results if r.status in (Status.WAIVED, Status.DISABLED) and r.note]
    if waived:
        out += ["", "## Waived or disabled checks", ""]
        out += [f"- **{r.check_id}** ({r.status.value}): {r.note}" for r in waived]

    detailed = [r for r in report.results if r.findings]
    if detailed:
        out += ["", "## Findings", ""]
        for r in detailed:
            out += [f"### {r.check_id} {r.title}", ""]
            for f in r.findings:
                where = f" (`{f.location}`)" if f.location else ""
                detail = f": {f.detail}" if f.detail else ""
                out.append(f"- [{f.severity.value}] {f.title}{where}{detail}")
            out.append("")
    return "\n".join(out) + "\n"

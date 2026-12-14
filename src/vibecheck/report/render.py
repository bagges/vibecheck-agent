from __future__ import annotations

import html

from vibecheck.core.coverage import COVERAGE_DISCLAIMER
from vibecheck.core.models import Report, Score, Status

ICON = {
    Status.PASS: "PASS", Status.FAIL: "FAIL", Status.NEEDS_REVIEW: "REVIEW",
    Status.NOT_APPLICABLE: "n/a", Status.WAIVED: "WAIVED", Status.DISABLED: "disabled",
    Status.SKIPPED: "skipped", Status.ERROR: "ERROR",
}  # fmt: skip


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _coverage_markdown(report: Report) -> list[str]:
    if not report.coverage:
        return []
    out = ["", "## Regulatory coverage (indicative)", "", f"_{COVERAGE_DISCLAIMER}_", ""]
    if report.coverage_comment:
        out += [report.coverage_comment, ""]
    for fw in report.coverage:
        out += [
            f"### {fw.name}",
            "",
            "| Control | Description | Evidence | Checks |",
            "|---|---|---|---|",
        ]
        for c in fw.controls:
            out.append(
                f"| {_cell(c.control)} | {_cell(c.title)} | {c.status.value} "
                f"| {', '.join(c.checks) or '-'} |"
            )
        out.append("")
    return out


def _coverage_html(report: Report) -> list[str]:
    if not report.coverage:
        return []
    parts = [f"<h2>Regulatory coverage (indicative)</h2><p><i>{_e(COVERAGE_DISCLAIMER)}</i></p>"]
    if report.coverage_comment:
        parts.append(f"<p>{_e(report.coverage_comment)}</p>")
    for fw in report.coverage:
        parts.append(
            f"<h3>{_e(fw.name)}</h3><table><tr><th>Control</th><th>Description</th>"
            "<th>Evidence</th><th>Checks</th></tr>"
        )
        for c in fw.controls:
            parts.append(
                f"<tr><td>{_e(c.control)}</td><td>{_e(c.title)}</td><td>{_e(c.status.value)}</td>"
                f"<td>{_e(', '.join(c.checks) or '-')}</td></tr>"
            )
        parts.append("</table>")
    return parts


def _score_note(score: Score) -> str:
    notes = []
    if score.critical:
        notes.append(f"{score.critical_failures} critical check(s) failed, whatever the score")
    if score.high_failures:
        notes.append(f"{score.high_failures} high-severity check(s) failed")
    if score.incomplete:
        notes.append("some checks could not run, so the score may be off")
    return "; ".join(notes)


def to_markdown(report: Report, show_verdict: bool = True) -> str:
    score = report.score
    head = [f"**Score: {score.percent}%**" + (f" ({_score_note(score)})" if _score_note(score) else "")
            if score else "**Score: not available**", ""]  # fmt: skip
    if show_verdict:
        head += [f"Verdict: {report.verdict.value}", ""]
    out = [
        f"# vibecheck report: {report.app}",
        "",
        *head,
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

    out += _coverage_markdown(report)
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


# ---------------------------------------------------------------- HTML and PDF

POWERED_BY = "vibecheck-agent"
_BADGE = {
    "pass": "#2e7d32", "fail": "#c62828", "needs_review": "#ef6c00", "error": "#c62828",
    "approved": "#2e7d32", "approved_with_conditions": "#ef6c00",
    "incomplete": "#ef6c00", "rejected": "#c62828",
}  # fmt: skip
_CSS = """
@page { size: A4; margin: 18mm 14mm 22mm 14mm;
  @bottom-center { content: "Powered by vibecheck-agent  |  page " counter(page) " of "
    counter(pages); font: 8pt sans-serif; color: #666; } }
body { font: 10pt/1.4 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; color: #222;
  margin: 0; padding: 1em; }
h1 { font-size: 20pt; margin: 0 0 .3em; } h2 { font-size: 14pt; margin-top: 1.4em; }
h3 { font-size: 11pt; margin: 1em 0 .3em; }
.verdict { display: inline-block; padding: .2em .7em; border-radius: 4px; color: #fff;
  font-weight: 600; }
.meta { color: #555; } .meta li { margin: 0; }
table { border-collapse: collapse; width: 100%; } th, td { border: 1px solid #ccc;
  padding: 4px 6px; text-align: left; vertical-align: top; } th { background: #f3f3f3; }
tr { page-break-inside: avoid; } td:first-child { white-space: nowrap; }
.st { font-weight: 600; white-space: nowrap; } code { font-size: 9pt; }
.wm { position: fixed; top: 0; left: 0; right: 0; bottom: 0; z-index: -1;
  display: flex; align-items: center; justify-content: center; pointer-events: none; }
.wm span { transform: rotate(-35deg); font-size: 64pt; font-weight: 700;
  color: rgba(0, 0, 0, 0.07); white-space: nowrap; }
.footer { margin-top: 2em; padding-top: .5em; border-top: 1px solid #ccc; color: #666;
  font-size: 9pt; text-align: center; }
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _badge(value: str, label: str | None = None) -> str:
    color = _BADGE.get(value, "#555")
    return f'<span class="st" style="color:{color}">{_e(label or value)}</span>'


def _score_color(score: Score | None) -> str:
    if score is None:
        return "#555"
    if score.critical:
        return "#c62828"  # red however high the number is
    return "#2e7d32" if score.percent >= 80 else "#ef6c00" if score.percent >= 50 else "#c62828"


def to_html(report: Report, watermark: str = POWERED_BY, show_verdict: bool = True) -> str:
    """Self-contained HTML (inline CSS, no external resources). All values are escaped."""
    llm = f"{report.llm.provider} / {report.llm.model_id}" if report.llm else "not used"
    verdict = report.verdict.value
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        f"<title>vibecheck report: {_e(report.app)}</title>",
        f"<style>{_CSS}</style></head><body>",
        f'<div class="wm" aria-hidden="true"><span>{_e(watermark)}</span></div>',
        f"<h1>vibecheck report: {_e(report.app)}</h1>",
        _headline_html(report, verdict, show_verdict),
        '<ul class="meta">',
        f"<li>Commit: <code>{_e(report.commit or 'unknown')}</code></li>",
        f"<li>Generated: {report.generated_at:%Y-%m-%d %H:%M UTC}</li>",
        f"<li>Frameworks: {_e(', '.join(report.frameworks) or 'none')}</li>",
        f"<li>Languages: {_e(', '.join(report.languages) or 'none detected')}</li>",
        (f"<li>Policy version: <code>{_e(report.policy_version)}</code>, "
        f"tool version: {_e(report.tool_version)}</li>"),
        f"<li>LLM: {_e(llm)}</li></ul>",
    ]
    if report.summary:
        parts.append(f"<h2>Summary</h2><p>{_e(report.summary)}</p>")
    if report.warnings:
        items = "".join(f"<li>{_e(w)}</li>" for w in report.warnings)
        parts.append(f"<h2>Warnings</h2><ul>{items}</ul>")
    parts.append(
        "<h2>Results</h2><table><tr><th>ID</th><th>Check</th><th>Severity</th>"
        "<th>Status</th><th>Summary</th></tr>"
    )
    for r in report.results:
        parts.append(
            f"<tr><td>{_e(r.check_id)}</td><td>{_e(r.title)}</td><td>{_e(r.severity.value)}</td>"
            f"<td>{_badge(r.status.value, ICON[r.status])}</td>"
            f"<td>{_e(r.summary or r.note or '')}</td></tr>"
        )
    parts.append("</table>")
    parts += _coverage_html(report)
    waived = [r for r in report.results if r.status in (Status.WAIVED, Status.DISABLED) and r.note]
    if waived:
        items = "".join(
            f"<li><b>{_e(r.check_id)}</b> ({_e(r.status.value)}): {_e(r.note)}</li>" for r in waived
        )
        parts.append(f"<h2>Waived or disabled checks</h2><ul>{items}</ul>")
    detailed = [r for r in report.results if r.findings]
    if detailed:
        parts.append("<h2>Findings</h2>")
        for r in detailed:
            parts.append(f"<h3>{_e(r.check_id)} {_e(r.title)}</h3><ul>")
            for f in r.findings:
                where = f" (<code>{_e(f.location)}</code>)" if f.location else ""
                detail = f": {_e(f.detail)}" if f.detail else ""
                parts.append(f"<li>[{_e(f.severity.value)}] {_e(f.title)}{where}{detail}</li>")
            parts.append("</ul>")
    parts.append(
        f'<div class="footer">Powered by <b>{POWERED_BY}</b>. Automated, informational report; '
        "not a certification or security audit.</div></body></html>"
    )
    return "".join(parts)


def _headline_html(report: Report, verdict: str, show_verdict: bool) -> str:
    score = report.score
    label = f"Score: {score.percent}%" if score else "Score: not available"
    parts = [f'<span class="verdict" style="background:{_score_color(score)}">{_e(label)}</span>']
    if score and score.critical:
        parts.append('<span class="verdict" style="background:#c62828">Critical issue</span>')
    elif score and score.blocker:
        parts.append('<span class="verdict" style="background:#ef6c00">High-severity issue</span>')
    if show_verdict:
        color = _BADGE.get(verdict, "#555")
        parts.append(f'<span class="verdict" style="background:{color}">Verdict: {_e(verdict)}</span>')
    note = _score_note(score) if score else ""
    extra = f'<br><small class="meta">{_e(note)}</small>' if note else ""
    return f"<p>{' '.join(parts)}{extra}</p>"


class PdfUnavailable(RuntimeError):
    pass


def _no_fetch(url: str, *args, **kwargs):
    raise ValueError(f"external resource blocked: {url}")


def to_pdf(report: Report, watermark: str = POWERED_BY, show_verdict: bool = True) -> bytes:
    """Render the HTML report to PDF with WeasyPrint (`pip install vibecheck[pdf]`)."""
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:  # OSError: native pango libs missing
        raise PdfUnavailable(f"PDF output needs WeasyPrint and its system libs: {exc}") from exc
    html = to_html(report, watermark, show_verdict)
    return HTML(string=html, url_fetcher=_no_fetch).write_pdf()

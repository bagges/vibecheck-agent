from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer

from vibecheck.core.config import load_org_config
from vibecheck.core.models import Verdict, filter_by_framework
from vibecheck.core.policy import load_checks, load_frameworks
from vibecheck.models.factory import ProviderNotAllowed
from vibecheck.report.render import PdfUnavailable, to_html, to_markdown, to_pdf
from vibecheck.service import ScanOptions, scan

app = typer.Typer(help="Report-only verification of apps.", no_args_is_help=True)


@app.command("scan")
def scan_cmd(
    target: Annotated[str, typer.Argument(help="Local path, owner/repo or GitHub URL")],
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Org config YAML")] = None,
    ref: Annotated[str | None, typer.Option(help="Branch or tag to scan")] = None,
    framework: Annotated[list[str] | None, typer.Option("--framework", "-f",
        help="Extra framework to enable (repeatable)")] = None,
    only_framework: Annotated[str | None, typer.Option(help="Show only this framework")] = None,
    llm: Annotated[bool | None, typer.Option("--llm/--no-llm", help="Override llm_enabled")] = None,
    provider: Annotated[str | None, typer.Option(help="bedrock | openrouter")] = None,
    model_id: Annotated[str | None, typer.Option(help="Model id for the provider")] = None,
    out: Annotated[Path | None, typer.Option(
        help="Write report.md, report.json and report.html here")] = None,
    pdf: Annotated[bool, typer.Option("--pdf", help="Also write report.pdf (needs --out)")] = False,
    fail_on: Annotated[Verdict | None, typer.Option(
        help="Exit 1 if verdict is this bad or worse (for CI)")] = None,
) -> None:
    org = load_org_config(config or _env_path("VIBECHECK_CONFIG"))
    if provider:
        org.model.provider = provider  # type: ignore[assignment]
    if model_id:
        org.model.model_id = model_id

    try:
        report = scan(target, ScanOptions(org=org, ref=ref, frameworks=framework, use_llm=llm))
    except (ProviderNotAllowed, ValueError, FileNotFoundError, RuntimeError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc
    if only_framework:
        report = filter_by_framework(report, only_framework)

    markdown = to_markdown(report)
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(markdown)
        (out / "report.json").write_text(report.model_dump_json(indent=2))
        (out / "report.html").write_text(to_html(report), encoding="utf-8")
        if pdf:
            try:
                (out / "report.pdf").write_bytes(to_pdf(report))
            except PdfUnavailable as exc:
                typer.echo(f"error: {exc}", err=True)
                raise typer.Exit(2) from exc
        score = f"score: {report.score.percent}%, " if report.score else ""
        typer.echo(f"{score}verdict: {report.verdict.value} (reports in {out})")
    else:
        typer.echo(markdown)

    if fail_on:
        order = [Verdict.APPROVED, Verdict.APPROVED_WITH_CONDITIONS, Verdict.INCOMPLETE,
                 Verdict.REJECTED]
        if order.index(report.verdict) >= order.index(fail_on):
            raise typer.Exit(1)


@app.command("checks")
def checks_cmd(
    framework: Annotated[str | None, typer.Option("--framework", "-f")] = None,
) -> None:
    """List available checks and frameworks."""
    for check in load_checks().values():
        if framework and framework not in check.mappings:
            continue
        fws = ",".join(sorted(check.mappings)) or "-"
        typer.echo(f"{check.id:9} {check.severity.value:9} {check.category:14} {check.title}  [{fws}]")
    if not framework:
        typer.echo("\nframeworks: " + ", ".join(load_frameworks()))


def _env_path(name: str) -> Path | None:
    return Path(os.environ[name]) if os.environ.get(name) else None


if __name__ == "__main__":
    app()

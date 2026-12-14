from __future__ import annotations

from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.scanners import tools


def _from_findings(findings: list[Finding], what: str, fail_at: set[Severity]) -> Outcome:
    blocking = [f for f in findings if f.severity in fail_at]
    if blocking:
        return Outcome(Status.FAIL, f"{len(blocking)} {what}", findings[:50])
    if findings:
        return Outcome(Status.NEEDS_REVIEW, f"{len(findings)} lower-severity {what}", findings[:50])
    return Outcome(Status.PASS, f"no {what}")


@register("secrets")
def secrets(ctx: Context) -> Outcome:
    findings = tools.gitleaks(ctx.repo_path)
    confirmed = [f for f in findings if f.severity == Severity.CRITICAL]
    if confirmed:
        ordered = confirmed + [f for f in findings if f.severity != Severity.CRITICAL]
        return Outcome(Status.FAIL, f"{len(confirmed)} secrets in code or history", ordered[:50])
    if findings:
        return Outcome(
            Status.NEEDS_REVIEW,
            f"{len(findings)} possible secret(s), all in test, example or template files or "
            "from a low-confidence rule",
            findings[:50],
        )
    return Outcome(Status.PASS, "no secrets in code or history")


@register("vulnerable_dependencies")
def vulnerable_dependencies(ctx: Context) -> Outcome:
    return _from_findings(
        tools.trivy_vulns(ctx.repo_path),
        "high/critical dependency vulnerabilities",
        {Severity.CRITICAL, Severity.HIGH},
    )


@register("sast")
def sast(ctx: Context) -> Outcome:
    return _from_findings(
        tools.semgrep(ctx.repo_path), "static analysis findings", {Severity.HIGH, Severity.CRITICAL}
    )


@register("iac_misconfig")
def iac_misconfig(ctx: Context) -> Outcome:
    return _from_findings(
        tools.trivy_misconfig(ctx.repo_path),
        "high/critical infrastructure misconfigurations (Dockerfile, Kubernetes, Terraform, ...)",
        {Severity.CRITICAL, Severity.HIGH},
    )

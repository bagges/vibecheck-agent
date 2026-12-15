from __future__ import annotations

import re

from vibecheck.core.context import Context, Outcome
from vibecheck.core.engine import register
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.core.paths import is_non_production
from vibecheck.scanners import tools


def _from_findings(findings: list[Finding], what: str, fail_at: set[Severity]) -> Outcome:
    blocking = [f for f in findings if f.severity in fail_at]
    if blocking:
        ordered = blocking + [f for f in findings if f.severity not in fail_at]
        return Outcome(Status.FAIL, f"{len(blocking)} {what}", ordered[:50])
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


def _outside_app(findings: list[Finding]) -> list[Finding]:
    """Findings in tests, examples and docs stay visible, but at low severity, so they never
    fail a check on their own."""
    out = []
    for f in findings:
        if is_non_production(f.location) and f.severity not in (Severity.LOW, Severity.INFO):
            note = "in a test, example or docs file"
            f = f.model_copy(update={
                "severity": Severity.LOW,
                "detail": f"{f.detail} ({note})" if f.detail else note,
            })  # fmt: skip
        out.append(f)
    return out


@register("vulnerable_dependencies")
def vulnerable_dependencies(ctx: Context) -> Outcome:
    return _from_findings(
        _outside_app(tools.trivy_vulns(ctx.repo_path)),
        "high/critical dependency vulnerabilities",
        {Severity.CRITICAL, Severity.HIGH},
    )


# Semgrep's default rules also cover secrets (SEC-001), GitHub Actions and Dependabot (SEC-008,
# MNT-006) and Dockerfiles (SEC-004). Counting them here too punished one problem twice.
def _owned_elsewhere(f: Finding) -> bool:
    rule, title, where = (f.rule_id or "").lower(), f.title.lower(), (f.location or "")
    return (
        ".secrets." in rule or title.startswith("detected-")
        or rule.startswith(("yaml.github-actions", "dockerfile."))
        or "cooldown" in title or "dependabot" in title
        or where.replace("\\", "/").startswith(".github/")
    )  # fmt: skip


# Injection-class weaknesses: an attacker controls what runs, what is read or which query is
# sent. Many of them make SEC-003 critical. Other high findings (cleartext websockets, open
# redirects, weak hashes) still fail the check, but at its normal severity.
INJECTION_CWES = {
    "CWE-22", "CWE-23", "CWE-36",  # path traversal
    "CWE-77", "CWE-78",  # command injection
    "CWE-89", "CWE-564", "CWE-943",  # SQL and NoSQL injection
    "CWE-90", "CWE-643", "CWE-652",  # LDAP, XPath and XQuery injection
    "CWE-94", "CWE-95", "CWE-917", "CWE-1336",  # code, expression and template injection
    "CWE-502",  # unsafe deserialisation
    "CWE-611", "CWE-776",  # XML external entities
}
SAST_ESCALATE_AT = 5  # injection-class findings in application code that make SEC-003 critical


@register("sast")
def sast(ctx: Context) -> Outcome:
    findings = _outside_app([f for f in tools.semgrep(ctx.repo_path) if not _owned_elsewhere(f)])
    outcome = _from_findings(findings, "static analysis findings", {Severity.HIGH, Severity.CRITICAL})
    injection = [
        f for f in findings
        if f.severity in (Severity.HIGH, Severity.CRITICAL) and INJECTION_CWES & set(f.cwe)
    ]  # fmt: skip
    if len(injection) >= SAST_ESCALATE_AT:
        # Dozens of SQL or command injections are not the same failure as one weak hash.
        outcome.severity = Severity.CRITICAL
        outcome.summary += (
            f"; {len(injection)} injection-type findings (SQL, command, code, path traversal, "
            "XXE, deserialisation) in application code count as critical"
        )
    return outcome


# Trivy rates these HIGH, but they are hardening advice, not an exploitable misconfiguration.
_DOCKER_HYGIENE = {2, 29}  # DS-0002 runs as root, DS-0029 apt-get without --no-install-recommends


def _hygiene(f: Finding) -> bool:
    m = re.fullmatch(r"(?:AVD-)?DS-?0*(\d+)", f.rule_id or "")
    return bool(m) and int(m.group(1)) in _DOCKER_HYGIENE


@register("iac_misconfig")
def iac_misconfig(ctx: Context) -> Outcome:
    findings = [
        f.model_copy(update={"severity": Severity.MEDIUM})
        if _hygiene(f) and f.severity in (Severity.HIGH, Severity.CRITICAL) else f
        for f in _outside_app(tools.trivy_misconfig(ctx.repo_path))
    ]  # fmt: skip
    return _from_findings(
        findings,
        "high/critical infrastructure misconfigurations (Dockerfile, Kubernetes, Terraform, ...)",
        {Severity.CRITICAL, Severity.HIGH},
    )

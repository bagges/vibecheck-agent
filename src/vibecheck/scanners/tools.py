"""Wrappers that turn scanner output into normalized findings."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from vibecheck.core.models import Finding, Severity
from vibecheck.core.paths import is_sample
from vibecheck.scanners.base import run_scanner

_TRIVY_SEV = {
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}  # fmt: skip


def gitleaks(repo: Path) -> list[Finding]:
    """Scan working tree and git history. Secret values are redacted."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        run_scanner(
            "gitleaks",
            ["detect", "--source", str(repo), "--report-format", "json",
             "--report-path", str(report), "--redact", "--no-banner", "--exit-code", "0"],
        )  # fmt: skip
        data = json.loads(report.read_text() or "[]") if report.exists() else []
    return [_secret_finding(item) for item in data]


# Test data, fixtures and templates hold example tokens, and "generic-api-key" is a guess based
# on entropy. Neither is a confirmed leak, so they are reported but not as critical.
# Rules that fire on documentation and API examples (`curl -H "Authorization: ..."`) as often
# as on real leaks.
LOW_CONFIDENCE_RULES = {"generic-api-key", "curl-auth-header", "curl-auth-user"}


def _secret_finding(item: dict) -> Finding:
    rule, path = str(item.get("RuleID") or ""), str(item.get("File") or "")
    why = (
        "low-confidence rule" if rule in LOW_CONFIDENCE_RULES
        else "test, example, docs or sample-config file" if is_sample(path)
        else None
    )  # fmt: skip
    commit = str(item.get("Commit", ""))[:10] or "working tree"
    return Finding(
        title=f"Secret detected: {item.get('Description', rule)}",
        severity=Severity.MEDIUM if why else Severity.CRITICAL,
        location=f"{path}:{item.get('StartLine')}",
        detail=f"commit {commit}" + (f" ({why}, needs review)" if why else ""),
        rule_id=rule or None,
    )


def trivy_vulns(repo: Path) -> list[Finding]:
    out = run_scanner(
        "trivy",
        ["fs", "--scanners", "vuln", "--format", "json", "--quiet", "--skip-version-check",
         "--severity", "CRITICAL,HIGH", str(repo)],
    )  # fmt: skip
    findings: list[Finding] = []
    for result in json.loads(out or "{}").get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            fixed = vuln.get("FixedVersion")
            findings.append(
                Finding(
                    title=f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}: "
                    f"{vuln.get('VulnerabilityID')}",
                    severity=_TRIVY_SEV.get(vuln.get("Severity", ""), Severity.MEDIUM),
                    location=result.get("Target"),
                    detail=f"fixed in {fixed}" if fixed else "no fix available",
                    rule_id=vuln.get("VulnerabilityID"),
                )
            )
    return findings


def trivy_misconfig(repo: Path) -> list[Finding]:
    """Dockerfile, Kubernetes, Terraform, CloudFormation... misconfigurations."""
    out = run_scanner(
        "trivy",
        ["config", "--format", "json", "--quiet", "--skip-version-check",
         "--severity", "CRITICAL,HIGH", str(repo)],
    )  # fmt: skip
    findings: list[Finding] = []
    for result in json.loads(out or "{}").get("Results", []) or []:
        for item in result.get("Misconfigurations", []) or []:
            line = (item.get("CauseMetadata") or {}).get("StartLine")
            findings.append(
                Finding(
                    title=f"{item.get('ID')}: {item.get('Title')}",
                    severity=_TRIVY_SEV.get(item.get("Severity", ""), Severity.MEDIUM),
                    location=f"{result.get('Target')}:{line}" if line else result.get("Target"),
                    detail=item.get("Message"),
                    rule_id=item.get("ID"),
                )
            )
    return findings


def trivy_licenses(repo: Path) -> tuple[list[Finding], list[Finding], int]:
    """Returns (forbidden, restricted, number_of_license_records) using trivy's categories."""
    out = run_scanner(
        "trivy",
        ["fs", "--scanners", "license", "--format", "json", "--quiet", "--skip-version-check",
         str(repo)],
    )  # fmt: skip
    forbidden: dict[tuple, Finding] = {}
    restricted: dict[tuple, Finding] = {}
    total = 0
    for result in json.loads(out or "{}").get("Results", []) or []:
        for lic in result.get("Licenses", []) or []:
            total += 1
            key = (lic.get("PkgName"), lic.get("Name"))
            finding = Finding(
                title=f"{lic.get('PkgName') or lic.get('FilePath')}: {lic.get('Name')}",
                severity=Severity.MEDIUM,
                location=result.get("Target"),
                detail=f"license category: {lic.get('Category')}",
                rule_id=lic.get("Name"),
            )
            if lic.get("Category") == "forbidden":
                forbidden[key] = finding
            elif lic.get("Category") == "restricted":
                restricted[key] = finding
    return list(forbidden.values()), list(restricted.values()), total


def _cwe_ids(value: object) -> list[str]:
    """["CWE-89: Improper Neutralization ..."] or "CWE-89: ..." -> ["CWE-89"]."""
    items = value if isinstance(value, list) else [value] if value else []
    out = []
    for item in items:
        m = re.match(r"\s*(CWE-\d+)", str(item), re.IGNORECASE)
        if m and m.group(1).upper() not in out:
            out.append(m.group(1).upper())
    return out


def _relative(repo: Path, path: str | None) -> str:
    try:
        return Path(path or "").resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return (path or "").replace("\\", "/")


def semgrep(repo: Path, config: str = "p/default") -> list[Finding]:
    out = run_scanner(
        "semgrep",
        ["scan", "--config", config, "--json", "--quiet", "--metrics", "off", str(repo)],
        ok_codes=(0, 1),
    )
    sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
    findings: list[Finding] = []
    for item in json.loads(out or "{}").get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata") or {}
        severity = sev.get(extra.get("severity", ""), Severity.MEDIUM)
        category = str(meta.get("category") or "security").lower()
        if category != "security":
            # p/default also ships correctness, portability and best-practice rules ("needs
            # Python 3.7", "missing mutex unlock"). Real code issues, but not security findings.
            severity = Severity.LOW
        findings.append(
            Finding(
                title=item.get("check_id", "semgrep finding").rsplit(".", 1)[-1],
                severity=severity,
                cwe=_cwe_ids(meta.get("cwe")),
                location=f"{_relative(repo, item.get('path'))}:{item.get('start', {}).get('line')}",
                detail=extra.get("message"),
                rule_id=item.get("check_id"),
            )
        )
    return findings

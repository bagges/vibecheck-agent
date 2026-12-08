"""Wrappers that turn scanner output into normalized findings."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from vibecheck.core.models import Finding, Severity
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
    return [
        Finding(
            title=f"Secret detected: {item.get('Description', item.get('RuleID'))}",
            severity=Severity.CRITICAL,
            location=f"{item.get('File')}:{item.get('StartLine')}",
            detail=f"commit {str(item.get('Commit', ''))[:10] or 'working tree'}",
            rule_id=item.get("RuleID"),
        )
        for item in data
    ]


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
        findings.append(
            Finding(
                title=item.get("check_id", "semgrep finding").rsplit(".", 1)[-1],
                severity=sev.get(extra.get("severity", ""), Severity.MEDIUM),
                location=f"{item.get('path')}:{item.get('start', {}).get('line')}",
                detail=extra.get("message"),
                rule_id=item.get("check_id"),
            )
        )
    return findings

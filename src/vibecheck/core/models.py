"""Result and report data structures. No LLM or hosting code lives here."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NEEDS_REVIEW = "needs_review"
    NOT_APPLICABLE = "not_applicable"
    WAIVED = "waived"
    DISABLED = "disabled"
    SKIPPED = "skipped"  # could not run for a benign reason (LLM off, no GitHub data)
    ERROR = "error"  # scanner or check crashed; the result is unknown


class Verdict(StrEnum):
    APPROVED = "approved"
    APPROVED_WITH_CONDITIONS = "approved_with_conditions"
    INCOMPLETE = "incomplete"
    REJECTED = "rejected"


class Finding(BaseModel):
    title: str
    severity: Severity = Severity.MEDIUM
    location: str | None = None
    detail: str | None = None
    rule_id: str | None = None


class CheckResult(BaseModel):
    check_id: str
    title: str
    category: str
    severity: Severity
    status: Status
    summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    mappings: dict[str, list[str]] = Field(default_factory=dict)
    note: str | None = None  # waiver / override explanation


class CoverageStatus(StrEnum):
    EVIDENCED = "evidenced"  # every evaluated mapped check passed
    GAP = "gap"  # a mapped check failed or errored
    REVIEW = "needs_review"
    NOT_EVALUATED = "not_evaluated"  # mapped checks were disabled, skipped, waived or n/a
    NO_CHECK = "no_automated_check"  # no check maps to this control


class ControlCoverage(BaseModel):
    control: str
    title: str = ""
    status: CoverageStatus
    checks: list[str] = Field(default_factory=list)


class FrameworkCoverage(BaseModel):
    framework: str
    name: str
    controls: list[ControlCoverage] = Field(default_factory=list)


class ModelInfo(BaseModel):

    provider: str
    model_id: str | None = None


class Report(BaseModel):
    app: str
    commit: str | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tool_version: str
    policy_version: str
    frameworks: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    llm: ModelInfo | None = None
    verdict: Verdict = Verdict.APPROVED
    summary: str | None = None  # optional LLM-written executive summary
    coverage: list[FrameworkCoverage] = Field(default_factory=list)  # indicative only
    coverage_comment: str | None = None  # optional LLM comment on the coverage
    warnings: list[str] = Field(default_factory=list)
    results: list[CheckResult] = Field(default_factory=list)


def compute_verdict(results: list[CheckResult]) -> Verdict:
    failed = [r for r in results if r.status == Status.FAIL]
    if any(r.severity in (Severity.CRITICAL, Severity.HIGH) for r in failed):
        return Verdict.REJECTED
    if any(r.status == Status.ERROR for r in results):
        return Verdict.INCOMPLETE
    if failed or any(r.status == Status.NEEDS_REVIEW for r in results):
        return Verdict.APPROVED_WITH_CONDITIONS
    return Verdict.APPROVED


def filter_by_framework(report: Report, framework: str) -> Report:
    """Return a copy of the report that only contains checks mapped to `framework`."""
    results = [r for r in report.results if framework in r.mappings]
    return report.model_copy(
        update={
            "results": results,
            "verdict": compute_verdict(results),
            "frameworks": [framework],
            "coverage": [c for c in report.coverage if c.framework == framework],
        }
    )

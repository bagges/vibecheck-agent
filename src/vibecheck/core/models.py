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
    cwe: list[str] = Field(default_factory=list)  # e.g. ["CWE-89"], when the scanner reports it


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


class Score(BaseModel):
    """Severity-weighted share of earned points. Shown instead of a pass/fail verdict.

    Serious failures lower the score by their weight but never cap it. They are reported
    separately, so a repo can be 80% and still carry a critical finding."""

    percent: int  # 0-100, what users see
    critical_failures: int = 0  # failed checks of severity critical
    high_failures: int = 0  # failed checks of severity high
    incomplete: bool = False  # a check errored, so the score may be too high or too low
    evaluated: int = 0  # number of checks that count

    @property
    def critical(self) -> bool:
        return self.critical_failures > 0

    @property
    def blocker(self) -> bool:
        """A critical or high check failed: show a warning next to the score."""
        return self.critical_failures + self.high_failures > 0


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
    score: Score | None = None  # None when no check could be evaluated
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


# A passed check earns its severity weight and "needs review" half of it. A failed check earns
# partial credit by how many findings it has (one finding is not the same as a hundred). Checks
# that did not apply or did not run (n/a, disabled, skipped, waived) and errors do not count.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10, Severity.HIGH: 5, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0,
}  # fmt: skip


def check_credit(result: CheckResult) -> float:
    """Share of a check's weight that it earns, from 0 to 1."""
    if result.status == Status.PASS:
        return 1.0
    if result.status == Status.NEEDS_REVIEW:
        return 0.5
    # Hints ("add a manifest") are advice, not findings of a problem.
    found = sum(1 for f in result.findings if f.rule_id != "hint")
    return 0.5 if found == 1 else 0.25 if 2 <= found <= 5 else 0.0


def compute_score(results: list[CheckResult]) -> Score | None:
    earned = total = 0.0
    evaluated = 0
    for r in results:
        weight = SEVERITY_WEIGHT[r.severity]
        if r.status not in (Status.PASS, Status.FAIL, Status.NEEDS_REVIEW) or not weight:
            continue
        evaluated += 1
        total += weight
        earned += weight * check_credit(r)
    if not total:
        return None
    failed = [r for r in results if r.status == Status.FAIL]
    return Score(
        percent=int(100 * earned / total + 0.5),
        critical_failures=sum(1 for r in failed if r.severity == Severity.CRITICAL),
        high_failures=sum(1 for r in failed if r.severity == Severity.HIGH),
        incomplete=any(r.status == Status.ERROR for r in results),
        evaluated=evaluated,
    )


def filter_by_framework(report: Report, framework: str) -> Report:
    """Return a copy of the report that only contains checks mapped to `framework`."""
    results = [r for r in report.results if framework in r.mappings]
    return report.model_copy(
        update={
            "results": results,
            "verdict": compute_verdict(results),
            "score": compute_score(results),
            "frameworks": [framework],
            "coverage": [c for c in report.coverage if c.framework == framework],
        }
    )

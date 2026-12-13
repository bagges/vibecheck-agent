"""Indicative framework coverage derived from check results. Not a compliance verdict."""
from __future__ import annotations

import re

from vibecheck.core.models import (
    CheckResult,
    ControlCoverage,
    CoverageStatus,
    FrameworkCoverage,
    Status,
)
from vibecheck.core.policy import FrameworkDef

COVERAGE_DISCLAIMER = (
    "Indicative technical evidence from automated checks. Not a certification, audit or "
    "legal assessment of compliance."
)

# Always reported, even when the framework is not active, so the report shows the gaps.
ALWAYS_REPORTED = ("nis2", "cra", "iso27001")


def coverage_frameworks(active: set[str]) -> list[str]:
    """Regulatory frameworks always, plus active ones. "internal" is company policy, not a standard."""
    return list(dict.fromkeys([*ALWAYS_REPORTED, *sorted(active - {"internal"})]))


def _natural(key: str) -> list[object]:
    return [int(p) if p.isdigit() else p for p in re.findall(r"\d+|\D+", key)]


def _status(results: list[CheckResult]) -> CoverageStatus:
    statuses = {r.status for r in results}
    if statuses & {Status.FAIL, Status.ERROR}:
        return CoverageStatus.GAP
    if Status.NEEDS_REVIEW in statuses:
        return CoverageStatus.REVIEW
    if Status.PASS in statuses:
        return CoverageStatus.EVIDENCED
    return CoverageStatus.NOT_EVALUATED


def build_coverage(
    results: list[CheckResult],
    frameworks: dict[str, FrameworkDef],
    selected: list[str] | None = None,
) -> list[FrameworkCoverage]:
    """Per framework and control: what the check results say. Only frameworks that have
    a control catalogue or at least one mapped check are listed."""
    wanted = selected if selected is not None else list(ALWAYS_REPORTED)
    out: list[FrameworkCoverage] = []
    for fw_id in wanted:
        fw = frameworks.get(fw_id)
        if fw is None:
            continue
        by_control: dict[str, list[CheckResult]] = {c: [] for c in fw.controls}
        for r in results:
            for control in r.mappings.get(fw_id, []):
                by_control.setdefault(control, []).append(r)
        if not by_control:
            continue
        # catalogue order first (it is the order of the regulation), then extra mapped controls
        ordered = [*fw.controls, *sorted((c for c in by_control if c not in fw.controls), key=_natural)]
        controls = [
            ControlCoverage(
                control=c,
                title=fw.controls.get(c, ""),
                status=_status(by_control[c]) if by_control[c] else CoverageStatus.NO_CHECK,
                checks=sorted(r.check_id for r in by_control[c]),
            )
            for c in ordered
        ]
        out.append(FrameworkCoverage(framework=fw_id, name=fw.name, controls=controls))
    return out

"""Runs the effective set of checks and produces results."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date

from vibecheck.core.config import EffectiveConfig, not_applicable
from vibecheck.core.context import Context, Outcome
from vibecheck.core.models import CheckResult, Status
from vibecheck.core.policy import CheckDef
from vibecheck.scanners.base import ScannerUnavailable

CheckFn = Callable[[Context], Outcome]
REGISTRY: dict[str, CheckFn] = {}


def register(name: str) -> Callable[[CheckFn], CheckFn]:
    def deco(fn: CheckFn) -> CheckFn:
        REGISTRY[name] = fn
        return fn

    return deco


def run_checks(
    ctx: Context,
    checks: dict[str, CheckDef],
    cfg: EffectiveConfig,
    today: date | None = None,
) -> list[CheckResult]:
    import vibecheck.checks  # noqa: F401  (registers implementations)

    results: list[CheckResult] = []
    for check in sorted(checks.values(), key=lambda c: c.id):
        decision = cfg.decide(check, today)
        base = {
            "check_id": check.id,
            "title": check.title,
            "category": check.category,
            "severity": decision.severity,
            "mappings": check.mappings,
            "note": decision.note,
        }

        if decision.action != "run":
            results.append(CheckResult(status=Status(decision.action), **base))
            continue
        if not_applicable(check, ctx.languages, cfg.manifest.data_classification):
            results.append(CheckResult(status=Status.NOT_APPLICABLE, **base))
            continue
        if check.requires_llm and ctx.llm is None:
            results.append(
                CheckResult(status=Status.SKIPPED, summary="LLM disabled for this run", **base)
            )
            continue

        impl = REGISTRY.get(check.implementation)
        if impl is None:
            results.append(
                CheckResult(
                    status=Status.ERROR,
                    summary=f"no implementation '{check.implementation}'",
                    **base,
                )
            )
            continue
        try:
            outcome = impl(ctx)
            results.append(
                CheckResult(
                    status=outcome.status,
                    summary=outcome.summary,
                    findings=outcome.findings,
                    **base,
                )
            )
        except ScannerUnavailable as exc:
            results.append(CheckResult(status=Status.ERROR, summary=str(exc), **base))
        except Exception as exc:  # noqa: BLE001  a broken check must not abort the whole scan
            summary = f"check crashed: {type(exc).__name__}: {exc}"
            results.append(CheckResult(status=Status.ERROR, summary=summary, **base))
    return results

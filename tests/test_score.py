from vibecheck.core.models import (
    CheckResult,
    Report,
    Severity,
    Status,
    compute_score,
    filter_by_framework,
)
from vibecheck.report.render import to_html, to_markdown


def r(severity: Severity, status: Status, check_id: str = "X-1", **mappings) -> CheckResult:
    return CheckResult(
        check_id=check_id, title="t", category="c", severity=severity, status=status,
        mappings=mappings,
    )  # fmt: skip


def test_all_passed_is_100_and_nothing_is_flagged():
    s = compute_score([r(Severity.HIGH, Status.PASS), r(Severity.LOW, Status.PASS)])
    assert (s.percent, s.raw_percent, s.capped, s.blocker, s.incomplete) == (100, 100, False, False, False)


def test_severity_weights_decide_how_much_a_failure_costs():
    low_fail = compute_score([r(Severity.MEDIUM, Status.PASS), r(Severity.LOW, Status.FAIL)])
    med_fail = compute_score([r(Severity.MEDIUM, Status.FAIL), r(Severity.LOW, Status.PASS)])
    assert low_fail.percent == 67 and med_fail.percent == 33  # 2/3 vs 1/3 of the weight


def test_needs_review_counts_half():
    assert compute_score([r(Severity.MEDIUM, Status.NEEDS_REVIEW)]).percent == 50


def test_critical_or_high_failure_caps_the_score_and_flags_a_blocker():
    results = [r(Severity.CRITICAL, Status.FAIL)] + [
        r(Severity.MEDIUM, Status.PASS, f"M-{i}") for i in range(40)
    ]
    s = compute_score(results)
    assert s.raw_percent > 50 and s.percent == 50 and s.capped and s.blocker
    low = compute_score([r(Severity.HIGH, Status.FAIL), r(Severity.LOW, Status.PASS)])
    assert low.percent == 17 and not low.capped and low.blocker  # already below the cap


def test_medium_failure_is_not_a_blocker():
    s = compute_score([r(Severity.MEDIUM, Status.FAIL)] + [r(Severity.LOW, Status.PASS)] * 30)
    assert not s.blocker and not s.capped


def test_checks_that_did_not_apply_or_run_do_not_count():
    ignored = [
        r(s, st)
        for s in (Severity.CRITICAL, Severity.HIGH)
        for st in (Status.NOT_APPLICABLE, Status.DISABLED, Status.SKIPPED, Status.WAIVED)
    ]
    s = compute_score([r(Severity.MEDIUM, Status.PASS), *ignored])
    assert s.percent == 100 and s.evaluated == 1 and not s.blocker
    assert compute_score(ignored) is None
    assert compute_score([r(Severity.INFO, Status.PASS)]) is None  # weight 0


def test_error_marks_the_score_incomplete_without_counting_it():
    s = compute_score([r(Severity.MEDIUM, Status.PASS), r(Severity.CRITICAL, Status.ERROR)])
    assert s.percent == 100 and s.incomplete and not s.blocker


def test_filter_by_framework_rescores():
    results = [r(Severity.HIGH, Status.FAIL, "A", gdpr=["x"]), r(Severity.LOW, Status.PASS, "B")]
    report = Report(app="a", tool_version="0", policy_version="p", results=results,
                    score=compute_score(results))  # fmt: skip
    assert filter_by_framework(report, "gdpr").score.percent == 0
    assert report.score.percent == 17


def _report(**kw) -> Report:
    results = [r(Severity.CRITICAL, Status.FAIL), r(Severity.LOW, Status.PASS, "L")]
    return Report(app="a", tool_version="0", policy_version="p", results=results,
                  score=compute_score(results), **kw)  # fmt: skip


def test_reports_lead_with_the_score_and_can_hide_the_verdict():
    report = _report()
    md, html = to_markdown(report), to_html(report)
    assert "**Score: 9%**" in md and "Verdict:" in md
    assert "Score: 9%" in html and "Critical issue" in html and "Verdict:" in html
    assert "Verdict" not in to_markdown(report, show_verdict=False)
    assert "Verdict:" not in to_html(report, show_verdict=False)
    assert "Score: 9%" in to_html(report, show_verdict=False)


def test_report_without_a_score_says_so():
    report = Report(app="a", tool_version="0", policy_version="p")
    assert "not available" in to_markdown(report) and "not available" in to_html(report)

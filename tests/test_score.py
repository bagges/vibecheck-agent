from vibecheck.core.models import (
    CheckResult,
    Finding,
    Report,
    Severity,
    Status,
    check_credit,
    compute_score,
    filter_by_framework,
)
from vibecheck.report.render import to_html, to_markdown


def r(severity: Severity, status: Status, check_id: str = "X-1", findings: int = 0, **mappings):
    return CheckResult(
        check_id=check_id, title="t", category="c", severity=severity, status=status,
        findings=[Finding(title=f"f{i}") for i in range(findings)], mappings=mappings,
    )  # fmt: skip


def test_all_passed_is_100_and_nothing_is_flagged():
    s = compute_score([r(Severity.HIGH, Status.PASS), r(Severity.LOW, Status.PASS)])
    assert (s.percent, s.critical, s.blocker, s.incomplete) == (100, False, False, False)


def test_severity_weights_decide_how_much_a_failure_costs():
    low_fail = compute_score([r(Severity.MEDIUM, Status.PASS), r(Severity.LOW, Status.FAIL)])
    med_fail = compute_score([r(Severity.MEDIUM, Status.FAIL), r(Severity.LOW, Status.PASS)])
    assert low_fail.percent == 67 and med_fail.percent == 33  # 2/3 vs 1/3 of the weight


def test_needs_review_counts_half():
    assert compute_score([r(Severity.MEDIUM, Status.NEEDS_REVIEW)]).percent == 50


def test_failed_checks_earn_partial_credit_by_number_of_findings():
    credit = {n: check_credit(r(Severity.HIGH, Status.FAIL, findings=n)) for n in (0, 1, 2, 5, 6, 50)}
    assert credit == {0: 0.0, 1: 0.5, 2: 0.25, 5: 0.25, 6: 0.0, 50: 0.0}
    one = compute_score([r(Severity.MEDIUM, Status.FAIL, findings=1)])
    assert one.percent == 50


def test_hints_are_not_findings():
    hint = Finding(title="Name an owner", rule_id="hint")
    result = r(Severity.MEDIUM, Status.FAIL)
    result.findings.append(hint)
    assert check_credit(result) == 0.0


def test_a_critical_failure_lowers_the_score_by_its_weight_but_never_caps_it():
    results = [r(Severity.CRITICAL, Status.FAIL)] + [
        r(Severity.MEDIUM, Status.PASS, f"M-{i}") for i in range(40)
    ]
    s = compute_score(results)
    assert s.percent == 89  # 80 of 90 points
    assert s.critical and s.blocker and s.critical_failures == 1 and s.high_failures == 0


def test_a_high_failure_is_flagged_but_is_not_critical():
    s = compute_score([r(Severity.HIGH, Status.FAIL), r(Severity.LOW, Status.PASS)])
    assert s.percent == 17 and s.blocker and not s.critical and s.high_failures == 1


def test_medium_failure_is_no_flag():
    s = compute_score([r(Severity.MEDIUM, Status.FAIL)] + [r(Severity.LOW, Status.PASS)] * 30)
    assert not s.blocker and not s.critical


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


def _report(results) -> Report:
    return Report(app="a", tool_version="0", policy_version="p", results=results,
                  score=compute_score(results))  # fmt: skip


def test_reports_lead_with_the_score_and_can_hide_the_verdict():
    report = _report([r(Severity.CRITICAL, Status.FAIL), r(Severity.LOW, Status.PASS, "L")])
    md, html = to_markdown(report), to_html(report)
    assert "**Score: 9%**" in md and "critical check(s) failed" in md and "Verdict:" in md
    assert "Score: 9%" in html and "Critical issue" in html and "Verdict:" in html
    assert "Verdict" not in to_markdown(report, show_verdict=False)
    assert "Verdict:" not in to_html(report, show_verdict=False)
    assert "Score: 9%" in to_html(report, show_verdict=False)


def test_a_high_score_with_a_critical_failure_is_still_red_and_flagged():
    passing = [r(Severity.MEDIUM, Status.PASS, f"M-{i}") for i in range(40)]
    html = to_html(_report([r(Severity.CRITICAL, Status.FAIL), *passing]))
    assert "Score: 89%" in html and "Critical issue" in html
    assert 'background:#c62828">Score: 89%' in html  # red, not the green of an 89% score


def test_a_high_failure_shows_an_orange_flag_and_keeps_the_score_colour():
    passing = [r(Severity.MEDIUM, Status.PASS, f"M-{i}") for i in range(40)]
    html = to_html(_report([r(Severity.HIGH, Status.FAIL), *passing]))
    assert "High-severity issue" in html and "Critical issue" not in html
    assert 'background:#2e7d32">Score: 94%' in html


def test_report_without_a_score_says_so():
    report = Report(app="a", tool_version="0", policy_version="p")
    assert "not available" in to_markdown(report) and "not available" in to_html(report)

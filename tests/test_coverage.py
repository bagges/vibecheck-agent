from vibecheck.agent.summary import comment_on_coverage
from vibecheck.core.coverage import ALWAYS_REPORTED, build_coverage, coverage_frameworks
from vibecheck.core.models import CheckResult, CoverageStatus, Report, Severity, Status
from vibecheck.core.policy import load_checks, load_frameworks
from vibecheck.report.render import to_html, to_markdown


def _result(check_id: str, status: Status, mappings: dict[str, list[str]]) -> CheckResult:
    return CheckResult(
        check_id=check_id, title="t", category="security", severity=Severity.HIGH,
        status=status, mappings=mappings,
    )  # fmt: skip


def _by_control(cov, fw):
    return {c.control: c for f in cov if f.framework == fw for c in f.controls}


def test_status_rules_and_gap_reporting():
    results = [
        _result("A", Status.PASS, {"nis2": ["Art.21(2)(e)", "Art.21(2)(d)"]}),
        _result("B", Status.FAIL, {"nis2": ["Art.21(2)(e)"]}),
        _result("C", Status.NEEDS_REVIEW, {"nis2": ["Art.21(2)(a)"]}),
        _result("D", Status.DISABLED, {"nis2": ["Art.21(2)(c)"]}),
    ]
    cov = build_coverage(results, load_frameworks(), ["nis2"])
    ctl = _by_control(cov, "nis2")
    assert ctl["Art.21(2)(e)"].status == CoverageStatus.GAP
    assert ctl["Art.21(2)(d)"].status == CoverageStatus.EVIDENCED
    assert ctl["Art.21(2)(a)"].status == CoverageStatus.REVIEW
    assert ctl["Art.21(2)(c)"].status == CoverageStatus.NOT_EVALUATED
    assert ctl["Art.21(2)(j)"].status == CoverageStatus.NO_CHECK  # catalogue control, no check
    assert ctl["Art.21(2)(e)"].checks == ["A", "B"]


def test_every_mapped_nis2_and_cra_control_is_in_the_catalogue():
    frameworks = load_frameworks()
    for check in load_checks().values():
        for fw in ("nis2", "cra"):
            for control in check.mappings.get(fw, []):
                assert control in frameworks[fw].controls, (check.id, control)


def test_regulatory_frameworks_always_listed_internal_never():
    assert coverage_frameworks({"owasp_asvs", "internal"}) == [*ALWAYS_REPORTED, "owasp_asvs"]


def test_table_is_rendered_without_llm_and_comment_is_escaped():
    results = [_result("A", Status.PASS, {"cra": ["AnnexI.I(2)(a)"]})]
    report = Report(
        app="x", tool_version="0", policy_version="p", results=results,
        coverage=build_coverage(results, load_frameworks(), ["cra"]),
        coverage_comment="<b>ok</b>",
    )  # fmt: skip
    md, html = to_markdown(report), to_html(report)
    assert "Regulatory coverage (indicative)" in md and "AnnexI.I(2)(a)" in md
    assert "Not a certification" in html and "<b>ok</b>" not in html


def test_comment_prompt_contains_table_and_forbids_compliant_claims():
    results = [_result("A", Status.FAIL, {"nis2": ["Art.21(2)(e)"]})]
    report = Report(
        app="x", tool_version="0", policy_version="p",
        coverage=build_coverage(results, load_frameworks(), ["nis2"]),
    )  # fmt: skip
    seen = {}

    class FakeLLM:
        def ask(self, system, user, schema):
            seen["user"] = user
            return schema(comment="Gaps against NIS2 Art. 21.")

    assert comment_on_coverage(report, FakeLLM()) == "Gaps against NIS2 Art. 21."
    assert "Art.21(2)(e)" in seen["user"] and "Never say the app is compliant" in seen["user"]

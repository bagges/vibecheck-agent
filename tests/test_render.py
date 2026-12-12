import pytest

from vibecheck.core.models import CheckResult, Finding, Report, Severity, Status
from vibecheck.report.render import PdfUnavailable, to_html, to_pdf


def _report() -> Report:
    return Report(
        app="o/<script>alert(1)</script>",
        tool_version="0",
        policy_version="p",
        summary="<img src=x onerror=alert(1)>",
        results=[
            CheckResult(
                check_id="SEC-001", title="Secrets", category="security",
                severity=Severity.HIGH, status=Status.FAIL, summary="bad",
                findings=[Finding(title="<b>key</b>", detail="a & b", location="x<y")],
            )
        ],
    )


def test_html_has_watermark_footer_and_escapes_input():
    out = to_html(_report())
    assert 'class="wm"' in out and "Powered by <b>vibecheck-agent</b>" in out
    assert "<script>" not in out and "<img" not in out and "<b>key</b>" not in out
    assert "a &amp; b" in out


def test_pdf_is_a_pdf_when_weasyprint_works():
    try:
        data = to_pdf(_report())
    except PdfUnavailable:
        pytest.skip("WeasyPrint or its system libraries are not installed")
    assert data.startswith(b"%PDF")

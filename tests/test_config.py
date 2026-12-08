from datetime import date

from vibecheck.core.config import OrgConfig, parse_repo_config, resolve
from vibecheck.core.policy import load_checks

CHECKS = load_checks()
TODAY = date(2026, 1, 1)


def decide(org: OrgConfig, repo_yaml: str | None, check_id: str, **kw):
    warnings: list[str] = []
    repo = parse_repo_config(repo_yaml, warnings)
    cfg = resolve(org, repo, warnings=warnings, **kw)
    return cfg, cfg.decide(CHECKS[check_id], TODAY)


def test_framework_selects_checks():
    _, d = decide(OrgConfig(frameworks=["owasp_asvs"]), None, "SEC-001")
    assert d.action == "run"
    _, d = decide(OrgConfig(frameworks=["owasp_asvs"]), None, "PRV-001")
    assert d.action == "disabled"


def test_data_classification_enables_gdpr():
    cfg, d = decide(
        OrgConfig(frameworks=["owasp_asvs"]),
        "manifest: {data_classification: personal}",
        "PRV-002",
    )
    assert "gdpr" in cfg.frameworks and d.action == "run"


WAIVER = """
checks:
  SEC-003: {{enabled: false, reason: test code, approved_by: jane, expires: {exp}}}
"""


def test_valid_waiver():
    _, d = decide(OrgConfig(), WAIVER.format(exp="2030-01-01"), "SEC-003")
    assert d.action == "waived" and "jane" in d.note


def test_expired_waiver_is_ignored():
    cfg, d = decide(OrgConfig(), WAIVER.format(exp="2020-01-01"), "SEC-003")
    assert d.action == "run"
    assert any("expired" in w for w in cfg.warnings)


def test_waiver_without_approval_is_ignored():
    cfg, d = decide(OrgConfig(), "checks: {SEC-003: {enabled: false}}", "SEC-003")
    assert d.action == "run" and cfg.warnings


def test_locked_check_cannot_be_waived():
    org = OrgConfig(locked={"checks": ["SEC-003"]})
    cfg, d = decide(org, WAIVER.format(exp="2030-01-01"), "SEC-003")
    assert d.action == "run"
    assert any("locked" in w for w in cfg.warnings)


def test_locked_framework_cannot_be_removed():
    org = OrgConfig(frameworks=["owasp_asvs", "internal"], locked={"frameworks": ["owasp_asvs"]})
    cfg, _ = decide(org, "frameworks: {remove: [owasp_asvs, internal]}", "SEC-001")
    assert "owasp_asvs" in cfg.frameworks and "internal" not in cfg.frameworks


def test_repo_config_cannot_set_model():
    cfg, _ = decide(OrgConfig(), "model: {provider: openrouter}", "SEC-001")
    assert any("invalid" in w for w in cfg.warnings)


def test_org_category_disable_and_severity_override():
    org = OrgConfig(
        categories={"documentation": False}, checks={"MNT-004": {"severity": "info"}}
    )
    _, d = decide(org, None, "DOC-001")
    assert d.action == "disabled"
    _, d = decide(org, None, "MNT-004")
    assert d.severity == "info"

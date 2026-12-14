from pathlib import Path

from vibecheck.checks import security
from vibecheck.core.config import Manifest
from vibecheck.core.context import Context
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.scanners import tools


def item(rule="private-key", path="src/app.go", **extra):
    return {"RuleID": rule, "File": path, "StartLine": 3, "Description": "d", "Commit": "abc", **extra}


def test_secrets_in_tests_examples_and_from_the_generic_rule_are_not_critical():
    sev = lambda **kw: tools._secret_finding(item(**kw)).severity
    assert sev() == Severity.CRITICAL
    assert sev(rule="aws-access-token", path="cmd/main.go") == Severity.CRITICAL
    assert sev(rule="generic-api-key") == Severity.MEDIUM  # a guess, whatever the path
    for path in (
        "tests/config.yaml", "server/http_test.go", "web/app.spec.ts", "testdata/key.pem",
        "docs/setup.md", "config/app.example.yaml", "packaging/config.tmpl.json",
        "src\\fixtures\\token.txt",
    ):
        assert sev(path=path) == Severity.MEDIUM, path
    assert "needs review" in tools._secret_finding(item(path="tests/x.yaml")).detail


def run_secrets(monkeypatch, findings):
    monkeypatch.setattr(tools, "gitleaks", lambda _path: findings)
    ctx = Context(repo_path=Path("."), manifest=Manifest())
    return security.secrets(ctx)


def test_secrets_check_fails_only_for_confirmed_secrets(monkeypatch):
    real = tools._secret_finding(item())
    noise = tools._secret_finding(item(path="tests/a.yaml"))
    out = run_secrets(monkeypatch, [noise, real])
    assert out.status == Status.FAIL and out.summary == "1 secrets in code or history"
    assert out.findings[0].severity == Severity.CRITICAL  # confirmed ones come first
    out = run_secrets(monkeypatch, [noise] * 5)
    assert out.status == Status.NEEDS_REVIEW and "5 possible secret(s)" in out.summary
    assert run_secrets(monkeypatch, []).status == Status.PASS


def test_translations_tests_and_bare_words_are_no_privacy_indicators(tmp_path):
    from vibecheck.checks.privacy import _indicators

    files = {
        "i18n/fr.json": '{"chart": "Amplitude"}',
        "tests/user_test.go": "last_name := x",
        "src/chart.py": "# amplitude of the wave\n",
        "src/page.html": '<script src="https://www.googletagmanager.com/gtm.js"></script>',
        "src/models.py": "date_of_birth = Column(Date)\n",
    }
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    ctx = Context(repo_path=tmp_path, manifest=Manifest())
    found = {(f.title, f.location) for f in _indicators(ctx)}
    assert found == {
        ("third-party tracker: googletagmanager.com", "src/page.html"),
        ("PII field: date_of_birth", "src/models.py"),
    }
    assert Finding  # keep the import used

"""False positives found in live reports (requests, flask, httpx, gitleaks, evcc, swag, DVWA)."""
import io
import json
import subprocess
import urllib.error

import pytest

from vibecheck import github
from vibecheck.checks import security
from vibecheck.core.config import Manifest, OrgConfig, RepoConfig, resolve
from vibecheck.core.context import Context, GitHubInfo
from vibecheck.core.engine import run_checks
from vibecheck.core.models import Finding, Severity, Status
from vibecheck.core.paths import is_non_production, is_sample
from vibecheck.core.policy import load_checks
from vibecheck.scanners import tools


def write(root, files):
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


def run(tmp_path, files=None, github_info=None):
    write(tmp_path, files or {})
    cfg = resolve(OrgConfig(frameworks=["owasp_asvs", "internal", "gdpr"]), RepoConfig())
    ctx = Context(repo_path=tmp_path, manifest=cfg.manifest, github=github_info)
    return {r.check_id: r for r in run_checks(ctx, load_checks(), cfg)}


@pytest.mark.parametrize("path", [
    "tests/certs/server.key", "src/it/java/JwtUITest.java", "server/http_test.go",
    "web/app.spec.ts", "testdata/.env.prod", "docs/config.rst", "README.md",
    "examples/celery/requirements.txt", "config/app.example.yaml", "pkg/config.tmpl.json",
    "src\\fixtures\\token.txt", "/tmp/vibecheck-x/repo/tests/a.py:12",
])  # fmt: skip
def test_non_production_paths(path):
    assert is_non_production(path)


@pytest.mark.parametrize("path", [
    "src/app.py", "cmd/main.go", "requirements.txt", "go.mod", "Dockerfile",
    "src/latest/handler.go", "lib/testing_utils.py", "app/item.go",
])  # fmt: skip
def test_production_paths(path):
    assert not is_non_production(path)


def test_sample_config_is_only_sample_for_secrets():
    assert is_sample("root/defaults/dns-conf/cloudflare.ini") and is_sample("config.ini.dist")
    assert not is_non_production("root/defaults/dns-conf/cloudflare.ini")


def secret(rule="private-key", path="src/app.go"):
    return tools._secret_finding({"RuleID": rule, "File": path, "StartLine": 1, "Description": "d"})


def test_secrets_in_docs_sample_config_and_curl_examples_are_not_critical():
    assert secret().severity == Severity.CRITICAL
    for kw in ({"path": "README.md"}, {"path": "root/defaults/dns-conf/cloudflare.ini"},
               {"rule": "curl-auth-header", "path": "src/api.yaml"}, {"path": "src/it/X.java"}):
        assert secret(**kw).severity == Severity.MEDIUM, kw


def sast(monkeypatch, findings):
    monkeypatch.setattr(tools, "semgrep", lambda _repo: findings)
    return security.sast(Context(repo_path=__import__("pathlib").Path("."), manifest=Manifest()))


def f(title, sev=Severity.HIGH, where="src/app.py:3", rule=None, cwe=()):
    return Finding(title=title, severity=sev, location=where, rule_id=rule or f"x.{title}",
                   cwe=list(cwe))  # fmt: skip


def test_sast_drops_rules_that_other_checks_own(monkeypatch):
    owned = [
        f("detected-jwt-token", rule="generic.secrets.security.detected-jwt-token"),
        f("run-shell-injection", rule="yaml.github-actions.security.run-shell-injection",
          where=".github/workflows/ci.yml:9"),
        f("dependabot-missing-cooldown", Severity.MEDIUM, ".github/dependabot.yml:3"),
        f("uv-missing-dependency-cooldown", Severity.MEDIUM, "pyproject.toml:10"),
        f("missing-user-entrypoint", rule="dockerfile.security.missing-user-entrypoint"),
    ]
    assert sast(monkeypatch, owned).status == Status.PASS


def test_sast_findings_in_tests_and_examples_do_not_fail(monkeypatch):
    out = sast(monkeypatch, [f("tainted-sql", where="examples/tutorial/db.py:4")])
    assert out.status == Status.NEEDS_REVIEW and out.findings[0].severity == Severity.LOW


def test_many_injection_findings_in_application_code_escalate_to_critical(monkeypatch):
    four = sast(monkeypatch, [f(f"tainted-sql-{i}", cwe=["CWE-89"]) for i in range(4)])
    assert four.status == Status.FAIL and four.severity is None
    five = sast(monkeypatch, [f(f"tainted-sql-{i}", cwe=["CWE-89"]) for i in range(5)])
    assert five.status == Status.FAIL and five.severity == Severity.CRITICAL
    assert "5 injection-type findings" in five.summary


def test_many_other_high_findings_fail_but_do_not_escalate(monkeypatch):
    # evcc: ws:// to local chargers; changedetection.io: open redirects
    other = [f(f"detect-insecure-websocket-{i}", cwe=["CWE-319"]) for i in range(30)]
    other += [f(f"open-redirect-{i}", cwe=["CWE-601"]) for i in range(10)]
    out = sast(monkeypatch, other)
    assert out.status == Status.FAIL and out.severity is None


def test_injection_findings_in_tests_do_not_escalate(monkeypatch):
    out = sast(monkeypatch, [f(f"sql-{i}", cwe=["CWE-89"], where=f"tests/t{i}.py:1") for i in range(9)])
    assert out.status == Status.NEEDS_REVIEW and out.severity is None


def test_escalation_raises_the_reported_severity(monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "semgrep",
                        lambda _repo: [f(f"exec-{i}", cwe=["CWE-78"]) for i in range(6)])  # fmt: skip
    r = run(tmp_path)["SEC-003"]
    assert r.status == Status.FAIL and r.severity == Severity.CRITICAL


def test_dockerfile_hygiene_is_not_a_high_misconfiguration(monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "trivy_misconfig", lambda _repo: [
        f("DS-0002: Image user should not be 'root'", where="Dockerfile", rule="DS-0002"),
        f("DS029: apt-get missing --no-install-recommends", where="Dockerfile:10", rule="DS029"),
    ])  # fmt: skip
    r = run(tmp_path)["SEC-004"]
    assert r.status == Status.NEEDS_REVIEW
    monkeypatch.setattr(tools, "trivy_misconfig", lambda _repo: [
        f("DS-0031: Secrets passed via build-args", Severity.CRITICAL, "Dockerfile:13", "DS-0031"),
    ])  # fmt: skip
    assert run(tmp_path / "b")["SEC-004"].status == Status.FAIL


def test_vulnerable_dependencies_only_in_examples_do_not_fail(monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "trivy_vulns", lambda _repo: [
        f("werkzeug 2.3.3: CVE-2024-34069", where="examples/celery/requirements.txt"),
    ])  # fmt: skip
    assert run(tmp_path)["SEC-002"].status == Status.NEEDS_REVIEW
    monkeypatch.setattr(tools, "trivy_vulns", lambda _repo: [
        f("golang.org/x/crypto v0.35.0: CVE-2025-47913", where="go.mod"),
    ])  # fmt: skip
    assert run(tmp_path / "b")["SEC-002"].status == Status.FAIL


def test_key_files_in_tests_need_review_real_ones_fail(tmp_path):
    files = {"tests/certs/server.key": "x", "tests/fixtures/.netrc": "x", "app.py": "x"}
    r = run(tmp_path, files)["SEC-007"]
    assert r.status == Status.NEEDS_REVIEW and {x.location for x in r.findings} == {
        "tests/certs/server.key", "tests/fixtures/.netrc"}
    r = run(tmp_path / "b", {"deploy/server.key": "x", "tests/a.key": "x"})["SEC-007"]
    assert r.status == Status.FAIL and r.findings[0].location == "deploy/server.key"


def git(path, *args):
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)


def test_contributors_are_counted_from_git_log_without_bots(tmp_path):
    (tmp_path / "a.py").write_text("x")
    git(tmp_path, "init", "-q")
    for name in ("Alice", "Bob", "Alice", "dependabot[bot]", "renovate[bot]"):
        git(tmp_path, "-c", f"user.name={name}", "-c", f"user.email={name.lower()}@x.io",
            "commit", "-q", "--allow-empty", "-m", "c")  # fmt: skip
    r = run(tmp_path)["MNT-004"]
    assert r.status == Status.PASS and r.summary == "2 human contributors"


def test_organisation_security_policy_counts(tmp_path):
    info = GitHubInfo(slug="pallets/flask", org_security_policy="pallets/.github/SECURITY.md")
    r = run(tmp_path, {"a.py": "x"}, info)["DOC-003"]
    assert r.status == Status.PASS and "organisation-wide" in r.summary
    assert run(tmp_path / "b", {"a.py": "x"})["DOC-003"].status == Status.FAIL


def test_fetch_info_finds_the_org_default_security_policy(monkeypatch):
    answers = {
        "repos/pallets/flask": {"default_branch": "main", "owner": {"type": "Organization"}},
        "repos/pallets/flask/branches/main": {"protected": True},
        "repos/pallets/.github/contents/.github/SECURITY.md": {"name": "SECURITY.md"},
    }

    def fake(req, _timeout):
        path = req.full_url.split("api.github.com/", 1)[1]
        if path not in answers:
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        return io.BytesIO(json.dumps(answers[path]).encode())

    monkeypatch.setattr(github, "open_https", fake)
    info = github.fetch_info("pallets/flask")
    assert info.org_security_policy == "pallets/.github/.github/SECURITY.md"
    assert info.owner_type == "Organization"


def test_passport_library_is_no_pii_and_one_indicator_needs_review(tmp_path):
    files = {
        "src/auth.js": "const passport = require('passport'); passport.use(strategy)\n",
        "src/rules/jwt.go": "keywords := []string{\"passport\"}\n",
    }
    assert run(tmp_path, files)["PRV-001"].status == Status.PASS
    r = run(tmp_path / "b", {"src/models.py": "date_of_birth = Column(Date)\n"})["PRV-001"]
    assert r.status == Status.NEEDS_REVIEW
    two = {"src/models.py": "date_of_birth = 1\npassport_number = 2\n", "src/p.py": "ssn = 3\n"}
    assert run(tmp_path / "c", two)["PRV-001"].status == Status.FAIL


def test_semgrep_reads_cwe_and_lowers_non_security_rules(monkeypatch, tmp_path):
    def result(rule, category, cwe, severity="ERROR"):
        return {"check_id": f"python.lang.{rule}", "path": str(tmp_path / "src" / "a.py"),
                "start": {"line": 3}, "extra": {"severity": severity, "message": "m",
                "metadata": {"category": category, "cwe": cwe}}}  # fmt: skip

    payload = {"results": [
        result("tainted-sql-string", "security",
               ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"]),
        result("python37-compatibility-importlib2", "compatibility", []),
        result("missing-unlock-before-return", "correctness", "CWE-667: Improper Locking"),
    ]}  # fmt: skip
    monkeypatch.setattr(tools, "run_scanner", lambda *a, **k: json.dumps(payload))
    sql, compat, lock = tools.semgrep(tmp_path)
    assert sql.severity == Severity.HIGH and sql.cwe == ["CWE-89"]
    assert sql.location == "src/a.py:3"
    assert compat.severity == Severity.LOW and compat.cwe == []
    assert lock.severity == Severity.LOW and lock.cwe == ["CWE-667"]


def test_reading_vibecheck_yaml_keeps_the_scanned_history(monkeypatch, tmp_path):
    origin, work = tmp_path / "origin", tmp_path / "work"
    origin.mkdir()
    git(origin, "init", "-q", "-b", "main")
    for i in range(4):
        (origin / ".vibecheck.yaml").write_text(f"manifest: {{owner: team-{i}}}\n")
        git(origin, "add", ".")
        git(origin, "-c", "user.name=A", "-c", "user.email=a@x.io", "commit", "-q", "-m", f"c{i}")
    subprocess.run(["git", "clone", "-q", "--depth", "3", origin.as_uri(), str(work)], check=True,
                   capture_output=True)  # fmt: skip

    def commits():
        out = subprocess.run(["git", "-C", str(work), "rev-list", "--count", "HEAD"],
                             capture_output=True, text=True, check=True)  # fmt: skip
        return int(out.stdout)

    assert commits() == 3
    monkeypatch.setattr(github, "_SAFE_GIT", [])  # production forbids file:// remotes
    assert github.read_default_branch_file(work, "main", ".vibecheck.yaml") == (
        "manifest: {owner: team-3}\n")
    assert commits() == 3  # before the fix this was 1
    assert github.read_default_branch_file(work, "-evil", ".vibecheck.yaml") is None
    assert github.read_default_branch_file(work, "main", "missing.yaml") is None

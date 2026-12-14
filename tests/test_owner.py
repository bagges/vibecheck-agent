import json

from vibecheck.core.config import Manifest, OrgConfig, RepoConfig, resolve
from vibecheck.core.context import Context, GitHubInfo, detect_languages
from vibecheck.core.engine import run_checks
from vibecheck.core.models import Severity, Status
from vibecheck.core.policy import load_checks


def run(tmp_path, files, manifest=None, github=None):
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    cfg = resolve(OrgConfig(frameworks=["owasp_asvs", "internal", "gdpr"]),
                  RepoConfig(manifest=manifest or Manifest()))  # fmt: skip
    ctx = Context(repo_path=tmp_path, manifest=cfg.manifest, languages=detect_languages(tmp_path),
                  github=github)  # fmt: skip
    return {r.check_id: r for r in run_checks(ctx, load_checks(), cfg)}


def owner(tmp_path, files, **kw):
    r = run(tmp_path, files, **kw)["MNT-002"]
    return r.status, r.summary


def test_owner_is_not_a_blocker():
    assert load_checks()["MNT-002"].severity == Severity.MEDIUM  # a high failure caps the score


def test_manifest_owner_wins(tmp_path):
    status, summary = owner(tmp_path, {".github/CODEOWNERS": "* @team\n"},
                            manifest=Manifest(owner="ops@acme.io"))  # fmt: skip
    assert status == Status.PASS and "ops@acme.io" in summary and ".vibecheck.yaml" in summary


def test_owner_from_codeowners(tmp_path):
    files = {"CODEOWNERS": "# comment\n* @acme/platform alice@acme.io\n/docs/ @bob\n"}
    status, summary = owner(tmp_path, files)
    assert status == Status.PASS and "@acme/platform" in summary and "CODEOWNERS" in summary


def test_codeowners_without_owners_does_not_count(tmp_path):
    assert owner(tmp_path, {"CODEOWNERS": "*\n"})[0] == Status.FAIL


def test_owner_from_package_metadata(tmp_path):
    pkg = {"name": "x", "author": {"name": "Alice Doe", "email": "a@acme.io"}}
    status, summary = owner(tmp_path, {"package.json": json.dumps(pkg)})
    assert status == Status.PASS and "Alice Doe" in summary and "package.json" in summary
    py = '[project]\nname = "x"\nauthors = [{name = "Bob Roe", email = "b@acme.io"}]\n'
    status, summary = owner(tmp_path / "py", {"pyproject.toml": py})
    assert status == Status.PASS and "Bob Roe" in summary


def test_template_placeholders_are_not_owners(tmp_path):
    pkg = {"author": "Your Name <you@example.com>"}
    py = '[project]\nauthors = [{name = "Author", email = "author@example.com"}]\n'
    assert owner(tmp_path, {"package.json": json.dumps(pkg)})[0] == Status.FAIL
    assert owner(tmp_path / "py", {"pyproject.toml": py})[0] == Status.FAIL


def test_owner_from_readme_line(tmp_path):
    files = {"README.md": "# App\n\nMaintained by Team Payments (payments@acme.io)\n"}
    status, summary = owner(tmp_path, files)
    assert status == Status.PASS and "Team Payments" in summary and "README" in summary


def test_only_the_github_account_needs_review(tmp_path):
    gh = GitHubInfo(slug="acme/app", owner_type="Organization")
    r = run(tmp_path, {"main.py": "x = 1\n"}, github=gh)["MNT-002"]
    assert r.status == Status.NEEDS_REVIEW and "acme (organization)" in r.summary
    assert "manifest: {owner:" in r.findings[0].detail


def test_nothing_found_fails_with_a_hint(tmp_path):
    r = run(tmp_path, {"main.py": "x = 1\n"})["MNT-002"]
    assert r.status == Status.FAIL and "no owner found" in r.summary
    assert "data_classification" in r.findings[0].detail


def test_explicit_codeowners_beats_the_github_account(tmp_path):
    gh = GitHubInfo(slug="acme/app", owner_type="User")
    r = run(tmp_path, {"CODEOWNERS": "* @alice\n"}, github=gh)["MNT-002"]
    assert r.status == Status.PASS and "@alice" in r.summary


def test_undeclared_classification_without_indicators_passes(tmp_path):
    r = run(tmp_path, {"main.py": "print(1)\n"})["PRV-001"]
    assert r.status == Status.PASS and "treated as 'internal'" in r.summary


def test_undeclared_classification_with_indicators_fails_with_a_hint(tmp_path):
    files = {"app.py": "user.date_of_birth = x\n", "index.html": "<script>gtag('js')</script>"}
    results = run(tmp_path, files)
    r = results["PRV-001"]
    assert r.status == Status.FAIL and "probably 'personal'" in r.summary
    assert "data_classification: personal" in r.findings[-1].detail
    assert "no data classification is declared" in results["PRV-002"].summary


def test_declared_classification_still_passes(tmp_path):
    files = {"app.py": "user.date_of_birth = x\n"}
    r = run(tmp_path, files, manifest=Manifest(data_classification="personal"))
    assert r["PRV-001"].status == Status.PASS
    assert "declared as 'personal'" in r["PRV-002"].summary

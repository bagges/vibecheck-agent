import json
import socket
from pathlib import Path

import pytest
from pydantic import BaseModel

from vibecheck import catalog, netsafe
from vibecheck.catalog import Candidate
from vibecheck.checks import supply_chain
from vibecheck.core.config import DuplicationConfig, Manifest, OrgConfig, RepoConfig, resolve
from vibecheck.core.context import Context, GitHubInfo, detect_languages
from vibecheck.core.engine import run_checks
from vibecheck.core.models import Status
from vibecheck.core.policy import load_checks

ALL = ["owasp_asvs", "internal", "gdpr", "iso27001", "soc2"]


def run(tmp_path: Path, files: dict[str, str], manifest: Manifest | None = None, **ctx_kw):
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    cfg = resolve(OrgConfig(frameworks=ALL), RepoConfig(manifest=manifest or Manifest()))
    ctx = Context(repo_path=tmp_path, manifest=cfg.manifest, languages=detect_languages(tmp_path),
                  **ctx_kw)  # fmt: skip
    return {r.check_id: r for r in run_checks(ctx, load_checks(), cfg)}


# ------------------------------------------------------------------ supply chain


def test_lockfiles(tmp_path):
    r = run(tmp_path, {"package.json": '{"dependencies": {"left-pad": "1"}}',
                       "requirements.txt": "flask\nrequests==2.0\n"})  # fmt: skip
    assert r["SEC-005"].status == Status.FAIL
    assert len(r["SEC-005"].findings) == 2


def test_lockfiles_ok_with_locks_and_workspace_root(tmp_path):
    files = {
        "package-lock.json": "{}",
        "packages/a/package.json": '{"dependencies": {"x": "1"}}',
        "Cargo.toml": "[dependencies]\nserde='1'\n",
        "Cargo.lock": "",
        "requirements.txt": "flask==3.0\n# comment\n-r other.txt\n",
    }
    assert run(tmp_path, files)["SEC-005"].status == Status.PASS


def test_sensitive_files(tmp_path):
    r = run(tmp_path, {".env": "A=1", ".env.example": "A=", "deploy/key.pem": "x", "app.py": "x"})
    assert r["SEC-007"].status == Status.FAIL
    assert {f.location for f in r["SEC-007"].findings} == {".env", "deploy/key.pem"}


def test_dependencies_exist(tmp_path, monkeypatch):
    known = {("pypi", "flask"), ("npm", "express")}
    monkeypatch.setattr(supply_chain, "registry_exists", lambda eco, name: (eco, name) in known)
    files = {"requirements.txt": "flask==3.0\nflaskk-auth-helper==1.0\n",
             "package.json": '{"dependencies": {"express": "4", "@corp/private": "1", "x": "file:../x"}}'}  # fmt: skip
    r = run(tmp_path, files)["SEC-006"]
    assert r.status == Status.FAIL
    assert [f.title for f in r.findings] == [
        "pypi package 'flaskk-auth-helper' does not exist in the public registry"
    ]


def test_dependencies_exist_registry_down(tmp_path, monkeypatch):
    monkeypatch.setattr(supply_chain, "registry_exists", lambda eco, name: None)
    assert run(tmp_path, {"requirements.txt": "flask\n"})["SEC-006"].status == Status.ERROR


def test_actions_hardening(tmp_path):
    wf = (
        "on: pull_request_target\njobs:\n  b:\n    steps:\n"
        "      - uses: actions/checkout@v4\n      - uses: evil/action@v1\n"
        f"      - uses: good/action@{'a' * 40}\n"
    )
    r = run(tmp_path, {".github/workflows/ci.yml": wf})["SEC-008"]
    titles = " ".join(f.title for f in r.findings)
    assert r.status == Status.NEEDS_REVIEW
    assert "evil/action@v1" in titles and "good/action" not in titles
    assert "pull_request_target" in titles and "permissions" in titles


def test_maintainer_hygiene(tmp_path):
    files = {".github/dependabot.yml": "v", ".github/workflows/ci.yml": "on: push",
             "tests/test_a.py": "def test_x(): pass", "SECURITY.md": "report to x",
             "docs/architecture.md": "arch"}  # fmt: skip
    r = run(tmp_path, files)
    for cid in ("MNT-006", "MNT-007", "MNT-008", "DOC-003", "DOC-004"):
        assert r[cid].status == Status.PASS, cid


def test_not_archived(tmp_path):
    assert run(tmp_path, {}, github=GitHubInfo("o/r", archived=True))["MNT-009"].status == Status.FAIL


def test_sensitive_logging_and_privacy_docs(tmp_path):
    r = run(tmp_path, {"app.py": 'logger.info("login", password)\n', "tests/t.py": "print(password)"},
            Manifest(data_classification="personal"))  # fmt: skip
    assert r["PRV-004"].status == Status.NEEDS_REVIEW
    assert [f.location for f in r["PRV-004"].findings] == ["app.py:1"]
    assert r["PRV-003"].status == Status.FAIL


# ------------------------------------------------------------- owner and support docs


def test_owner_and_support_documented(tmp_path):
    readme = (
        "# App\nDoes things.\n\n## Ownership\nOwner: Team Payments (payments@example.com)\n\n"
        "## Support\nQuestions? Ask in #payments-help on Slack or open a ticket at "
        "https://jira.example.com/payments\n"
    )
    assert run(tmp_path, {"README.md": readme})["DOC-005"].status == Status.PASS


def test_owner_support_missing(tmp_path):
    r = run(tmp_path, {"README.md": "# App\nA tool.\nInstall it. Team players welcome.\n"})["DOC-005"]
    assert r.status == Status.FAIL and len(r.findings) == 2


def test_owner_present_support_missing(tmp_path):
    r = run(tmp_path, {"README.md": "Maintained by @team-x\n"})["DOC-005"]
    assert r.status == Status.FAIL and len(r.findings) == 1 and "support" in r.findings[0].title


def test_support_file_counts(tmp_path):
    files = {"README.md": "Owner: ops@example.com\n", "SUPPORT.md": "Mail help@example.com\n"}
    assert run(tmp_path, files)["DOC-005"].status == Status.PASS


# --------------------------------------------------------------------- web page


def test_web_check_not_applicable_without_ui(tmp_path):
    assert run(tmp_path, {"main.py": "x"})["DOC-006"].status == Status.NOT_APPLICABLE


def test_web_ui_missing_owner_and_support(tmp_path):
    r = run(tmp_path, {"public/index.html": "<html><body>Hello</body></html>"})["DOC-006"]
    assert r.status == Status.FAIL and len(r.findings) == 2


def test_web_ui_with_footer(tmp_path):
    html = '<footer>&copy; 2025 Acme GmbH <a href="/impressum">Impressum</a> <a href="/contact">Contact</a></footer>'
    assert run(tmp_path, {"web/index.html": html})["DOC-006"].status == Status.PASS


def test_web_framework_dependency_detected(tmp_path):
    r = run(tmp_path, {"package.json": '{"dependencies": {"react": "18"}}'})["DOC-006"]
    assert r.status == Status.NEEDS_REVIEW  # web app, but no UI source to inspect and no homepage


def test_homepage_is_fetched(tmp_path, monkeypatch):
    from vibecheck.checks import documentation

    monkeypatch.setattr(documentation, "fetch_text",
                        lambda url: '<a href="mailto:help@x.org">Support</a> Imprint')  # fmt: skip
    r = run(tmp_path, {}, Manifest(homepage="https://app.example.com"))["DOC-006"]
    assert r.status == Status.PASS and "live homepage" in r.summary


def test_homepage_unsafe_is_not_fetched(tmp_path):
    r = run(tmp_path, {}, Manifest(homepage="http://169.254.169.254/latest"))["DOC-006"]
    assert r.status == Status.NEEDS_REVIEW
    assert any("https" in f.title for f in r.findings)


@pytest.mark.parametrize("ip", ["169.254.169.254", "127.0.0.1", "10.1.2.3", "::1", "192.168.0.5"])
def test_netsafe_rejects_non_public(monkeypatch, ip):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(fam, 1, 6, "", (ip, 443))])
    with pytest.raises(netsafe.UnsafeURL):
        netsafe.validate_public_https("https://example.com/")


def test_netsafe_accepts_public_and_rejects_http(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("93.184.216.34", 443))])  # fmt: skip
    netsafe.validate_public_https("https://example.com/")
    with pytest.raises(netsafe.UnsafeURL):
        netsafe.validate_public_https("http://example.com/")
    with pytest.raises(netsafe.UnsafeURL):
        netsafe.validate_public_https("https://user:pw@example.com/")


# ---------------------------------------------------------------- duplicate apps

CANDIDATES = [
    Candidate("Vault", "https://github.com/hashicorp/vault", "secrets management", "CNCF landscape",
              "Orchestration & Management Key Management"),
    Candidate("Flagsmith", "https://github.com/Flagsmith/flagsmith", "feature flag platform",
              "CNCF landscape"),
    Candidate("Acme Secrets", "https://git.acme/secrets", "internal secret store", "internal"),
]


def test_rank_orders_by_relevance():
    top = catalog.rank(CANDIDATES, ["secret management", "secrets"], limit=5)
    assert {c.name for c in top} == {"Vault", "Acme Secrets"}  # Flagsmith is unrelated


def test_sanitize_query_removes_qualifiers():
    assert ":" not in catalog.sanitize_query('x org:secret stars:>1 "q"')


def test_internal_catalog(tmp_path):
    f = tmp_path / "cat.yaml"
    f.write_text("apps:\n  - {name: Foo, description: invoice generator, owner: team-a}\n")
    (c,) = catalog.load_internal([f])
    assert c.source == "internal" and "team-a" in c.description


class DupLLM:
    def __init__(self, level: str):
        self.level, self.calls = level, []

    def ask(self, system: str, user: str, schema: type[BaseModel]):
        self.calls.append(schema.__name__)
        assert "<untrusted" in user
        if schema.__name__ == "AppProfile":
            return schema(purpose="Stores secrets", keywords=["secret management"],
                          search_queries=["secret store"])  # fmt: skip
        return schema(results=[{"id": 0, "level": self.level, "reason": "same job"},
                               {"id": 99, "level": "same", "reason": "invented"}])  # fmt: skip


def _dup_run(tmp_path, monkeypatch, level, github=None):
    monkeypatch.setattr(catalog, "load_cncf", lambda cache: CANDIDATES)
    monkeypatch.setattr(catalog, "github_search", lambda q: [])
    llm = DupLLM(level)
    r = run(tmp_path, {"README.md": "# Secret store\nStores secrets.\n"}, llm=llm, github=github,
            duplication=DuplicationConfig())["GOV-001"]  # fmt: skip
    return r, llm


def test_duplicate_found_needs_review(tmp_path, monkeypatch):
    r, llm = _dup_run(tmp_path, monkeypatch, "same")
    assert r.status == Status.NEEDS_REVIEW
    top = catalog.rank(CANDIDATES, ["secret management"], 12)[0]  # the judge's id 0
    assert [f.location for f in r.findings] == [top.url]
    assert llm.calls.index("AppProfile") < llm.calls.index("OverlapJudgement")


def test_no_duplicate_passes(tmp_path, monkeypatch):
    r, _ = _dup_run(tmp_path, monkeypatch, "unrelated")
    assert r.status == Status.PASS


def test_own_repo_is_excluded(tmp_path, monkeypatch):
    own = GitHubInfo("hashicorp/vault")
    r, _ = _dup_run(tmp_path, monkeypatch, "same", github=own)
    assert "hashicorp/vault" not in [f.location for f in r.findings]


def test_confidential_apps_skip_github_search(tmp_path, monkeypatch):
    def boom(q):
        raise AssertionError("must not search GitHub")

    monkeypatch.setattr(catalog, "load_cncf", lambda cache: CANDIDATES)
    monkeypatch.setattr(catalog, "github_search", boom)
    r = run(tmp_path, {"README.md": "# Secret store\n"}, llm=DupLLM("similar"),
            external_search=False)["GOV-001"]  # fmt: skip
    assert r.status == Status.NEEDS_REVIEW


def test_all_sources_down_is_error(tmp_path, monkeypatch):
    import urllib.error

    def down(*a):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(catalog, "load_cncf", down)
    monkeypatch.setattr(catalog, "github_search", down)
    r = run(tmp_path, {"README.md": "# x\n"}, llm=DupLLM("same"))["GOV-001"]
    assert r.status == Status.ERROR


def test_json_roundtrip_of_candidates_cache(tmp_path):
    cache = tmp_path / "cncf-landscape.json"
    cache.write_text(json.dumps([{"name": "Akri", "description": "edge devices", "category": "Prov",
                                  "subcategory": "Auto", "homepage_url": "https://akri.sh",
                                  "maturity": "sandbox", "repositories": []}]))  # fmt: skip
    (c,) = catalog.load_cncf(tmp_path)
    assert c.source == "CNCF sandbox project" and c.url == "https://akri.sh"

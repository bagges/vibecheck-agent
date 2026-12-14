import subprocess
from pathlib import Path

import pytest
from pydantic import BaseModel

from vibecheck.agent.llm import extract_json
from vibecheck.core.config import OrgConfig, RepoConfig, resolve
from vibecheck.core.context import Context, detect_languages
from vibecheck.core.engine import run_checks
from vibecheck.core.models import Status, Verdict, compute_verdict
from vibecheck.core.policy import load_checks
from vibecheck.models.factory import ProviderNotAllowed, enforce_provider_policy


def make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return tmp_path


def run(tmp_path, files, repo_yaml: RepoConfig | None = None, llm=None):
    repo = make_repo(tmp_path, files)
    cfg = resolve(OrgConfig(frameworks=["owasp_asvs", "internal", "gdpr", "iso27001", "soc2"]),
                  repo_yaml or RepoConfig())  # fmt: skip
    ctx = Context(repo_path=repo, manifest=cfg.manifest, languages=detect_languages(repo), llm=llm)
    results = {r.check_id: r for r in run_checks(ctx, load_checks(), cfg)}
    return results


def test_documentation_license_and_owners(tmp_path):
    r = run(
        tmp_path,
        {"README.md": "x" * 300, "LICENSE": "MIT", ".github/CODEOWNERS": "* @team\n"},
    )
    assert r["DOC-001"].status == Status.PASS
    assert r["CMP-001"].status == Status.PASS
    assert r["MNT-001"].status == Status.PASS
    assert r["MNT-002"].status == Status.PASS  # owner from CODEOWNERS


def test_missing_docs_fail(tmp_path):
    r = run(tmp_path, {"main.py": "print(1)"})
    assert r["DOC-001"].status == Status.FAIL
    assert r["CMP-001"].status == Status.FAIL
    assert r["MNT-001"].status == Status.FAIL
    assert r["MNT-002"].status == Status.FAIL


def test_license_in_package_json(tmp_path):
    r = run(tmp_path, {"package.json": '{"license": "MIT"}'})
    assert r["CMP-001"].status == Status.PASS


def test_pii_indicator_needs_review_unless_declared(tmp_path):
    files = {"app.py": "user.date_of_birth = x\n"}
    assert run(tmp_path, files)["PRV-002"].status == Status.NEEDS_REVIEW


def test_pii_declared_passes(tmp_path):
    from vibecheck.core.config import Manifest

    repo = RepoConfig(manifest=Manifest(data_classification="personal"))
    r = run(tmp_path, {"app.py": "user.date_of_birth = x\n"}, repo)
    assert r["PRV-002"].status == Status.PASS and r["PRV-001"].status == Status.PASS


def test_missing_scanner_is_error_not_crash(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "")
    r = run(tmp_path, {"main.py": "x"})
    assert r["SEC-001"].status == Status.ERROR
    assert "not installed" in r["SEC-001"].summary


def test_llm_check_skipped_without_llm(tmp_path):
    r = run(tmp_path, {"README.md": "x" * 300})
    assert r["DOC-002"].status == Status.SKIPPED


class FakeLLM:
    def ask(self, system: str, user: str, schema: type[BaseModel]):
        assert "<untrusted" in user
        return schema(has_setup_instructions=True, has_usage_instructions=False,
                      describes_data_handling=False, consistent_with_code=True,
                      issues=["no usage section"])  # fmt: skip


def test_llm_readme_assessment_never_hard_fails(tmp_path):
    r = run(tmp_path, {"README.md": "x" * 300}, llm=FakeLLM())
    assert r["DOC-002"].status == Status.NEEDS_REVIEW


def test_verdicts(tmp_path):
    r = list(run(tmp_path, {"main.py": "x"}).values())
    assert compute_verdict(r) in (Verdict.INCOMPLETE, Verdict.REJECTED, Verdict.APPROVED_WITH_CONDITIONS)
    assert compute_verdict([]) == Verdict.APPROVED


def test_extract_json_tolerates_prose_and_trailing_commas():
    assert extract_json('Sure!\n```json\n{"a": [1, 2,],}\n```') == {"a": [1, 2]}
    with pytest.raises(ValueError):
        extract_json("no json")


def test_provider_policy():
    from vibecheck.core.config import ModelConfig

    org = OrgConfig()
    enforce_provider_policy(ModelConfig(provider="openrouter"), org, "internal")
    with pytest.raises(ProviderNotAllowed):
        enforce_provider_policy(ModelConfig(provider="openrouter"), org, "personal")
    enforce_provider_policy(ModelConfig(provider="bedrock"), org, "personal")


def test_git_based_checks(tmp_path):
    make_repo(tmp_path, {"a.txt": "x"})
    env = {"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@x", "GIT_COMMITTER_NAME": "a",
           "GIT_COMMITTER_EMAIL": "a@x", "PATH": __import__("os").environ["PATH"]}  # fmt: skip
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "i"], cwd=tmp_path, check=True, env=env)
    r = run(tmp_path, {})
    assert r["MNT-003"].status == Status.PASS
    assert r["MNT-004"].status == Status.NEEDS_REVIEW

from pathlib import Path

import pytest

from vibecheck import api


@pytest.mark.parametrize("text, slug", [
    ("octo/app", "octo/app"),
    ("https://github.com/octo/app", "octo/app"),
    ("https://github.com/octo/app.git", "octo/app"),
    ("  https://github.com/octo/app/  ", "octo/app"),
])  # fmt: skip
def test_parse_github_repo(text, slug):
    assert api.parse_github_repo(text) == slug


@pytest.mark.parametrize("text", ["", "nope", "../etc/passwd", "a/b/c", "-x/y", "a/..",
                                  "https://evil.com/a/b", "C:\\x\\y", "o/r\nx", "a" * 300])
def test_parse_github_repo_rejects(text):
    assert api.parse_github_repo(text) is None


def test_scan_github_validates_before_cloning():
    with pytest.raises(ValueError, match="GitHub"):
        api.scan_github("../x", "a" * 40)
    with pytest.raises(ValueError, match="40-character"):
        api.scan_github("octo/app", "main")


def test_public_names_resolve():
    for name in api.__all__:
        assert getattr(api, name) is not None
    assert api.API_VERSION == 1 and api.POWERED_BY == "vibecheck-agent"


def test_llm_model_id(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("llm_enabled: true\nmodel: {provider: bedrock, model_id: eu.m}\n")
    assert api.llm_model_id(cfg) == "eu.m"
    cfg.write_text("llm_enabled: false\n")
    assert api.llm_model_id(cfg) is None

def test_explicit_token_reaches_git_only_as_a_one_off_option(monkeypatch):
    import base64

    from vibecheck import github

    seen = []

    def fake_git(cmd, what):
        seen.append(cmd)
        if "init" in cmd or "checkout" in cmd:
            return
        Path(cmd[cmd.index("-C") + 1]).mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("GITHUB_TOKEN", "service-token")
    monkeypatch.setattr(github, "_git", fake_git)
    sha = "a" * 40
    with github.clone("octo/private", sha, token="user-token"):
        pass
    fetch = next(c for c in seen if "fetch" in c)
    header = next(a for a in fetch if a.startswith("http.extraheader="))
    assert base64.b64decode(header.rsplit(" ", 1)[1]) == b"x-access-token:user-token"
    assert not any("user-token" in a or "service-token" in a for c in seen for a in c if a != header)
    assert "user-token" not in " ".join(github.git_env().values())


def test_private_scan_keeps_code_out_of_external_search(monkeypatch):
    from vibecheck import service

    seen = {}

    def fake_info(slug, token=None):
        seen["info"] = token

    def boom(*a, **k):
        seen["clone"] = k.get("token") or (a[4] if len(a) > 4 else None)
        raise RuntimeError("stop")

    monkeypatch.setattr(service.github, "fetch_info", fake_info)
    monkeypatch.setattr(service.github, "clone", boom)
    with pytest.raises(RuntimeError):
        api.scan_github("octo/app", "a" * 40, github_token="t0k", private=True)
    assert seen == {"info": "t0k", "clone": "t0k"}

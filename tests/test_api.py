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

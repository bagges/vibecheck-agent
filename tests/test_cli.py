from typer.testing import CliRunner

from vibecheck.entrypoints.cli import app

runner = CliRunner()


def test_missing_model_id_is_a_one_line_error(tmp_path, monkeypatch):
    monkeypatch.delenv("VIBECHECK_MODEL_ID", raising=False)
    result = runner.invoke(app, ["scan", str(tmp_path), "--llm"])
    assert result.exit_code == 2
    assert "no model_id configured" in result.output
    assert "Traceback" not in result.output


def test_openrouter_blocked_for_personal_apps(tmp_path, monkeypatch):
    (tmp_path / ".vibecheck.yaml").write_text("manifest: {data_classification: personal}\n")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--llm", "--provider", "openrouter", "--model-id", "a/b"]
    )
    assert result.exit_code == 2 and "not allowed" in result.output


def test_missing_openrouter_key(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    result = runner.invoke(
        app, ["scan", str(tmp_path), "--llm", "--provider", "openrouter", "--model-id", "a/b"]
    )
    assert result.exit_code == 2 and "OPENROUTER_API_KEY" in result.output

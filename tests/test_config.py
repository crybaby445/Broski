from __future__ import annotations

from pathlib import Path

import pytest

from broski.core.config import AppSettings, load_settings


def test_default_bind_is_loopback() -> None:
    assert AppSettings().host == "127.0.0.1"


def test_default_provider_is_deepseek(tmp_path: Path) -> None:
    settings = load_settings(tmp_path)
    assert settings.llm.provider == "deepseek"
    assert settings.llm.model == "deepseek-chat"


def test_repo_config_defaults() -> None:
    settings = load_settings(Path(__file__).resolve().parents[1] / "config")
    assert settings.app.host == "127.0.0.1"
    assert settings.llm.provider == "deepseek"
    assert settings.scope.require_structured_authorization is True


def test_yaml_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "default.yaml").write_text("app:\n  port: 9000\nllm:\n  provider: claude\n")
    monkeypatch.setenv("BROSKI_LLM__MODEL", "claude-sonnet-4-20250514")
    monkeypatch.setenv("BROSKI_SCOPE__ALLOW_AUTHORIZATION_DOCUMENT_UPLOAD", "false")

    settings = load_settings(tmp_path)

    assert settings.app.port == 9000
    assert settings.llm.provider == "claude"
    assert settings.llm.model == "claude-sonnet-4-20250514"
    assert settings.scope.allow_authorization_document_upload is False


def test_dotenv_loading_and_shell_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BROSKI_DISABLE_DOTENV", raising=False)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "default.yaml").write_text("llm:\n  provider: deepseek\n")
    (tmp_path / ".env").write_text(
        "# local secrets\n"
        "export BROSKI_LLM__MODEL='dotenv-model'\n"
        "BROSKI_LLM__MAX_CALLS_PER_ANALYSIS=3\n"
        "DEEPSEEK_API_KEY=dotenv-key\n"
        "BROSKI_APP__PORT=9001\n"
    )
    monkeypatch.setenv("BROSKI_APP__PORT", "9999")
    monkeypatch.delenv("BROSKI_LLM__MAX_CALLS_PER_ANALYSIS", raising=False)
    monkeypatch.delenv("BROSKI_LLM__MODEL", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    settings = load_settings(config_dir)

    assert settings.llm.model == "dotenv-model"
    assert settings.llm.max_calls_per_analysis == 3
    assert settings.app.port == 9999
    import os

    assert os.environ["DEEPSEEK_API_KEY"] == "dotenv-key"
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)


def test_explicit_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BROSKI_DISABLE_DOTENV", raising=False)
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "default.yaml").write_text("llm:\n  provider: deepseek\n")
    env_file = tmp_path / "custom.env"
    env_file.write_text("BROSKI_LLM__MODEL=explicit-model\n")
    monkeypatch.setenv("BROSKI_ENV_FILE", str(env_file))
    monkeypatch.delenv("BROSKI_LLM__MODEL", raising=False)

    settings = load_settings(config_dir)

    assert settings.llm.model == "explicit-model"
    monkeypatch.delenv("BROSKI_ENV_FILE", raising=False)

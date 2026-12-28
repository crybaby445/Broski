"""Configuration loading: defaults in code, YAML overlays, environment overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

ENV_PREFIX = "BROSKI_"


class AppSettings(BaseModel):
    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: Path = Path("data")
    database_url: str | None = None
    log_level: str = "INFO"

    @field_validator("log_level")
    @classmethod
    def _normalize_log_level(cls, value: str) -> str:
        return value.upper()


class LLMSettings(BaseModel):
    provider: str = "deepseek"
    model: str = "deepseek-chat"
    base_url: str | None = "https://api.deepseek.com/v1"
    api_key_env: str = "DEEPSEEK_API_KEY"
    max_tokens: int = 4096
    timeout_seconds: float = Field(default=30.0, gt=0)
    max_calls_per_analysis: int = Field(default=8, ge=1, le=100)
    max_total_tokens_per_analysis: int = Field(default=20000, ge=1)
    command: list[str] | None = None


class ScopeSettings(BaseModel):
    require_structured_authorization: bool = True
    allow_authorization_document_upload: bool = True


class ToolSettings(BaseModel):
    nmap_path: str = "nmap"
    command_timeout_seconds: float = Field(default=120.0, gt=0)
    http_timeout_seconds: float = Field(default=10.0, gt=0)
    max_http_body_bytes: int = Field(default=200_000, ge=1024)
    max_output_bytes: int = Field(default=2_000_000, ge=1024)
    max_redirects: int = Field(default=3, ge=0, le=10)
    max_dir_paths: int = Field(default=25, ge=1, le=200)


class WorkerSettings(BaseModel):
    inline: bool = True
    poll_interval_seconds: float = Field(default=0.5, gt=0)


class Settings(BaseModel):
    app: AppSettings = Field(default_factory=AppSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    tools: ToolSettings = Field(default_factory=ToolSettings)
    worker: WorkerSettings = Field(default_factory=WorkerSettings)


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        current = merged.get(key)
        if isinstance(value, dict) and isinstance(current, dict):
            merged[key] = _deep_merge(current, value)
        else:
            merged[key] = value
    return merged


def _find_config_dir() -> Path:
    env_dir = os.environ.get("BROSKI_CONFIG_DIR")
    if env_dir:
        return Path(env_dir)
    cwd_config = Path.cwd() / "config"
    if (cwd_config / "default.yaml").exists():
        return cwd_config
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "config"
        if (candidate / "default.yaml").exists():
            return candidate
    return cwd_config


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    merged = dict(data)
    for key, value in os.environ.items():
        if not key.startswith(ENV_PREFIX):
            continue
        parts = key[len(ENV_PREFIX) :].lower().split("__")
        if len(parts) < 2:
            continue
        target: dict[str, Any] = merged
        for part in parts[:-1]:
            child = target.get(part)
            if not isinstance(child, dict):
                child = {}
                target[part] = child
            target = child
        target[parts[-1]] = value
    return merged


def load_settings(config_dir: Path | None = None) -> Settings:
    directory = config_dir if config_dir is not None else _find_config_dir()
    data: dict[str, Any] = {}
    for filename in ("default.yaml", "local.yaml"):
        path = directory / filename
        if path.is_file():
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if not isinstance(loaded, dict):
                raise ValueError(f"Config file {path} must contain a mapping")
            data = _deep_merge(data, loaded)
    return Settings.model_validate(_apply_env_overrides(data))


def ensure_data_dirs(settings: Settings) -> None:
    for path in (
        settings.app.data_dir,
        settings.app.data_dir / "artifacts",
        settings.app.data_dir / "logs",
        settings.app.data_dir / "tmp",
    ):
        path.mkdir(parents=True, exist_ok=True)

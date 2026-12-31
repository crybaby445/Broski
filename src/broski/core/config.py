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
    region: str | None = None
    max_tokens: int = 4096
    timeout_seconds: float = Field(default=30.0, gt=0)
    max_calls_per_analysis: int = Field(default=40, ge=1, le=1000)
    max_total_tokens_per_analysis: int = Field(default=200000, ge=1)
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
    katana_path: str = "katana"
    katana_expected_version: str | None = None
    katana_max_depth: int = Field(default=2, ge=1, le=5)
    katana_rate_limit: int = Field(default=5, ge=1, le=100)
    katana_concurrency: int = Field(default=2, ge=1, le=50)
    nuclei_path: str = "nuclei"
    nuclei_expected_version: str | None = None
    nuclei_templates_dir: str = "nuclei-templates"
    nuclei_rate_limit: int = Field(default=5, ge=1, le=100)
    nuclei_concurrency: int = Field(default=2, ge=1, le=50)
    ffuf_path: str = "ffuf"
    ffuf_expected_version: str | None = None
    ffuf_wordlist: str = "wordlists/common.txt"
    ffuf_rate_limit: int = Field(default=20, ge=1, le=200)
    ffuf_concurrency: int = Field(default=2, ge=1, le=50)
    httpx_path: str = "httpx"
    httpx_expected_version: str | None = None
    httpx_rate_limit: int = Field(default=5, ge=1, le=100)
    httpx_concurrency: int = Field(default=2, ge=1, le=50)
    naabu_path: str = "naabu"
    naabu_expected_version: str | None = None
    naabu_rate_limit: int = Field(default=20, ge=1, le=200)
    naabu_concurrency: int = Field(default=2, ge=1, le=50)
    naabu_top_ports: int = Field(default=100, ge=1, le=1000)
    subfinder_path: str = "subfinder"
    subfinder_expected_version: str | None = None
    whatweb_path: str = "whatweb"
    whatweb_expected_version: str | None = None
    amass_path: str = "amass"
    amass_expected_version: str | None = None
    feroxbuster_path: str = "feroxbuster"
    feroxbuster_expected_version: str | None = None
    feroxbuster_wordlist: str = "wordlists/common.txt"
    feroxbuster_rate_limit: int = Field(default=10, ge=1, le=200)
    feroxbuster_concurrency: int = Field(default=2, ge=1, le=50)
    gobuster_path: str = "gobuster"
    gobuster_expected_version: str | None = None
    gobuster_wordlist: str = "wordlists/common.txt"
    gobuster_concurrency: int = Field(default=2, ge=1, le=50)
    wpscan_path: str = "wpscan"
    wpscan_expected_version: str | None = None
    wpscan_max_threads: int = Field(default=2, ge=1, le=20)
    nikto_path: str = "nikto"
    nikto_expected_version: str | None = None
    nikto_maxtime_seconds: int = Field(default=300, ge=30, le=3600)
    nikto_command_timeout_seconds: float = Field(default=60.0, gt=0)


class WorkerSettings(BaseModel):
    inline: bool = True
    poll_interval_seconds: float = Field(default=0.5, gt=0)
    lease_seconds: float = Field(default=60.0, gt=0)
    heartbeat_interval_seconds: float = Field(default=5.0, gt=0)


class SkillsSettings(BaseModel):
    dir: str = "skills"
    enabled: list[str] | None = None


class IntelSettings(BaseModel):
    enabled: bool = True
    snapshot_path: str | None = "config/intel/cve_snapshot.json"
    max_records: int = Field(default=50, ge=1, le=500)
    online_enabled: bool = False
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    osv_url: str = "https://api.osv.dev/v1/query"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    online_timeout_seconds: float = Field(default=10.0, gt=0)
    nvd_api_key_env: str = "NVD_API_KEY"
    web_research_url: str | None = None
    web_research_token_env: str = "BROSKI_WEB_RESEARCH_TOKEN"
    cache_ttl_seconds: int = Field(default=86400, ge=0)


class PlanSettings(BaseModel):
    max_concurrent_tasks: int = Field(default=2, ge=1, le=10)
    max_cycles: int = Field(default=4, ge=1, le=20)
    max_replans: int = Field(default=2, ge=0, le=10)
    max_runtime_minutes: int = Field(default=30, ge=1)
    max_task_retries: int = Field(default=1, ge=0, le=5)
    require_evidence_validation: bool = True


class ExploitIntelSettings(BaseModel):
    enabled: bool = False
    github_api_url: str = "https://api.github.com/search/repositories"
    gitlab_api_url: str = "https://gitlab.com/api/v4"
    packetstorm_search_url: str = "https://packetstormsecurity.com/search/"
    timeout_seconds: float = Field(default=10.0, gt=0)
    max_candidates: int = Field(default=10, ge=1, le=50)
    searchsploit_enabled: bool = True
    searchsploit_path: str = "searchsploit"
    exploitdb_root: str = "/usr/share/exploitdb"


class ValidationProbeSettings(BaseModel):
    enabled: bool = False
    nuclei_tags: list[str] = Field(
        default_factory=lambda: ["cve", "exposure", "misconfiguration", "headers", "ssl", "tech"]
    )
    nuclei_severity: list[str] = Field(
        default_factory=lambda: ["info", "low", "medium", "high", "critical"]
    )
    nuclei_excluded_tags: list[str] = Field(
        default_factory=lambda: [
            "fuzz",
            "bruteforce",
            "dos",
            "intrusive",
            "interactsh",
            "oob",
            "fuzzing",
        ]
    )
    nuclei_max_templates: int = Field(default=50, ge=1, le=500)
    rate_limit: int = Field(default=5, ge=1, le=100)
    timeout_seconds: float = Field(default=60.0, gt=0)


class ExploitReviewSettings(BaseModel):
    max_bytes: int = Field(default=1_000_000, ge=1024, le=10_000_000)
    quarantine_dir: str = "exploit_quarantine"
    allow_archives: bool = False
    allowed_hosts: list[str] = Field(
        default_factory=lambda: [
            "raw.githubusercontent.com",
            "github.com",
            "www.exploit-db.com",
            "exploit-db.com",
            "gitlab.com",
        ]
    )
    fetch_timeout_seconds: float = Field(default=15.0, gt=0)
    auto_quarantine: bool = False
    require_dynamic_validation: bool = True


class ToolRunnerSettings(BaseModel):
    url: str | None = None
    manager_url: str | None = None
    manager_token_env: str = "BROSKI_RUNNER_MANAGER_TOKEN"
    token_env: str = "BROSKI_TOOL_RUNNER_TOKEN"
    timeout_seconds: float = Field(default=300.0, gt=0)


class AuthSettings(BaseModel):
    enabled: bool = False
    cookie_name: str = "broski_api_key"
    cookie_secure: bool = False
    sso_header: str | None = None


class Settings(BaseModel):
    app: AppSettings = Field(default_factory=AppSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    tools: ToolSettings = Field(default_factory=ToolSettings)
    worker: WorkerSettings = Field(default_factory=WorkerSettings)
    skills: SkillsSettings = Field(default_factory=SkillsSettings)
    intel: IntelSettings = Field(default_factory=IntelSettings)
    plans: PlanSettings = Field(default_factory=PlanSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    tool_runner: ToolRunnerSettings = Field(default_factory=ToolRunnerSettings)
    exploit_intel: ExploitIntelSettings = Field(default_factory=ExploitIntelSettings)
    exploit_review: ExploitReviewSettings = Field(default_factory=ExploitReviewSettings)
    validation_probes: ValidationProbeSettings = Field(default_factory=ValidationProbeSettings)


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


def _parse_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key or not key.replace("_", "").isalnum() or key[0].isdigit():
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def _load_dotenv(config_dir: Path) -> None:
    if os.environ.get("BROSKI_DISABLE_DOTENV", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ):
        return
    env_file = os.environ.get("BROSKI_ENV_FILE")
    candidates: list[Path] = (
        [Path(env_file)] if env_file else [config_dir / ".env", config_dir.parent / ".env"]
    )
    for candidate in candidates:
        if not candidate.is_file():
            continue
        for key, value in _parse_dotenv(candidate).items():
            os.environ.setdefault(key, value)
        return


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
    _load_dotenv(directory)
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

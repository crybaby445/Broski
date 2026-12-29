from __future__ import annotations

import json
from pathlib import Path

from broski.core.config import Settings
from broski.db.models import AssessmentProject
from broski.domain.policy import TOOL_SPECS, PolicyEngine, RiskTier
from broski.tools.adapters import get_adapter, list_adapter_methods
from broski.tools.adapters.common import HttpFetchOutcome
from broski.tools.base import ToolContext
from broski.tools.http_client import FetchedResponse, HttpTarget


def _fake_binary(
    tmp_path: Path, name: str, version_line: str, extra_code: str
) -> Path:
    script = tmp_path / name
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "version_args = ('--version', '-V', '-version', '-Version')\n"
        "if any(a in version_args for a in sys.argv[1:]) or sys.argv[1:] == ['version']:\n"
        f"    print({version_line!r})\n"
        "    sys.exit(0)\n"
        f"{extra_code}\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _context(
    settings: Settings,
    tmp_path: Path,
    *,
    method: str,
    target: str = "http://127.0.0.1:8080/",
    host: str = "127.0.0.1",
    port: int = 8080,
) -> ToolContext:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    project = AssessmentProject(id="p1", name="Recon Lab", status="active")
    return ToolContext(
        job_id="job-1",
        project_id="p1",
        method=method,
        target=target,
        host=host,
        resolved_ips=["127.0.0.1"],
        port=port,
        protocol="tcp",
        parameters={},
        limits={"max_rate_per_second": 10, "max_concurrency": 2},
        workspace=workspace,
        data_dir=tmp_path / "data",
        settings=settings.tools,
        policy_engine=PolicyEngine(),
        project=project,
    )


def test_new_recon_tool_catalog_and_registry() -> None:
    assert TOOL_SPECS["whatweb"].tier == RiskTier.PASSIVE
    assert TOOL_SPECS["whatweb"].requires_approval is False
    assert TOOL_SPECS["amass"].tier == RiskTier.PASSIVE
    assert TOOL_SPECS["amass"].requires_approval is False
    assert TOOL_SPECS["feroxbuster"].tier == RiskTier.ACTIVE
    assert TOOL_SPECS["gobuster"].tier == RiskTier.ACTIVE
    assert TOOL_SPECS["wpscan"].tier == RiskTier.CONSEQUENTIAL
    assert TOOL_SPECS["wpscan"].requires_approval is True
    assert TOOL_SPECS["nikto"].tier == RiskTier.CONSEQUENTIAL
    assert TOOL_SPECS["nikto"].requires_approval is True
    assert TOOL_SPECS["http_methods"].tier == RiskTier.PASSIVE
    assert TOOL_SPECS["http_methods"].requires_approval is False
    methods = set(list_adapter_methods())
    for method in (
        "whatweb",
        "amass",
        "feroxbuster",
        "gobuster",
        "wpscan",
        "nikto",
        "http_methods",
    ):
        assert method in methods
        assert get_adapter(method) is not None


def test_whatweb_adapter_json_scope_filter(tmp_path: Path, settings: Settings) -> None:
    payload = [
        {
            "target": "http://127.0.0.1:8080/",
            "http_status": 200,
            "plugins": {
                "HTTPServer": {"string": ["nginx"]},
                "Python": {"version": ["3.13"]},
            },
        },
        {
            "target": "http://evil.example.net/",
            "http_status": 200,
            "plugins": {"Nginx": {}},
        },
    ]
    script = _fake_binary(
        tmp_path,
        "fake_whatweb",
        "WhatWeb version 0.6.4",
        "import json\n"
        "path = next(a.split('=',1)[1] for a in sys.argv if a.startswith('--log-json='))\n"
        f"open(path, 'w').write(json.dumps({payload!r}))\n",
    )
    test_settings = settings.model_copy(
        update={"tools": settings.tools.model_copy(update={"whatweb_path": str(script)})}
    )
    result = get_adapter("whatweb").execute(
        _context(test_settings, tmp_path, method="whatweb")
    )
    assert result.evidence_kind == "whatweb_json"
    assert result.summary["result_count"] == 1
    assert result.summary["results"][0]["status_code"] == 200
    assert "HTTPServer" in result.summary["results"][0]["technology"]
    assert result.summary["skipped_out_of_scope"][0]["url"] == "http://evil.example.net/"


def test_feroxbuster_adapter_jsonl_scope_filter(
    tmp_path: Path, settings: Settings
) -> None:
    lines = [
        {"type": "configuration", "target_url": "http://127.0.0.1:8080/"},
        {
            "type": "response",
            "url": "http://127.0.0.1:8080/robots.txt",
            "path": "/robots.txt",
            "status": 200,
            "content_length": 33,
            "headers": {"content-type": "text/plain"},
        },
        {
            "type": "response",
            "url": "http://evil.example.net/secret",
            "path": "/secret",
            "status": 200,
            "content_length": 10,
        },
    ]
    jsonl = "\n".join(json.dumps(line) for line in lines)
    script = _fake_binary(
        tmp_path,
        "fake_ferox",
        "feroxbuster 2.13.1",
        "path = sys.argv[sys.argv.index('--output') + 1]\n"
        f"open(path, 'w').write({jsonl!r} + '\\n')\n",
    )
    test_settings = settings.model_copy(
        update={
            "tools": settings.tools.model_copy(
                update={"feroxbuster_path": str(script)}
            )
        }
    )
    result = get_adapter("feroxbuster").execute(
        _context(test_settings, tmp_path, method="feroxbuster")
    )
    assert result.evidence_kind == "feroxbuster_json"
    assert result.summary["discovered_count"] == 1
    assert result.summary["discovered"][0]["url"] == "http://127.0.0.1:8080/robots.txt"
    assert result.summary["discovered"][0]["content_type"] == "text/plain"
    assert result.summary["skipped_out_of_scope"][0]["url"] == "http://evil.example.net/secret"
    command = result.summary["command"]
    assert "--json" in command
    assert "--no-state" in command
    assert "--no-recursion" in command


def test_gobuster_adapter_text_scope_filter(
    tmp_path: Path, settings: Settings
) -> None:
    text = (
        "http://127.0.0.1:8080/robots.txt (Status: 200) [Size: 33]\n"
        "http://evil.example.net/secret (Status: 200) [Size: 10]\n"
    )
    script = _fake_binary(
        tmp_path,
        "fake_gobuster",
        "gobuster version 3.8.2",
        "path = sys.argv[sys.argv.index('--output') + 1]\n"
        f"open(path, 'w').write({text!r})\n",
    )
    test_settings = settings.model_copy(
        update={
            "tools": settings.tools.model_copy(update={"gobuster_path": str(script)})
        }
    )
    result = get_adapter("gobuster").execute(
        _context(test_settings, tmp_path, method="gobuster")
    )
    assert result.evidence_kind == "gobuster_text"
    assert result.summary["discovered_count"] == 1
    assert result.summary["discovered"][0]["path"] == "/robots.txt"
    assert result.summary["skipped_out_of_scope"][0]["url"] == "http://evil.example.net/secret"
    assert "--status-codes-blacklist" in result.summary["command"]
    assert "--expanded" in result.summary["command"]


def test_amass_adapter_subdomains(tmp_path: Path, settings: Settings) -> None:
    stdout = "app.example.com\napi.example.com\n[INF] noise\napp.example.com\n"
    script = _fake_binary(
        tmp_path,
        "fake_amass",
        "Amass v4.2.0",
        f"print({stdout!r}, end='')\n",
    )
    test_settings = settings.model_copy(
        update={"tools": settings.tools.model_copy(update={"amass_path": str(script)})}
    )
    result = get_adapter("amass").execute(
        _context(
            test_settings,
            tmp_path,
            method="amass",
            target="example.com",
            host="example.com",
            port=80,
        )
    )
    assert result.evidence_kind == "amass_text"
    assert result.summary["subdomain_count"] == 2
    assert [item["host"] for item in result.summary["subdomains"]] == [
        "app.example.com",
        "api.example.com",
    ]
    assert result.summary["command"][1:5] == ["enum", "-passive", "-d", "example.com"]


def test_wpscan_adapter_json_summary(tmp_path: Path, settings: Settings) -> None:
    payload = {
        "target_url": "http://127.0.0.1:8080/",
        "version": {"number": "6.5.2"},
        "plugins": {"contact-form-7": {"version": {"number": "5.8"}}},
        "themes": {"twentytwentyfour": {}},
        "users": {"admin": {}},
        "interesting_findings": [{"to_s": "XML-RPC seems to be enabled"}],
        "vulnerabilities": {"old-plugin": {}},
    }
    script = _fake_binary(
        tmp_path,
        "fake_wpscan",
        "Current Version: 3.8.28",
        f"import json\nprint(json.dumps({payload!r}))\n",
    )
    test_settings = settings.model_copy(
        update={"tools": settings.tools.model_copy(update={"wpscan_path": str(script)})}
    )
    result = get_adapter("wpscan").execute(
        _context(test_settings, tmp_path, method="wpscan")
    )
    assert result.evidence_kind == "wpscan_json"
    assert result.summary["wordpress_version"] == "6.5.2"
    assert result.summary["plugin_names"] == ["contact-form-7"]
    assert result.summary["user_names"] == ["admin"]
    assert result.summary["vulnerability_count"] == 1
    assert result.services[0].product == "WordPress"
    assert "--stealthy" in result.summary["command"]


def test_nikto_adapter_text_findings(tmp_path: Path, settings: Settings) -> None:
    stdout = (
        "+ Server: nginx\n"
        "+ [999996] /robots.txt: contains 1 entry which should be manually viewed.\n"
    )
    script = _fake_binary(
        tmp_path,
        "fake_nikto",
        "Nikto 2.6.0",
        f"print({stdout!r}, end='')\n",
    )
    test_settings = settings.model_copy(
        update={"tools": settings.tools.model_copy(update={"nikto_path": str(script)})}
    )
    result = get_adapter("nikto").execute(
        _context(test_settings, tmp_path, method="nikto")
    )
    assert result.evidence_kind == "nikto_text"
    assert result.summary["finding_count"] == 1
    assert result.findings
    assert result.findings[0].title == "Nikto 999996: /robots.txt"
    assert "-Tuning" in result.summary["command"]
    assert "123b" in result.summary["command"]


def test_http_methods_adapter_probes_benign_path_for_allow_put(
    tmp_path: Path, settings: Settings, monkeypatch: object
) -> None:
    calls: list[str] = []

    def fake_fetch(context: ToolContext, target: HttpTarget, **kwargs: object) -> HttpFetchOutcome:
        calls.append(target.path)
        if len(calls) == 1:
            status = 405
            headers = {"allow": "GET, HEAD, POST"}
            url = "http://127.0.0.1:8080/"
        else:
            status = 200
            headers = {"allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"}
            url = "http://127.0.0.1:8080/broski-options-probe.txt"
        response = FetchedResponse(
            url=url,
            status_code=status,
            headers=headers,
            header_items=list(headers.items()),
            body=b"",
            truncated=False,
        )
        return HttpFetchOutcome(response=response, redirects=[], blocked_redirect=None)

    import broski.tools.adapters.http_methods as http_methods_module

    monkeypatch.setattr(http_methods_module, "fetch_with_redirects", fake_fetch)  # type: ignore[attr-defined]
    result = get_adapter("http_methods").execute(
        _context(settings, tmp_path, method="http_methods")
    )
    assert result.evidence_kind == "http_methods"
    assert result.summary["put_allowed"] is True
    assert result.summary["headers"]["allow"].endswith("PUT, DELETE, OPTIONS")
    assert calls == ["/", "/broski-options-probe.txt"]

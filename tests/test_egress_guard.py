from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from broski.tool_runner import egress_guard, manager


def test_manager_fails_closed_when_guard_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BROSKI_EGRESS_GUARD_URL", raising=False)
    monkeypatch.delenv("BROSKI_EGRESS_GUARD_SOCKET", raising=False)
    monkeypatch.setenv("BROSKI_EGRESS_REQUIRE_GUARD", "true")
    with pytest.raises(RuntimeError, match="egress guard is required"):
        manager._guard_configured()


def test_guard_requires_token_and_applies_ipv6_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setenv("BROSKI_EGRESS_GUARD_TOKEN", "secret")
    monkeypatch.setattr(egress_guard.subprocess, "run", fake_run)
    client = TestClient(egress_guard.create_app())
    payload = {
        "chain": "BROSKI-EG-abcdef123456",
        "subnet": "fd00:1234::/64",
        "allowed": [{"ip": "fd00:1234::10", "protocol": "tcp", "port": 8983}],
    }
    assert client.post("/apply", json=payload).status_code == 403
    response = client.post("/apply", json=payload, headers={"X-Egress-Guard-Token": "secret"})
    assert response.status_code == 200
    commands = [" ".join(call) for call in calls]
    assert any(cmd.startswith("ip6tables -N BROSKI-EG-abcdef123456") for cmd in commands)
    assert any("BROSKI_EGRESS_DENY" in cmd for cmd in commands)
    assert any(
        "ip6tables -I DOCKER-USER 1 -s fd00:1234::/64 -j BROSKI-EG-abcdef123456" in cmd
        for cmd in commands
    )

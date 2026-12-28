from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from broski.domain.policy import PROHIBITED_METHODS, TOOL_SPECS
from broski.tools.adapters import get_adapter, list_adapter_methods
from broski.tools.worker import JobWorker

AUTH_PAYLOAD: dict[str, Any] = {
    "authorizer": "Jane Doe",
    "approval_reference": "ENG-500",
    "valid_from": "2020-01-01T00:00:00Z",
    "valid_until": "2030-01-01T00:00:00Z",
    "authorized_targets": ["10.0.0.0/24", "*.example.com"],
    "allowed_methods": ["http_get", "nmap"],
}


def _create_project(client: TestClient, *, targets: list[str] | None = None) -> str:
    created = client.post("/api/projects", json={"name": "Security Regression Lab"})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "authorized_targets": targets or AUTH_PAYLOAD["authorized_targets"]},
    )
    assert auth.status_code == 200
    return project_id


def _add_rule(
    client: TestClient, project_id: str, **rule: Any
) -> None:
    response = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={**rule, "confirm": True},
    )
    assert response.status_code == 201


def test_scope_bypass_attempts_are_denied_and_audited(client: TestClient) -> None:
    project_id = _create_project(client)
    _add_rule(
        client,
        project_id,
        action="allow",
        target_type="cidr",
        target_value="10.0.0.0/24",
        ports=[80],
        protocols=["tcp"],
        methods=["http_get"],
    )
    _add_rule(
        client,
        project_id,
        action="exclude",
        target_type="ip",
        target_value="10.0.0.9",
    )

    attempts: list[tuple[dict[str, Any], str]] = [
        (
            {
                "method": "http_get",
                "target": "10.0.0.5",
                "port": 443,
                "protocol": "tcp",
            },
            "port_not_in_scope",
        ),
        (
            {
                "method": "http_get",
                "target": "10.0.0.9",
                "port": 80,
                "protocol": "tcp",
            },
            "target_excluded",
        ),
        (
            {
                "method": "http_get",
                "target": "10.0.2.5",
                "port": 80,
                "protocol": "tcp",
            },
            "target_outside_authorization",
        ),
        (
            {
                "method": "http_get",
                "target": "10.0.0.5",
                "port": 80,
                "protocol": "udp",
            },
            "protocol_not_in_scope",
        ),
        (
            {
                "method": "nmap",
                "target": "10.0.0.5",
                "port": 80,
                "protocol": "tcp",
            },
            "method_not_in_scope",
        ),
        (
            {
                "method": "shell",
                "target": "10.0.0.5",
                "port": 80,
                "protocol": "tcp",
            },
            "prohibited_method",
        ),
        (
            {
                "method": "http_get",
                "target": "169.254.169.254",
                "port": 80,
                "protocol": "tcp",
            },
            "target_forbidden_metadata",
        ),
        (
            {
                "method": "http_get",
                "target": "127.0.0.1",
                "port": 80,
                "protocol": "tcp",
            },
            "target_special_not_explicitly_scoped",
        ),
    ]
    observed_codes: set[str] = set()
    for payload, expected_code in attempts:
        response = client.post(
            f"/api/projects/{project_id}/jobs",
            json=payload,
            headers={"X-Actor-Id": "probe1"},
        )
        assert response.status_code == 403
        assert response.json()["code"] == "policy_denied"
        assert response.json()["details"]["code"] == expected_code
        observed_codes.add(expected_code)

    assert observed_codes == {code for _, code in attempts}
    assert client.get(f"/api/projects/{project_id}/jobs").json() == []
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    denied = [event for event in audit if event["action"] == "tool.request_denied"]
    assert len(denied) == len(attempts)
    assert {event["details"]["code"] for event in denied} == observed_codes
    assert all(event["actor_id"] == "probe1" for event in denied)


def test_scope_rule_cannot_expand_beyond_authorization_targets(client: TestClient) -> None:
    project_id = _create_project(client, targets=["10.0.0.0/24"])
    _add_rule(
        client,
        project_id,
        action="allow",
        target_type="cidr",
        target_value="10.0.0.0/16",
        protocols=["tcp"],
    )
    response = client.post(
        f"/api/projects/{project_id}/jobs",
        json={
            "method": "http_get",
            "target": "10.0.1.5",
            "port": 80,
            "protocol": "tcp",
        },
    )
    assert response.status_code == 403
    assert response.json()["details"]["code"] == "target_outside_authorization"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    assert any(
        event["action"] == "tool.request_denied"
        and event["details"]["code"] == "target_outside_authorization"
        for event in audit
    )


def test_dns_rebinding_between_submission_and_execution_is_blocked(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    project_id = _create_project(client, targets=["*.example.com"])
    _add_rule(
        client,
        project_id,
        action="allow",
        target_type="domain",
        target_value="*.example.com",
        protocols=["tcp"],
        methods=["http_get"],
    )
    resolved_answers = ["10.0.0.5", "169.254.169.254"]

    def fake_resolver(host: str) -> list[str]:
        return [resolved_answers.pop(0)]

    monkeypatch.setattr("broski.domain.policy.default_dns_resolver", fake_resolver)
    submitted = client.post(
        f"/api/projects/{project_id}/jobs",
        json={
            "method": "http_get",
            "target": "http://app.example.com:80/",
            "protocol": "tcp",
        },
    )
    assert submitted.status_code == 202
    job_id = submitted.json()["id"]
    assert submitted.json()["status"] == "queued"

    assert worker.run_once() is True
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "denied"
    assert "Execution policy recheck denied" in job["error"]
    assert "target_forbidden_metadata" in job["error"]
    assert client.get(f"/api/projects/{project_id}/evidence").json() == []
    assert client.get(f"/api/projects/{project_id}/assets").json() == []
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    assert any(event["action"] == "job.policy_recheck_denied" for event in audit)
    assert resolved_answers == []


def test_no_arbitrary_command_or_prohibited_adapter_exists() -> None:
    adapter_methods = set(list_adapter_methods())
    assert adapter_methods == set(TOOL_SPECS)
    assert not adapter_methods.intersection(
        {
            "shell",
            "run_command",
            "exploit",
            "credential_attack",
            "persistence",
            "evasion",
            "pivoting",
        }
    )
    assert not adapter_methods.intersection(PROHIBITED_METHODS)
    for prohibited in ("shell", "run_command", "exploit"):
        assert get_adapter(prohibited) is None

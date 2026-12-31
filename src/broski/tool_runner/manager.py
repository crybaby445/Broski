"""Trusted per-assessment runner manager.

Creates one disposable tool-runner container per assessment, runs jobs in it,
and destroys it on release/idle timeout. Only this trusted manager talks to the
Docker socket; tool containers never receive it.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import os
import secrets
import socket
import tarfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from broski.tool_runner.service import ToolRunRequest

DOCKER_SOCKET = "/var/run/docker.sock"
RUNNER_IMAGE = os.environ.get("BROSKI_TOOL_RUNNER_IMAGE", "broski-tool-runner:local")
RUNNER_IDLE_SECONDS = float(os.environ.get("BROSKI_RUNNER_IDLE_SECONDS", "1800"))
MANAGER_TOKEN = os.environ.get("BROSKI_RUNNER_MANAGER_TOKEN", "")
MANAGER_CONTAINER_ID = os.environ.get("HOSTNAME", "")


class ManagerRunRequest(ToolRunRequest):
    assessment_id: str = Field(min_length=1, max_length=64)


class ManagerValidateRequest(BaseModel):
    assessment_id: str = Field(min_length=1, max_length=64)
    filename: str = Field(max_length=255)
    content_b64: str = Field(max_length=300_000)


class ManagerExecuteArtifactRequest(ManagerValidateRequest):
    target: str = Field(min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="tcp", max_length=16)
    timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    command: str = Field(default="id", max_length=500)


@dataclass
class _Session:
    container_id: str
    container_name: str
    network_id: str
    network_name: str
    token: str
    last_used: float
    egress_chain: str = ""
    egress_subnet: str = ""
    egress_allowed: list[dict[str, Any]] = field(default_factory=list)


def _decode_docker_logs(data: bytes) -> tuple[str, str]:
    stdout = bytearray()
    stderr = bytearray()
    offset = 0
    while offset + 8 <= len(data):
        stream = data[offset]
        size = int.from_bytes(data[offset + 4 : offset + 8], "big")
        offset += 8
        if stream not in (0, 1, 2) or size < 0 or offset + size > len(data):
            break
        chunk = data[offset : offset + size]
        offset += size
        if stream == 2:
            stderr.extend(chunk)
        else:
            stdout.extend(chunk)
    if not stdout and not stderr and data:
        stdout.extend(data)
    return stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")


def _resolve_ipv4_targets(target: str, port: int | None) -> list[str]:
    try:
        infos = socket.getaddrinfo(target, port or 0, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos if ":" not in str(info[4][0])})


def _apply_egress_guard(
    chain: str, subnet: str, target: str, port: int | None, protocol: str
) -> None:
    if not _guard_configured():
        return
    ips = _resolve_ipv4_targets(target, port)
    if not ips:
        raise RuntimeError(f"could not resolve target '{target}' for egress policy")
    _apply_egress_allowed(
        chain,
        subnet,
        [{"ip": ip, "protocol": protocol, "port": port} for ip in ips],
    )


def _guard_socket() -> str:
    return os.environ.get("BROSKI_EGRESS_GUARD_SOCKET", "").strip()


def _guard_url() -> str:
    return os.environ.get("BROSKI_EGRESS_GUARD_URL", "").rstrip("/")


def _guard_configured() -> bool:
    if _guard_socket() or _guard_url():
        return True
    if os.environ.get("BROSKI_EGRESS_REQUIRE_GUARD", "").lower() in ("1", "true", "yes"):
        raise RuntimeError("egress guard is required but neither socket nor URL is configured")
    return False


def _post_guard(path: str, payload: dict[str, Any]) -> None:
    headers = {"X-Egress-Guard-Token": os.environ.get("BROSKI_EGRESS_GUARD_TOKEN", "")}
    socket_path = _guard_socket()
    if socket_path:
        transport = httpx.HTTPTransport(uds=socket_path)
        with httpx.Client(
            transport=transport, base_url="http://egress-guard", timeout=10.0
        ) as client:
            response = client.post(path, json=payload, headers=headers)
    else:
        response = httpx.post(f"{_guard_url()}{path}", json=payload, headers=headers, timeout=10.0)
    response.raise_for_status()


def _apply_egress_allowed(chain: str, subnet: str, allowed: list[dict[str, Any]]) -> None:
    if not _guard_configured():
        return
    _post_guard("/apply", {"chain": chain, "subnet": subnet, "allowed": allowed})


def _remove_egress_guard(chain: str, subnet: str) -> None:
    try:
        if not _guard_configured():
            return
    except RuntimeError:
        return
    with contextlib.suppress(Exception):
        _post_guard("/remove", {"chain": chain, "subnet": subnet})


class DockerEngine:
    def __init__(self) -> None:
        self.client = httpx.Client(
            transport=httpx.HTTPTransport(uds=DOCKER_SOCKET),
            base_url="http://docker",
            timeout=30.0,
        )

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        response = self.client.request(method, path, **kwargs)
        if response.status_code >= 400:
            raise RuntimeError(
                f"Docker API {method} {path} failed: {response.status_code} {response.text[:500]}"
            )
        if response.content:
            try:
                return response.json()
            except ValueError:
                return response.text
        return {}

    def create_network(self, name: str) -> str:
        payload = self.request(
            "POST", "/networks/create", json={"Name": name, "CheckDuplicate": True}
        )
        network_id = payload.get("Id")
        if not isinstance(network_id, str):
            found = self.request("GET", f"/networks/{name}")
            network_id = found.get("Id")
        return str(network_id)

    def network_subnet(self, network_id: str) -> str:
        info = self.request("GET", f"/networks/{network_id}")
        configs = info.get("IPAM", {}).get("Config") or []
        if configs and isinstance(configs[0], dict):
            return str(configs[0].get("Subnet") or "")
        return ""

    def connect_manager(self, network_id: str) -> None:
        if not MANAGER_CONTAINER_ID:
            return
        with contextlib.suppress(RuntimeError):
            self.request(
                "POST",
                f"/networks/{network_id}/connect",
                json={"Container": MANAGER_CONTAINER_ID},
            )

    def create_container(self, *, name: str, network: str, token: str, assessment_id: str) -> str:
        payload = {
            "Image": RUNNER_IMAGE,
            "Env": [f"BROSKI_TOOL_RUNNER_TOKEN={token}"],
            "Labels": {"broski.assessment_id": assessment_id, "broski.role": "tool-runner"},
            "ExposedPorts": {"8091/tcp": {}},
            "HostConfig": {
                "NetworkMode": network,
                "ReadonlyRootfs": True,
                "Tmpfs": {"/tmp": "size=256m"},
                "SecurityOpt": ["no-new-privileges:true"],
                "CapDrop": ["ALL"],
                "Memory": 512 * 1024 * 1024,
                "NanoCpus": 1_000_000_000,
                "PidsLimit": 128,
                "AutoRemove": False,
            },
        }
        created = self.request("POST", f"/containers/create?name={name}", json=payload)
        container_id = str(created.get("Id") or "")
        self.request("POST", f"/containers/{container_id}/start")
        return container_id

    def put_tar(self, container_id: str, files: dict[str, bytes]) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        response = self.client.put(
            f"/containers/{container_id}/archive",
            params={"path": "/tmp"},
            content=buffer.getvalue(),
            headers={"Content-Type": "application/x-tar"},
        )
        if response.status_code >= 400:
            raise RuntimeError(
                f"Docker archive upload failed: {response.status_code} {response.text[:300]}"
            )

    def get_tar_file(self, container_id: str, path: str) -> bytes:
        response = self.client.get(f"/containers/{container_id}/archive", params={"path": path})
        if response.status_code >= 400:
            return b""
        try:
            with tarfile.open(fileobj=io.BytesIO(response.content)) as archive:
                member = next((m for m in archive.getmembers() if m.isfile()), None)
                if member is None:
                    return b""
                extracted = archive.extractfile(member)
                return extracted.read() if extracted is not None else b""
        except tarfile.TarError:
            return b""

    def remove_container(self, container_id: str) -> None:
        for path in (
            f"/containers/{container_id}/stop?t=3",
            f"/containers/{container_id}?force=true",
        ):
            with contextlib.suppress(RuntimeError):
                self.request("POST" if "stop" in path else "DELETE", path)

    def disconnect_manager(self, network_id: str) -> None:
        if not MANAGER_CONTAINER_ID:
            return
        with contextlib.suppress(RuntimeError):
            self.request(
                "POST",
                f"/networks/{network_id}/disconnect",
                json={"Container": MANAGER_CONTAINER_ID},
            )

    def remove_network(self, network_id: str) -> None:
        with contextlib.suppress(RuntimeError):
            self.request("DELETE", f"/networks/{network_id}")


class RunnerManager:
    def __init__(self, docker: DockerEngine | None = None) -> None:
        self.docker = docker or DockerEngine()
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()

    def _ensure(self, assessment_id: str) -> _Session:
        session = self._sessions.get(assessment_id)
        if session is not None:
            session.last_used = time.time()
            return session
        short = assessment_id.replace("-", "")[:16]
        network_name = f"broski-assess-{short}"
        container_name = f"broski-runner-{short}"
        network_id = self.docker.create_network(network_name)
        self.docker.connect_manager(network_id)
        token = secrets.token_hex(24)
        container_id = self.docker.create_container(
            name=container_name,
            network=network_name,
            token=token,
            assessment_id=assessment_id,
        )
        session = _Session(
            container_id=container_id,
            container_name=container_name,
            network_id=network_id,
            network_name=network_name,
            token=token,
            last_used=time.time(),
        )
        self._sessions[assessment_id] = session
        # Wait for health.
        for _ in range(40):
            try:
                r = httpx.get(f"http://{container_name}:8091/health", timeout=1.0)
                if r.status_code == 200:
                    return session
            except Exception:
                time.sleep(0.25)
        raise RuntimeError("per-assessment tool-runner did not become healthy")

    def _apply_session_egress(self, session: _Session, payload: dict[str, Any]) -> None:
        if not _guard_configured():
            return
        target = str(payload.get("target") or "")
        if not target:
            raise RuntimeError("runner job has no target for egress policy")
        raw_port = payload.get("port")
        port = (
            int(raw_port) if isinstance(raw_port, int | str) and str(raw_port).isdigit() else None
        )
        protocol = str(payload.get("protocol") or "tcp").lower()
        ips = _resolve_ipv4_targets(target, port)
        if not ips:
            raise RuntimeError(f"could not resolve target '{target}' for egress policy")
        if not session.egress_subnet:
            session.egress_subnet = self.docker.network_subnet(session.network_id)
            if not session.egress_subnet:
                raise RuntimeError("assessment network has no IPv4 subnet for egress policy")
            session.egress_chain = f"BROSKI-EG-{secrets.token_hex(6)}"
        existing = {
            (item["ip"], item.get("protocol"), item.get("port")) for item in session.egress_allowed
        }
        changed = False
        for ip in ips:
            key = (ip, protocol, port)
            if key not in existing:
                session.egress_allowed.append({"ip": ip, "protocol": protocol, "port": port})
                changed = True
        if changed or not session.egress_chain:
            _apply_egress_allowed(
                session.egress_chain, session.egress_subnet, session.egress_allowed
            )

    def execute(self, assessment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            try:
                session = self._ensure(assessment_id)
                self._apply_session_egress(session, payload)
            except Exception as exc:
                return {"status": "failed", "error": f"Runner manager error: {exc}"}
            try:
                response = httpx.post(
                    f"http://{session.container_name}:8091/execute",
                    json=payload,
                    headers={"X-Tool-Runner-Token": session.token},
                    timeout=300.0,
                )
                response.raise_for_status()
                body = response.json()
                return (
                    body
                    if isinstance(body, dict)
                    else {
                        "status": "failed",
                        "error": "runner returned invalid response",
                    }
                )
            except Exception as exc:
                return {"status": "failed", "error": f"Runner execute failed: {exc}"}

    def validate_artifact(
        self, assessment_id: str, filename: str, content_b64: str
    ) -> dict[str, Any]:
        del assessment_id
        try:
            raw = base64.b64decode(content_b64.encode("ascii"), validate=True)
        except Exception:
            return {"status": "failed", "error": "invalid artifact encoding"}
        if len(raw) > 200_000:
            return {"status": "failed", "error": "artifact exceeds dynamic validation limit"}
        suffix = Path(filename).suffix.lower()
        interpreters = {".py": "python3 -", ".sh": "/bin/sh -s"}
        if suffix not in interpreters:
            return {
                "status": "unsupported",
                "error": f"dynamic validation supports {sorted(interpreters)}",
            }
        artifact_b64 = base64.b64encode(raw).decode("ascii")
        shell_command = f"printf '%s' \"$BROSKI_ARTIFACT_B64\" | base64 -d | {interpreters[suffix]}"
        container_name = f"broski-artifact-{secrets.token_hex(6)}"
        container_id = ""
        try:
            payload = {
                "Image": RUNNER_IMAGE,
                "Cmd": ["/bin/sh", "-c", shell_command],
                "Env": [
                    f"BROSKI_ARTIFACT_B64={artifact_b64}",
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME=/tmp",
                    "TMPDIR=/tmp",
                ],
                "Labels": {"broski.role": "artifact-validation"},
                "HostConfig": {
                    "NetworkMode": "none",
                    "ReadonlyRootfs": True,
                    "SecurityOpt": ["no-new-privileges:true"],
                    "CapDrop": ["ALL"],
                    "Memory": 256 * 1024 * 1024,
                    "NanoCpus": 500_000_000,
                    "PidsLimit": 64,
                    "AutoRemove": False,
                },
            }
            created = self.docker.request(
                "POST", f"/containers/create?name={container_name}", json=payload
            )
            container_id = str(created.get("Id") or "")
            self.docker.request("POST", f"/containers/{container_id}/start")
            started = time.monotonic()
            status = "timeout"
            exit_code = None
            while time.monotonic() - started < 10:
                info = self.docker.request("GET", f"/containers/{container_id}/json")
                state = info.get("State") if isinstance(info, dict) else None
                if isinstance(state, dict) and not state.get("Running", True):
                    exit_code = state.get("ExitCode")
                    status = "completed" if exit_code == 0 else "failed"
                    break
                time.sleep(0.15)
            response = self.docker.client.get(
                f"/containers/{container_id}/logs",
                params={"stdout": 1, "stderr": 1},
            )
            stdout, stderr = (
                _decode_docker_logs(response.content) if response.status_code == 200 else ("", "")
            )
            return {
                "status": status,
                "returncode": exit_code,
                "duration_seconds": round(time.monotonic() - started, 2),
                "stdout_preview": stdout[:4000],
                "stderr_preview": stderr[:4000],
                "sandbox": {"network": "none", "read_only_rootfs": True, "cap_drop": ["ALL"]},
            }
        except Exception as exc:
            return {"status": "failed", "error": f"Isolated validation failed: {exc}"}
        finally:
            if container_id:
                self.docker.remove_container(container_id)
            else:
                with contextlib.suppress(RuntimeError):
                    self.docker.remove_container(container_name)

    def execute_artifact(
        self,
        *,
        assessment_id: str,
        filename: str,
        content_b64: str,
        target: str,
        port: int | None,
        protocol: str,
        timeout_seconds: float,
        command: str = "id",
    ) -> dict[str, Any]:
        del assessment_id
        try:
            raw = base64.b64decode(content_b64.encode("ascii"), validate=True)
        except Exception:
            return {"status": "failed", "error": "invalid artifact encoding"}
        if len(raw) > 200_000:
            return {"status": "failed", "error": "artifact exceeds execution limit"}
        suffix = Path(filename).suffix.lower()
        if suffix not in (".py", ".sh"):
            return {"status": "unsupported", "error": "artifact execution supports .py/.sh"}
        artifact_b64 = base64.b64encode(raw).decode("ascii")
        port_arg = str(port) if port is not None else ""
        runner_cmd = (
            f"python3 - {target} {port_arg}"
            if suffix == ".py"
            else f"/bin/sh -s -- {target} {port_arg}"
        )
        shell_command = f"printf '%s' \"$BROSKI_ARTIFACT_B64\" | base64 -d | {runner_cmd}"
        network_name = f"broski-artifact-{secrets.token_hex(8)}"
        egress_chain = f"BROSKI-EG-{secrets.token_hex(6)}"
        egress_subnet = ""
        egress_applied = False
        container_id = ""
        network_id = ""
        try:
            network_id = self.docker.create_network(network_name)
            if os.environ.get("BROSKI_EGRESS_GUARD_URL"):
                egress_subnet = self.docker.network_subnet(network_id)
                if not egress_subnet:
                    raise RuntimeError("per-job network has no IPv4 subnet for egress policy")
                _apply_egress_guard(egress_chain, egress_subnet, target, port, protocol)
                egress_applied = True
            payload = {
                "Image": RUNNER_IMAGE,
                "Cmd": ["/bin/sh", "-c", shell_command],
                "Env": [
                    f"BROSKI_ARTIFACT_B64={artifact_b64}",
                    f"BROSKI_TARGET={target}",
                    f"BROSKI_PORT={port_arg}",
                    f"BROSKI_PROTOCOL={protocol}",
                    f"BROSKI_COMMAND={command}",
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME=/tmp",
                    "TMPDIR=/tmp",
                ],
                "Labels": {"broski.role": "artifact-execution"},
                "HostConfig": {
                    "NetworkMode": network_name,
                    "ReadonlyRootfs": True,
                    "Tmpfs": {"/tmp": "size=64m"},
                    "SecurityOpt": ["no-new-privileges:true"],
                    "CapDrop": ["ALL"],
                    "Memory": 512 * 1024 * 1024,
                    "NanoCpus": 1_000_000_000,
                    "PidsLimit": 128,
                    "AutoRemove": False,
                },
            }
            container_name = f"broski-exec-{secrets.token_hex(6)}"
            created = self.docker.request(
                "POST", f"/containers/create?name={container_name}", json=payload
            )
            container_id = str(created.get("Id") or "")
            self.docker.request("POST", f"/containers/{container_id}/start")
            started = time.monotonic()
            status = "timeout"
            exit_code = None
            while time.monotonic() - started < timeout_seconds:
                info = self.docker.request("GET", f"/containers/{container_id}/json")
                state = info.get("State") if isinstance(info, dict) else None
                if isinstance(state, dict) and not state.get("Running", True):
                    exit_code = state.get("ExitCode")
                    status = "completed" if exit_code == 0 else "failed"
                    break
                time.sleep(0.2)
            response = self.docker.client.get(
                f"/containers/{container_id}/logs",
                params={"stdout": 1, "stderr": 1},
            )
            stdout, stderr = (
                _decode_docker_logs(response.content) if response.status_code == 200 else ("", "")
            )
            return {
                "status": status,
                "returncode": exit_code,
                "duration_seconds": round(time.monotonic() - started, 2),
                "stdout_preview": stdout[:8000],
                "stderr_preview": stderr[:4000],
                "sandbox": {"network": "per-job", "read_only_rootfs": True, "cap_drop": ["ALL"]},
            }
        except Exception as exc:
            return {"status": "failed", "error": f"Isolated artifact execution failed: {exc}"}
        finally:
            if container_id:
                self.docker.remove_container(container_id)
            if egress_applied:
                _remove_egress_guard(egress_chain, egress_subnet)
            if network_id:
                self.docker.remove_network(network_id)

    def release(self, assessment_id: str) -> bool:
        with self._lock:
            session = self._sessions.pop(assessment_id, None)
            if session is None:
                return False
            self.docker.remove_container(session.container_id)
            if session.egress_subnet:
                _remove_egress_guard(session.egress_chain, session.egress_subnet)
            self.docker.disconnect_manager(session.network_id)
            self.docker.remove_network(session.network_id)
            return True

    def reap_idle(self) -> None:
        cutoff = time.time() - RUNNER_IDLE_SECONDS
        with self._lock:
            stale = [key for key, session in self._sessions.items() if session.last_used < cutoff]
        for key in stale:
            self.release(key)


def create_manager_app(manager: RunnerManager | None = None) -> FastAPI:
    resolved = manager or RunnerManager()
    app = FastAPI(title="Broski Runner Manager", version="0.1.0")

    def check_token(token: str | None) -> None:
        if not MANAGER_TOKEN:
            raise HTTPException(
                status_code=503,
                detail="BROSKI_RUNNER_MANAGER_TOKEN is not configured",
            )
        if token != MANAGER_TOKEN:
            raise HTTPException(status_code=401, detail="invalid runner-manager token")

    def reaper() -> None:
        while True:
            time.sleep(30)
            with contextlib.suppress(Exception):
                resolved.reap_idle()

    threading.Thread(target=reaper, daemon=True, name="runner-reaper").start()

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "runner-manager"}

    @app.post("/execute")
    def execute(
        payload: ManagerRunRequest,
        x_runner_manager_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        check_token(x_runner_manager_token)
        job_payload = payload.model_dump(exclude={"assessment_id"})
        return resolved.execute(payload.assessment_id, job_payload)

    @app.post("/validate-artifact")
    def validate_artifact(
        payload: ManagerValidateRequest,
        x_runner_manager_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        check_token(x_runner_manager_token)
        return resolved.validate_artifact(
            payload.assessment_id, payload.filename, payload.content_b64
        )

    @app.post("/execute-artifact")
    def execute_artifact(
        payload: ManagerExecuteArtifactRequest,
        x_runner_manager_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        check_token(x_runner_manager_token)
        return resolved.execute_artifact(
            assessment_id=payload.assessment_id,
            filename=payload.filename,
            content_b64=payload.content_b64,
            target=payload.target,
            port=payload.port,
            protocol=payload.protocol,
            timeout_seconds=payload.timeout_seconds,
            command=payload.command,
        )

    @app.delete("/sessions/{assessment_id}")
    def release(
        assessment_id: str,
        x_runner_manager_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        check_token(x_runner_manager_token)
        return {"released": resolved.release(assessment_id)}

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Broski per-assessment runner manager")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8092)
    args = parser.parse_args()
    uvicorn.run(create_manager_app(), host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()

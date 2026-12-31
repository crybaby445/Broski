"""Standalone isolated tool-runner service.

No database and no LLM credentials are used here. The control plane sends an
already policy-checked job plus a frozen policy snapshot; the runner executes
the adapter in a fresh temporary workspace and returns the serialized result.
"""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from broski.core.config import ToolSettings, load_settings
from broski.domain.policy import PolicyEngine
from broski.tool_runner.contracts import (
    project_from_policy_snapshot,
    result_to_payload,
)
from broski.tools.adapters import get_adapter
from broski.tools.base import ToolContext


class ArtifactValidationRequest(BaseModel):
    filename: str = Field(max_length=255)
    content_b64: str = Field(max_length=300_000)


class ToolRunRequest(BaseModel):
    job_id: str = Field(max_length=64)
    project_id: str = Field(max_length=64)
    method: str = Field(max_length=64)
    target: str = Field(max_length=512)
    host: str = Field(max_length=255)
    resolved_ips: list[str] = Field(default_factory=list, max_length=16)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    parameters: dict[str, Any] = Field(default_factory=dict)
    limits: dict[str, Any] = Field(default_factory=dict)
    policy: dict[str, Any] = Field(default_factory=dict)


def _token() -> str:
    return os.environ.get("BROSKI_TOOL_RUNNER_TOKEN", "").strip()


def _tool_settings() -> ToolSettings:
    return load_settings().tools


def create_tool_runner_app(tool_settings: ToolSettings | None = None) -> FastAPI:
    app = FastAPI(title="Broski Tool Runner", version="0.1.0")
    app.state.tool_settings = tool_settings

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "tool-runner"}

    @app.post("/validate-artifact")
    def validate_artifact(
        payload: ArtifactValidationRequest,
        x_tool_runner_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        expected = _token()
        if expected and x_tool_runner_token != expected:
            raise HTTPException(status_code=401, detail="invalid tool-runner token")
        try:
            content = base64.b64decode(payload.content_b64.encode("ascii"), validate=True)
        except Exception:
            return {"status": "failed", "error": "invalid artifact encoding"}
        if len(content) > 200_000:
            return {"status": "failed", "error": "artifact exceeds dynamic validation limit"}
        suffix = Path(payload.filename).suffix.lower()
        interpreters = {".py": ["python3"], ".sh": ["/bin/sh"]}
        if suffix not in interpreters:
            return {
                "status": "unsupported",
                "error": f"dynamic validation supports {sorted(interpreters)}",
            }
        root = Path(tempfile.mkdtemp(prefix="broski-artifact-validate-"))
        try:
            script = root / ("artifact" + suffix)
            script.write_bytes(content)
            started = time.monotonic()
            try:
                completed = subprocess.run(
                    [*interpreters[suffix], str(script)],
                    cwd=root,
                    env={
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "HOME": str(root),
                        "TMPDIR": str(root),
                        "PYTHONDONTWRITEBYTECODE": "1",
                    },
                    capture_output=True,
                    timeout=10,
                    shell=False,
                    check=False,
                )
                status = "completed" if completed.returncode == 0 else "failed"
                return {
                    "status": status,
                    "returncode": completed.returncode,
                    "duration_seconds": round(time.monotonic() - started, 2),
                    "stdout_preview": completed.stdout[:4000].decode("utf-8", errors="replace"),
                    "stderr_preview": completed.stderr[:4000].decode("utf-8", errors="replace"),
                }
            except subprocess.TimeoutExpired:
                return {
                    "status": "timeout",
                    "duration_seconds": round(time.monotonic() - started, 2),
                }
        finally:
            shutil.rmtree(root, ignore_errors=True)

    @app.post("/execute")
    def execute(
        payload: ToolRunRequest,
        x_tool_runner_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        expected = _token()
        if expected and x_tool_runner_token != expected:
            raise HTTPException(status_code=401, detail="invalid tool-runner token")
        adapter = get_adapter(payload.method)
        if adapter is None:
            return {"status": "failed", "error": f"No adapter registered for '{payload.method}'"}
        settings = tool_settings or _tool_settings()
        workspace_root = Path(tempfile.mkdtemp(prefix="broski-toolrunner-"))
        workspace = workspace_root / "workspace"
        data_dir = workspace_root / "data"
        workspace.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        try:
            engine = PolicyEngine()
            project = project_from_policy_snapshot(payload.policy, project_id=payload.project_id)
            context = ToolContext(
                job_id=payload.job_id,
                project_id=payload.project_id,
                method=payload.method,
                target=payload.target,
                host=payload.host,
                resolved_ips=list(payload.resolved_ips),
                port=payload.port,
                protocol=payload.protocol,
                parameters=dict(payload.parameters or {}),
                limits=dict(payload.limits or {}),
                workspace=workspace,
                data_dir=data_dir,
                settings=settings,
                policy_engine=engine,
                project=project,
            )
            result = adapter.execute(context)
            return {"status": "succeeded", "result": result_to_payload(result)}
        except Exception as exc:
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            shutil.rmtree(workspace_root, ignore_errors=True)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Broski isolated tool-runner")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8091)
    args = parser.parse_args()
    uvicorn.run(
        create_tool_runner_app(),
        host=args.host,
        port=args.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()

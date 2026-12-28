from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from broski.api.app import create_app
from broski.core.config import AppSettings, Settings, WorkerSettings


def test_health_endpoint(tmp_path: Path) -> None:
    settings = Settings(
        app=AppSettings(data_dir=tmp_path / "data"),
        worker=WorkerSettings(inline=False),
    )
    with TestClient(create_app(settings)) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}
    assert (tmp_path / "data" / "artifacts").is_dir()
    assert (tmp_path / "data" / "logs").is_dir()

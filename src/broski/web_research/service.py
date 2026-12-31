"""Standalone web-research/intel service.

This process has no database access and only returns structured intel records.
It can be run as: python -m broski.web_research.service --host 0.0.0.0 --port 8090
"""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from broski.core.config import IntelSettings
from broski.domain.intel import CompositeIntelProvider, IntelQueryResult
from broski.domain.intel_online import NvdIntelProvider, OsvIntelProvider


class ResearchServiceInput(BaseModel):
    id: str | None = Field(default=None, max_length=100)
    name: str | None = Field(default=None, max_length=100)
    product: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, max_length=100)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)


class ResearchLookupRequest(BaseModel):
    services: list[ResearchServiceInput] = Field(default_factory=list, max_length=20)
    fingerprint_texts: list[str] = Field(default_factory=list, max_length=20)


def _token() -> str:
    return os.environ.get("BROSKI_WEB_RESEARCH_TOKEN", "").strip()


def _provider(settings: IntelSettings) -> CompositeIntelProvider:
    return CompositeIntelProvider(
        [NvdIntelProvider(settings), OsvIntelProvider(settings)],
        kev_url=settings.kev_url,
        timeout_seconds=settings.online_timeout_seconds,
    )


def create_web_research_app(settings: IntelSettings | None = None) -> FastAPI:
    resolved = settings or IntelSettings()
    app = FastAPI(title="Broski Web Research", version="0.1.0")
    app.state.settings = resolved
    cache: dict[str, tuple[float, dict[str, Any]]] = {}
    cache_lock = threading.Lock()

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "web-research", "online_enabled": True}

    @app.post("/lookup")
    def lookup(
        payload: ResearchLookupRequest,
        x_web_research_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        expected = _token()
        if expected and x_web_research_token != expected:
            raise HTTPException(status_code=401, detail="invalid web-research token")
        dossier = {
            "services": [item.model_dump() for item in payload.services],
            "fingerprint_texts": payload.fingerprint_texts,
        }
        cache_key = json.dumps(dossier, sort_keys=True, default=str)
        now = time.time()
        if resolved.cache_ttl_seconds > 0:
            with cache_lock:
                cached = cache.get(cache_key)
                if cached is not None and now - cached[0] < resolved.cache_ttl_seconds:
                    return dict(cached[1])
        provider = _provider(resolved)
        result: IntelQueryResult = provider.query(dossier)
        response = {
            "status": result.status,
            "provider": result.provider,
            "errors": list(result.errors),
            "records": [record.to_prompt() for record in result.records],
        }
        if resolved.cache_ttl_seconds > 0:
            with cache_lock:
                cache[cache_key] = (now, response)
        return response

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Broski web-research intel service")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    uvicorn.run(
        create_web_research_app(),
        host=args.host,
        port=args.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()

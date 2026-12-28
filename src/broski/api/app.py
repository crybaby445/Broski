"""FastAPI application factory."""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from broski import __version__
from broski.api.routes import router as api_router
from broski.core.config import Settings, ensure_data_dirs, load_settings
from broski.core.errors import BroskiError
from broski.core.logging import configure_logging
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain.scope import ScopeError
from broski.tools.worker import JobWorker
from broski.web.routes import router as web_router


async def _handle_broski_error(_request: Request, exc: Exception) -> Response:
    if isinstance(exc, BroskiError):
        content: dict[str, object] = {"detail": exc.message, "code": exc.code}
        if exc.details is not None:
            content["details"] = exc.details
        return JSONResponse(status_code=exc.status_code, content=content)
    return JSONResponse(
        status_code=500, content={"detail": "Internal server error", "code": "internal_error"}
    )


async def _handle_scope_error(_request: Request, exc: Exception) -> Response:
    if isinstance(exc, ScopeError):
        return JSONResponse(status_code=422, content={"detail": str(exc), "code": exc.code})
    return JSONResponse(
        status_code=500, content={"detail": "Internal server error", "code": "internal_error"}
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings if settings is not None else load_settings()
    ensure_data_dirs(resolved)
    configure_logging(resolved)

    engine = create_db_engine(resolved)
    init_db(engine)
    session_factory = create_session_factory(engine)
    worker = JobWorker(resolved, session_factory) if resolved.worker.inline else None

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop_event = threading.Event()
        worker_thread: threading.Thread | None = None
        if worker is not None:
            worker_thread = threading.Thread(
                target=worker.run_forever,
                args=(stop_event,),
                daemon=True,
                name="broski-worker",
            )
            worker_thread.start()
        try:
            yield
        finally:
            if worker_thread is not None:
                stop_event.set()
                worker_thread.join(timeout=3.0)
            engine.dispose()

    app = FastAPI(title="Broski AI", version=__version__, lifespan=lifespan)
    app.state.settings = resolved
    app.state.engine = engine
    app.state.session_factory = session_factory

    app.add_exception_handler(BroskiError, _handle_broski_error)
    app.add_exception_handler(ScopeError, _handle_scope_error)

    static_dir = Path(__file__).resolve().parents[1] / "web" / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(api_router)
    app.include_router(web_router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app

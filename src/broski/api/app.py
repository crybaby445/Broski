"""FastAPI application factory."""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import RequestResponseEndpoint

from broski import __version__
from broski.api.routes import router as api_router
from broski.core.config import Settings, ensure_data_dirs, load_settings
from broski.core.errors import BroskiError
from broski.core.logging import configure_logging
from broski.db.assessment_context import (
    reset_assessment_context,
    set_assessment_context,
)
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import acl
from broski.domain import assessments as assessments_service
from broski.domain import nav as nav_service
from broski.domain import users as users_service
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

    @app.middleware("http")
    async def auth_middleware(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        token = None
        try:
            with session_factory() as context_session:
                assessment_context = assessments_service.resolve_context_for_path(
                    context_session,
                    request.url.path,
                    request.query_params.get("assessment_id"),
                )
            if assessment_context is not None:
                token = set_assessment_context(assessment_context)
            return await _auth_dispatch(request, call_next)
        finally:
            if token is not None:
                reset_assessment_context(token)

    async def _auth_dispatch(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        if not resolved.auth.enabled:
            actor = (request.headers.get("x-actor-id") or "").strip()[:128] or "local-operator"
            local_context = users_service.AuthContext(
                actor_id=actor,
                role="admin",
                auth_enabled=False,
                authenticated=False,
            )
            request.state.auth = local_context
            if not path.startswith(("/api/", "/static/", "/healthz")):
                with session_factory() as nav_session:
                    request.state.sidebar_counts = nav_service.sidebar_counts(
                        nav_session, local_context
                    )
            else:
                request.state.sidebar_counts = {}
            return await call_next(request)

        if path in ("/healthz", "/login", "/logout") or path.startswith("/static/"):
            request.state.auth = None
            request.state.sidebar_counts = {}
            return await call_next(request)

        key = request.headers.get("x-api-key") or request.cookies.get(
            resolved.auth.cookie_name
        )
        sso_header = resolved.auth.sso_header
        sso_identity = (
            (request.headers.get(sso_header) or "").strip()[:128]
            if sso_header
            else ""
        )
        context = None
        if sso_identity or key:
            with session_factory() as session:
                user = None
                if sso_identity:
                    user = users_service.get_user_by_username(session, sso_identity)
                    if user is not None and not user.active:
                        user = None
                if user is None and key:
                    user = users_service.authenticate_api_key(session, key)
                if user is not None:
                    context = users_service.context_from_user(user)

        if context is None:
            if path.startswith("/api/"):
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": "Authentication required",
                        "code": "unauthenticated",
                    },
                )
            next_target = path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(
                url=f"/login?next={quote(next_target, safe='/')}",
                status_code=303,
            )

        if context.role == "viewer" and request.method not in ("GET", "HEAD", "OPTIONS"):
            if path.startswith("/api/"):
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": "Viewer role is read-only",
                        "code": "forbidden",
                    },
                )
            return HTMLResponse(
                "Forbidden: viewer role is read-only", status_code=403
            )

        if (path == "/api/users" or path.startswith("/api/users/")) and context.role != "admin":
            return JSONResponse(
                status_code=403,
                content={"detail": "Admin role required", "code": "forbidden"},
            )

        with session_factory() as scope_session:
            project_id = acl.resolve_project_id_for_path(scope_session, path)
            if project_id is not None:
                project_role = acl.effective_project_role(
                    scope_session, project_id, context
                )
                if project_role is None:
                    if path.startswith("/api/"):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "detail": "No access to this project",
                                "code": "project_forbidden",
                            },
                        )
                    return HTMLResponse(
                        "Forbidden: no access to this project", status_code=403
                    )
                if (
                    project_role == "viewer"
                    and request.method not in ("GET", "HEAD", "OPTIONS")
                ):
                    if path.startswith("/api/"):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "detail": "Viewer role is read-only for this project",
                                "code": "forbidden",
                            },
                        )
                    return HTMLResponse(
                        "Forbidden: viewer role is read-only", status_code=403
                    )
            if not path.startswith("/api/"):
                request.state.sidebar_counts = nav_service.sidebar_counts(
                    scope_session, context
                )
            else:
                request.state.sidebar_counts = {}

        request.state.auth = context
        return await call_next(request)

    static_dir = Path(__file__).resolve().parents[1] / "web" / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(api_router)
    app.include_router(web_router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app

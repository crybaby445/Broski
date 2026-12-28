"""Command-line entry point for running the local Broski AI server."""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

import uvicorn

from broski.api.app import create_app
from broski.core.config import load_settings
from broski.core.errors import BroskiError
from broski.core.logging import configure_logging
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import users as users_service
from broski.tools.worker import JobWorker


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="broski",
        description="Run the Broski AI local web application.",
    )
    parser.add_argument("--host", default=None, help="Bind address (default from config)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from config)")
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Directory containing default.yaml and optional local.yaml",
    )
    parser.add_argument(
        "--worker",
        action="store_true",
        help="Run a standalone job worker process instead of the web server",
    )
    parser.add_argument(
        "--create-user",
        default=None,
        help="Create a local user with an API key and exit",
    )
    parser.add_argument(
        "--role",
        choices=["admin", "operator", "viewer"],
        default="operator",
        help="Role for --create-user (default: operator)",
    )
    parser.add_argument(
        "--display-name",
        default=None,
        help="Optional display name for --create-user",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    config_dir = Path(args.config_dir) if args.config_dir else None
    settings = load_settings(config_dir)
    if args.create_user:
        engine = create_db_engine(settings)
        init_db(engine)
        session_factory = create_session_factory(engine)
        try:
            with session_factory() as session:
                user, api_key = users_service.create_user(
                    session,
                    actor_id="cli",
                    username=args.create_user,
                    role=args.role,
                    display_name=args.display_name,
                )
        except BroskiError as exc:
            print(exc.message, file=sys.stderr)
            engine.dispose()
            raise SystemExit(1) from exc
        engine.dispose()
        print(f"Created user {user.username} (role={user.role}, id={user.id})")
        print(f"API key (shown once): {api_key}")
        return
    if args.worker:
        configure_logging(settings)
        engine = create_db_engine(settings)
        init_db(engine)
        session_factory = create_session_factory(engine)
        worker = JobWorker(settings, session_factory)
        stop_event = threading.Event()
        try:
            worker.run_forever(stop_event)
        except KeyboardInterrupt:
            stop_event.set()
        finally:
            engine.dispose()
        return
    app = create_app(settings)
    uvicorn.run(
        app,
        host=args.host or settings.app.host,
        port=args.port or settings.app.port,
        log_level=settings.app.log_level.lower(),
    )

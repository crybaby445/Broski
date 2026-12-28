"""Logging configuration for Broski AI."""

from __future__ import annotations

import logging

from broski.core.config import Settings

_CONFIGURED = False
_LOG_FORMAT = "%(asctime)s [%(name)s] %(levelname)s: %(message)s"


def configure_logging(settings: Settings) -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return

    log_dir = settings.app.data_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    level = logging.getLevelNamesMapping().get(settings.app.log_level, logging.INFO)
    formatter = logging.Formatter(_LOG_FORMAT)

    root = logging.getLogger()
    root.setLevel(level)

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    root.addHandler(stream_handler)

    file_handler = logging.FileHandler(log_dir / "broski.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)

    _CONFIGURED = True

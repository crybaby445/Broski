"""Safe subprocess runner: fixed argv, no shell, timeout, output caps, temp cwd."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from broski.tools.base import ToolExecutionError


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    output_truncated: bool


def run_command(
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: float,
    max_output_bytes: int,
    extra_env: dict[str, str] | None = None,
) -> CommandResult:
    args = list(argv)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
        "LANG": "C",
        "LC_ALL": "C",
    }
    if extra_env:
        env.update(extra_env)
    try:
        completed = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise ToolExecutionError(f"Executable not found: {args[0]}") from exc
    except PermissionError as exc:
        raise ToolExecutionError(f"Executable is not permitted: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raw_stdout = exc.stdout if isinstance(exc.stdout, bytes) else b""
        raw_stderr = exc.stderr if isinstance(exc.stderr, bytes) else b""
        stdout, stdout_truncated = _truncate(raw_stdout, max_output_bytes)
        stderr, stderr_truncated = _truncate(raw_stderr, max_output_bytes)
        return CommandResult(
            argv=args,
            returncode=None,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
            output_truncated=stdout_truncated or stderr_truncated,
        )

    stdout, stdout_truncated = _truncate(completed.stdout or b"", max_output_bytes)
    stderr, stderr_truncated = _truncate(completed.stderr or b"", max_output_bytes)
    return CommandResult(
        argv=args,
        returncode=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        timed_out=False,
        output_truncated=stdout_truncated or stderr_truncated,
    )


def _truncate(data: bytes, limit: int) -> tuple[bytes, bool]:
    if len(data) <= limit:
        return data, False
    return data[:limit], True

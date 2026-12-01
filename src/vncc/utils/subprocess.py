"""External tool discovery and safe subprocess execution."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path


def find_tool(name: str) -> str | None:
    """Return full executable path if available on PATH, else None."""
    return shutil.which(name)


def run_tool(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    """Run an external CLI command capturing UTF-8 output safely on Windows."""
    kwargs: dict[str, object] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        **kwargs,  # type: ignore[arg-type]
    )

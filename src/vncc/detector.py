"""Engine fingerprinting and extracted-folder recognition."""

from __future__ import annotations

from pathlib import Path

from vncc.engines import EnginePlugin, list_engines
from vncc.models import DetectResult
from vncc.utils.scan import ScanContext


def detect_engines(game_dir: Path) -> list[DetectResult]:
    """Inspect a game directory once and return matching engines ordered by confidence."""
    if not game_dir.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {game_dir}")

    ctx = ScanContext(game_dir)
    matches: list[DetectResult] = []
    for plugin in list_engines():
        res = plugin.detect(ctx)
        if res is not None:
            matches.append(res)

    matches.sort(key=lambda r: (-r.confidence, r.engine_id))
    return matches


def detect_extracted_engines(script_dir: Path) -> list[EnginePlugin]:
    """Return plugins that recognize an already-extracted script folder."""
    if not script_dir.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {script_dir}")

    matches: list[EnginePlugin] = []
    for plugin in list_engines():
        if plugin.can_parse_extracted(script_dir):
            matches.append(plugin)
    return matches

"""External unpacker fallback adapter supporting GARbro.Console and arc_unpacker."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import sys
from typing import Literal

from vncc.models import ToolStatus
from vncc.utils.scan import ScanContext
from vncc.utils.subprocess import find_tool, run_tool

UnpackerMode = Literal["auto", "native", "garbro", "arc_unpacker"]
VALID_UNPACKERS: tuple[UnpackerMode, ...] = ("auto", "native", "garbro", "arc_unpacker")

_ENGINE_ARCHIVE_EXTS: dict[str, tuple[str, ...]] = {
    "artemis": (".pfs",),
    "bgi": (".arc",),
    "catsystem2": (".int",),
    "kirikiri_kag": (".xp3",),
    "kirikiri_psb": (".xp3",),
    "kogado": (".pak",),
    "leaf": (".pak",),
    "lightvn": (".mcdat",),
    "lucasystem": (".pak",),
    "majiro": (".arc",),
    "nscripter": (".nsa", ".dat"),
    "qlie": (".pack",),
    "renpy": (".rpa",),
    "siglus": (".pck",),
    "softpal": (".pac",),
    "tyrano": (".asar",),
    "willplus": (".arc",),
    "yuris": (".ypf",),
}

_MEDIA_STEM_RE = re.compile(
    r"^(?:voice\d*|bgm\d*|se\d*|evimage\d*|bgimage\d*|fgimage\d*|evbg|evcg|evse|cgsys|ev\d+|"
    r"movie\d*|mv\d*|sound\d*|cg\d*|bak|char|grp|fnt|sysgrp)(?:[_\-.\d].*)?$",
    re.IGNORECASE,
)
_MEDIA_SUBDIRS = frozenset(
    {"voice", "bgm", "se", "song", "movie", "music", "sound", "cg", "evimage", "bgimage", "fgimage"}
)
_SCRIPT_NAME_RE = re.compile(r"(?:script|scn|scenario)", re.IGNORECASE)
_PATCH_NAME_RE = re.compile(r"^patch\d*", re.IGNORECASE)
_NON_JA_LANG_PACK_RE = re.compile(r"(?:^|[_\-])(?:en|cn|zh|ru|tw|ko)(?:\.|$)", re.IGNORECASE)
_JA_PACK_RE = re.compile(r"(?:^|[_\-])(?:ja|jp)(?:\.|$)", re.IGNORECASE)


def _resolve_configured_bin(env_var: str) -> str | None:
    val = os.environ.get(env_var, "").strip()
    if not val:
        return None
    p = Path(val)
    if p.is_file():
        return str(p)
    return find_tool(val)


def find_garbro_console() -> str | None:
    """Locate GARbro.Console (or custom GarbroCli shim) from env, PATH, or tools/garbro_cli."""
    configured = _resolve_configured_bin("VNCC_GARBRO_CONSOLE")
    if configured:
        return configured

    for name in ("GARbro.Console", "GARbro.Console.exe"):
        found = find_tool(name)
        if found:
            return found

    cand_names = ("GarbroCli.exe", "GARbro.Console.exe", "GarbroCli.dll")
    bin_dirs: list[Path] = []
    parents = Path(__file__).resolve().parents
    if len(parents) > 3:
        bin_dirs.append(parents[3] / "tools" / "garbro_cli" / "bin")
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for cand_name in cand_names:
            direct = exe_dir / cand_name
            if direct.is_file():
                return str(direct)
        bin_dirs.extend(
            [
                exe_dir / "tools" / "garbro_cli" / "bin",
                exe_dir.parent / "tools" / "garbro_cli" / "bin",
            ]
        )

    for bin_dir in bin_dirs:
        if bin_dir.is_dir():
            for cand_name in cand_names:
                matches = list(bin_dir.rglob(cand_name))
                if matches:
                    return str(matches[0])
    return None


def find_arc_unpacker() -> str | None:
    """Locate arc_unpacker from VNCC_ARC_UNPACKER or PATH."""
    configured = _resolve_configured_bin("VNCC_ARC_UNPACKER")
    if configured:
        return configured
    for name in ("arc_unpacker", "arc_unpacker.exe"):
        found = find_tool(name)
        if found:
            return found
    return None


def get_external_unpacker_statuses() -> list[ToolStatus]:
    """Return availability statuses for optional external unpackers and .NET SDK."""
    garbro = find_garbro_console()
    au = find_arc_unpacker()
    dotnet = find_tool("dotnet")
    return [
        ToolStatus(
            name="GARbro.Console",
            available=garbro is not None,
            path=garbro,
            note="Set VNCC_GARBRO_CONSOLE or build tools/garbro_cli for encrypted archive fallback.",
        ),
        ToolStatus(
            name="arc_unpacker",
            available=au is not None,
            path=au,
            note="Set VNCC_ARC_UNPACKER or add arc_unpacker to PATH for fallback extraction.",
        ),
        ToolStatus(
            name="dotnet",
            available=dotnet is not None,
            path=dotnet,
            note="Optional .NET runtime/SDK for building/running tools/garbro_cli.",
        ),
    ]


def select_candidate_archives(game_dir: Path, engine_id: str) -> list[Path]:
    """Select script-bearing candidate archives for external extraction, skipping media packs."""
    ctx = ScanContext(game_dir)
    exts = _ENGINE_ARCHIVE_EXTS.get(engine_id, (".xp3", ".pak", ".arc", ".ypf", ".int", ".pack", ".pac"))

    candidates: list[Path] = []
    for ext in exts:
        candidates.extend(ctx.find_by_ext(ext))

    # Include .pfs.000 etc. for Artemis
    if engine_id == "artemis":
        for rel in ctx.rel_files:
            if re.search(r"\.pfs\.\d{3}$", rel, re.IGNORECASE):
                p = ctx.root / rel
                if p not in candidates:
                    candidates.append(p)

    # Deduplicate preserving order
    unique = list(dict.fromkeys(candidates))
    if not unique:
        return []

    def _in_media_subdir(p: Path) -> bool:
        try:
            parts = p.relative_to(ctx.root).parts[:-1]
        except ValueError:
            return False
        return any(part.lower() in _MEDIA_SUBDIRS for part in parts)

    non_media_dir = [p for p in unique if not _in_media_subdir(p)]
    filtered = non_media_dir or unique

    non_media = [p for p in filtered if not _MEDIA_STEM_RE.match(p.stem)]
    filtered = non_media or filtered

    has_ja = any(_JA_PACK_RE.search(p.stem) for p in filtered)
    if has_ja:
        filtered = [p for p in filtered if not _NON_JA_LANG_PACK_RE.search(p.stem)] or filtered

    if any(_SCRIPT_NAME_RE.search(p.stem) for p in filtered):
        filtered = [
            p
            for p in filtered
            if _SCRIPT_NAME_RE.search(p.stem) or _PATCH_NAME_RE.search(p.stem)
        ] or filtered

    def _priority(p: Path) -> tuple[int, str]:
        low = p.name.lower()
        if any(k in low for k in ("script", "scn", "scenario")):
            return (0, low)
        if any(k in low for k in ("data", "root", "rio", "ysbin")):
            return (1, low)
        if "patch" in low:
            return (2, low)
        return (3, low)

    return sorted(filtered, key=_priority)


def _build_command(bin_path: str, args: list[str]) -> list[str]:
    low = bin_path.lower()
    if low.endswith(".py"):
        return [sys.executable, bin_path, *args]
    if low.endswith(".dll"):
        dotnet = find_tool("dotnet") or "dotnet"
        return [dotnet, bin_path, *args]
    return [bin_path, *args]


def _clear_dir(folder: Path) -> None:
    for item in list(folder.iterdir()):
        if item.is_dir():
            shutil.rmtree(item, ignore_errors=True)
        else:
            item.unlink(missing_ok=True)


def extract_with_external(
    game_dir: Path,
    work_dir: Path,
    engine_id: str,
    *,
    mode: UnpackerMode = "auto",
) -> tuple[Path, str] | None:
    """Attempt external extraction into work_dir; return (work_dir, backend_name) on success."""
    if mode == "native":
        return None

    backends: list[tuple[str, str]] = []
    if mode in ("auto", "garbro"):
        gb = find_garbro_console()
        if gb:
            backends.append(("garbro", gb))
    if mode in ("auto", "arc_unpacker"):
        au = find_arc_unpacker()
        if au:
            backends.append(("arc_unpacker", au))

    if not backends:
        return None

    archives = select_candidate_archives(game_dir, engine_id)
    if not archives:
        return None

    for backend_name, bin_path in backends:
        _clear_dir(work_dir)
        extracted_any = False
        for idx, arc in enumerate(archives):
            sub_out = work_dir / f"arc_{idx:02d}_{arc.stem}"
            sub_out.mkdir(parents=True, exist_ok=True)
            if backend_name == "garbro":
                cmd = _build_command(bin_path, ["x", "-o", str(sub_out), str(arc)])
            else:
                cmd = _build_command(bin_path, [f"--out={sub_out}", str(arc)])
            try:
                res = run_tool(cmd, timeout=300)
            except OSError:
                continue
            if res.returncode == 0 and any(p.is_file() for p in sub_out.rglob("*")):
                extracted_any = True
        if extracted_any:
            return work_dir, backend_name

    return None

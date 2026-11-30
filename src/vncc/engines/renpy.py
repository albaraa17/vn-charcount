"""Ren'Py plugin (safe RPA-2.0/3.0 unpacker + .rpy script parser)."""

from __future__ import annotations

import io
from pathlib import Path
import pickle
import re
import shutil
from typing import Any
import zlib

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import (
    DetectResult,
    ExtractionError,
    ParseResult,
    ScriptUnit,
    SkippedUnit,
    ToolStatus,
)
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext
from vncc.utils.subprocess import find_tool, run_tool

_DEFINE_CHAR_RE = re.compile(
    r'^\s*(?:define\s+)?([A-Za-z_]\w*)\s*=\s*Character\s*\(\s*(?:_\(\s*)?(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\')',
)
_SPEAKER_DIALOGUE_RE = re.compile(
    r'^([A-Za-z_][A-Za-z0-9_]*|"((?:[^"\\]|\\.)*)")\s+"((?:[^"\\]|\\.)*)"(?:\s+.*)?$'
)
_NARRATION_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"(?:\s+.*)?$')
_MENU_CHOICE_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"\s*(?:if\b[^:]*)?:$')
_RENPY_RUBY_RE = re.compile(r"\{rb\}(.*?)\{/rb\}\{rt\}.*?\{/rt\}", re.IGNORECASE)
_RENPY_TAG_RE = re.compile(r"\{[^{}\r\n]+\}")
_RENPY_INTERP_RE = re.compile(r"\[[^\[\]\r\n]+\]")


class _RestrictedUnpickler(pickle.Unpickler):
    """Unpickler that rejects all class/function globals to prevent code execution."""

    def find_class(self, module: str, name: str) -> Any:
        raise pickle.UnpicklingError(f"Forbidden pickle global: {module}.{name}")


def _safe_loads(blob: bytes) -> Any:
    return _RestrictedUnpickler(io.BytesIO(blob)).load()


def _is_ignored_renpy_rel(rel: str) -> bool:
    parts = [p.lower() for p in rel.replace("\\", "/").split("/") if p]
    return "renpy" in parts or "tl" in parts


def _unescape_rpy_str(text: str) -> str:
    return (
        text.replace('\\"', '"')
        .replace("\\'", "'")
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\\\", "\\")
    )


def _strip_renpy_markup(text: str) -> str:
    s = _unescape_rpy_str(text)
    s = _RENPY_RUBY_RE.sub(r"\1", s)
    s = _RENPY_TAG_RE.sub("", s)
    s = _RENPY_INTERP_RE.sub("", s)
    return s.strip()


def _unpack_rpa(rpa_path: Path, dest_dir: Path) -> tuple[int, int]:
    """Safely extract .rpy and .rpyc files from an RPA-2.0 or RPA-3.0 archive."""
    with rpa_path.open("rb") as fh:
        header_line = fh.readline().decode("ascii", errors="replace").strip()
        parts = header_line.split()
        if not parts:
            raise ExtractionError(f"Empty RPA header in {rpa_path.name}")
        if parts[0] == "RPA-3.0" and len(parts) >= 3:
            index_offset = int(parts[1], 16)
            key = int(parts[2], 16)
        elif parts[0] == "RPA-2.0" and len(parts) >= 2:
            index_offset = int(parts[1], 16)
            key = 0
        else:
            raise ExtractionError(
                f"Unsupported RPA format ({parts[0]}) in {rpa_path.name}; "
                "unpack with rpatool and pass --from-extracted."
            )

        fh.seek(index_offset)
        comp_index = fh.read()
        try:
            index_obj = _safe_loads(zlib.decompress(comp_index))
        except Exception as exc:
            raise ExtractionError(f"Failed reading RPA index in {rpa_path.name}: {exc}") from exc

        if not isinstance(index_obj, dict):
            raise ExtractionError(f"Unexpected RPA index type in {rpa_path.name}")

        rpy_count = 0
        rpyc_count = 0
        for rel_name, entries in index_obj.items():
            if not isinstance(rel_name, str):
                continue
            norm = rel_name.replace("\\", "/").lstrip("/")
            if _is_ignored_renpy_rel(norm):
                continue
            low = norm.lower()
            if not low.endswith((".rpy", ".rpyc")):
                continue
            if not isinstance(entries, list) or not entries:
                continue

            safe_parts = [p for p in norm.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue

            chunks: list[bytes] = []
            for entry in entries:
                if not isinstance(entry, (tuple, list)) or len(entry) < 2:
                    continue
                offset = int(entry[0]) ^ key
                length = int(entry[1]) ^ key
                prefix = entry[2] if len(entry) > 2 and entry[2] else b""
                if isinstance(prefix, str):
                    prefix = prefix.encode("latin-1", errors="ignore")
                fh.seek(offset)
                data = prefix + fh.read(max(0, length - len(prefix)))
                chunks.append(data)

            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(b"".join(chunks))
            if low.endswith(".rpy"):
                rpy_count += 1
            else:
                rpyc_count += 1

    return rpy_count, rpyc_count


class RenPyPlugin(EnginePlugin):
    engine_id = "renpy"
    display_name = "Ren'Py"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        has_renpy_dir = "renpy" in ctx.top_dirs
        rpas = ctx.find_by_ext(".rpa")
        rpys = [p for p in ctx.find_by_ext(".rpy") if not _is_ignored_renpy_rel(p.relative_to(ctx.root).as_posix())]
        rpycs = [p for p in ctx.find_by_ext(".rpyc") if not _is_ignored_renpy_rel(p.relative_to(ctx.root).as_posix())]

        if not (has_renpy_dir or rpas or rpys or rpycs):
            return None

        conf = 0.97 if (has_renpy_dir and (rpas or rpys or rpycs)) else 0.90
        return DetectResult(
            engine_id=self.engine_id,
            display_name=self.display_name,
            confidence=conf,
            reason="Found Ren'Py directory / .rpa / .rpy(c) scripts",
        )

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in script_dir.rglob("*.rpy"):
            if not _is_ignored_renpy_rel(p.relative_to(script_dir).as_posix()):
                return True
        return False

    def check_tools(self) -> list[ToolStatus]:
        path = find_tool("unrpyc")
        return [
            ToolStatus(
                name="unrpyc",
                available=path is not None,
                path=path,
                note="Optional tool to decompile .rpyc files when no .rpy source scripts exist.",
            )
        ]

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        rpy_count = 0
        rpyc_count = 0

        for rpa in sorted(ctx.find_by_ext(".rpa")):
            c_rpy, c_rpyc = _unpack_rpa(rpa, work_dir)
            rpy_count += c_rpy
            rpyc_count += c_rpyc

        for ext in (".rpy", ".rpyc"):
            for p in ctx.find_by_ext(ext):
                rel = p.relative_to(ctx.root).as_posix()
                if _is_ignored_renpy_rel(rel):
                    continue
                dst = work_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
                if ext == ".rpy":
                    rpy_count += 1
                else:
                    rpyc_count += 1

        if rpy_count == 0:
            if rpyc_count > 0:
                unrpyc = find_tool("unrpyc")
                if unrpyc:
                    res = run_tool([unrpyc, str(work_dir)])
                    if res.returncode == 0 and any(work_dir.rglob("*.rpy")):
                        return work_dir
                raise ExtractionError(
                    "Only compiled .rpyc files were found and `unrpyc` is unavailable or failed. "
                    "Decompile .rpyc to .rpy externally and pass --from-extracted."
                )
            raise ExtractionError(f"No .rpy or .rpyc scripts found in {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        rpy_files = sorted(
            p
            for p in script_dir.rglob("*.rpy")
            if not _is_ignored_renpy_rel(p.relative_to(script_dir).as_posix())
        )
        if not rpy_files:
            return ParseResult(warnings=[f"No .rpy files found in {script_dir}"])

        # First pass: collect `define s = Character("紗雪")` speaker aliases across files.
        char_map: dict[str, str] = {}
        file_texts: list[tuple[Path, str, str]] = []
        warnings: list[str] = []
        for p in rpy_files:
            rel = p.relative_to(script_dir).as_posix()
            try:
                content = read_text_file(p)
            except OSError as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue
            file_texts.append((p, rel, content))
            for line in content.splitlines():
                m_def = _DEFINE_CHAR_RE.match(line)
                if m_def:
                    var_name = m_def.group(1)
                    disp = _strip_renpy_markup(m_def.group(2) or m_def.group(3) or "")
                    if disp:
                        char_map[var_name] = disp

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for _p, rel, content in file_texts:
            extra = is_extra_script(rel)
            menu_indent: int | None = None

            for raw_line in content.splitlines():
                if not raw_line.strip() or raw_line.lstrip().startswith("#"):
                    continue
                indent = len(raw_line) - len(raw_line.lstrip(" \t"))
                line = raw_line.strip()

                if menu_indent is not None and indent <= menu_indent and not line.startswith("menu"):
                    menu_indent = None

                if line == "menu:" or line.startswith("menu "):
                    menu_indent = indent
                    continue

                if menu_indent is not None and indent > menu_indent:
                    m_choice = _MENU_CHOICE_RE.match(line)
                    if m_choice:
                        ch_txt = _strip_renpy_markup(m_choice.group(1))
                        if ch_txt and has_japanese(ch_txt):
                            units.append(
                                ScriptUnit(
                                    source_file=rel, kind="choice", text=ch_txt, is_extra=extra
                                )
                            )
                        continue

                if line.startswith(
                    (
                        "label ",
                        "scene ",
                        "show ",
                        "hide ",
                        "play ",
                        "stop ",
                        "jump ",
                        "call ",
                        "return",
                        "define ",
                        "default ",
                        "image ",
                        "init ",
                        "$",
                        "python:",
                        "screen ",
                    )
                ):
                    continue

                m_sd = _SPEAKER_DIALOGUE_RE.match(line)
                if m_sd:
                    raw_spk = m_sd.group(2) if m_sd.group(2) is not None else m_sd.group(1)
                    spk = char_map.get(raw_spk, _strip_renpy_markup(raw_spk))
                    dlg = _strip_renpy_markup(m_sd.group(3))
                    if spk and has_japanese(spk):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="speaker",
                                text=spk,
                                speaker=spk,
                                is_extra=extra,
                            )
                        )
                    if dlg and has_japanese(dlg):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="dialogue",
                                text=dlg,
                                speaker=spk or None,
                                is_extra=extra,
                            )
                        )
                    continue

                m_nar = _NARRATION_RE.match(line)
                if m_nar:
                    nar = _strip_renpy_markup(m_nar.group(1))
                    if nar and has_japanese(nar):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="narration", text=nar, is_extra=extra
                            )
                        )

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

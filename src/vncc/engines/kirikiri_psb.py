"""Kirikiri PSB / FreeMote (.scn / .scn.json) plugin."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
from typing import Any

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.engines.kirikiri_common import (
    extract_xp3_scripts,
    find_kirikiri_warnings,
    xp3_list_names,
)
from vncc.models import (
    DetectResult,
    ExtractionError,
    ParseResult,
    ScriptUnit,
    SkippedUnit,
    ToolStatus,
)
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext
from vncc.utils.subprocess import find_tool, run_tool

_EMOTE_CTRL_RE = re.compile(r"%[^;\s]*;")
_NON_JA_LANG_HINTS = frozenset({"en", "english", "cn", "zh", "tw", "ko", "korean"})


def _clean_psb_text(text: str) -> str:
    cleaned = _EMOTE_CTRL_RE.sub("", text)
    cleaned = cleaned.replace("\\n", "\n")
    return cleaned.strip()


def _extract_speaker_str(raw: Any) -> str | None:
    if isinstance(raw, str):
        s = _clean_psb_text(raw)
        return s or None
    if isinstance(raw, list) and raw:
        first = raw[0]
        if isinstance(first, str):
            s = _clean_psb_text(first)
            return s or None
        if isinstance(first, list) and len(first) >= 2 and isinstance(first[1], str):
            s = _clean_psb_text(first[1])
            return s or None
    return None


def _extract_ja_line(raw: Any) -> tuple[str | None, str | None]:
    """Return (optional_speaker_override, ja_text) from a PSB text entry slot."""
    if isinstance(raw, str):
        return None, _clean_psb_text(raw)
    if isinstance(raw, dict):
        for k in ("ja", "jp", "text"):
            v = raw.get(k)
            if isinstance(v, str):
                return None, _clean_psb_text(v)
        return None, None
    if isinstance(raw, list) and raw:
        first = raw[0]
        if isinstance(first, str):
            return None, _clean_psb_text(first)
        if isinstance(first, list):
            # Format: [[speaker_or_null, text, ...], [en_speaker, en_text], ...]
            spk_override = _extract_speaker_str(first[0]) if len(first) >= 1 else None
            if len(first) >= 2 and isinstance(first[1], str):
                return spk_override, _clean_psb_text(first[1])
            for elem in first:
                if isinstance(elem, str) and has_japanese(elem):
                    return spk_override, _clean_psb_text(elem)
    return None, None


class KirikiriPsbPlugin(EnginePlugin):
    engine_id = "kirikiri_psb"
    display_name = "Kirikiri (PSB / FreeMote .scn)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        xp3s = ctx.find_by_ext(".xp3")
        has_krkr_pe = bool(ctx.find_pe_markers([b"TVP(KIRIKIRI)", b"Kirikiri"]))
        if not xp3s and not has_krkr_pe:
            return None

        has_emote_dll = ctx.has_name("emotedriver.dll") or ctx.has_name("motionplayer.dll")
        has_loose_scn = bool(ctx.find_by_ext(".scn"))
        has_xp3_scn = any(
            name.lower().endswith(".scn")
            for xp3 in xp3s[:6]
            for name in xp3_list_names(xp3)
        )

        if has_emote_dll or has_loose_scn or has_xp3_scn:
            warnings = find_kirikiri_warnings(ctx)
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.95,
                reason="Found Kirikiri + Emote/PSB (.scn) indicators",
                warnings=warnings,
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        if any(script_dir.rglob("*.scn.json")) or any(script_dir.rglob("*.psb.json")):
            return True
        for scn in list(script_dir.rglob("*.scn"))[:10]:
            try:
                magic = scn.read_bytes()[:4]
                if magic in (b"PSB\x00", b"mdf\x00"):
                    return True
            except OSError:
                continue
        return False

    def check_tools(self) -> list[ToolStatus]:
        path = find_tool("PsbDecompile")
        return [
            ToolStatus(
                name="PsbDecompile",
                available=path is not None,
                path=path,
                note="Optional FreeMote tool to decompile binary .scn to .scn.json.",
            )
        ]

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        scn_jsons = list(ctx.root.rglob("*.scn.json")) + list(ctx.root.rglob("*.psb.json"))
        if scn_jsons:
            for src in scn_jsons:
                dst = work_dir / src.relative_to(ctx.root)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            return work_dir

        xp3s = ctx.find_by_ext(".xp3")
        extracted_count = 0
        encrypted_count = 0
        for xp3 in sorted(xp3s):
            ext, enc = extract_xp3_scripts(xp3, work_dir, (".scn", ".scn.json", ".psb.json"))
            extracted_count += ext
            encrypted_count += enc

        loose_scns = ctx.find_by_ext(".scn")
        for scn in loose_scns:
            dst = work_dir / scn.relative_to(ctx.root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(scn, dst)
            extracted_count += 1

        if extracted_count == 0:
            if encrypted_count > 0:
                raise ExtractionError(
                    "Found encrypted .scn entries inside XP3 archive. "
                    "Dump scripts with KrkrExtract or GARbro and run with --from-extracted."
                )
            raise ExtractionError(f"No .scn / .scn.json scripts found in {game_dir}.")

        if any(work_dir.rglob("*.scn.json")) or any(work_dir.rglob("*.psb.json")):
            return work_dir

        psb_tool = find_tool("PsbDecompile")
        if not psb_tool:
            raise ExtractionError(
                "Extracted binary .scn files, but `PsbDecompile` (FreeMote) was not found on PATH. "
                "Decompile .scn files to .scn.json using FreeMote/PsbDecompile and pass --from-extracted."
            )

        for scn in sorted(work_dir.rglob("*.scn")):
            res = run_tool([psb_tool, str(scn)], cwd=scn.parent)
            if res.returncode != 0:
                raise ExtractionError(
                    f"PsbDecompile failed on {scn.name}: {(res.stderr or res.stdout).strip()}"
                )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        json_files = sorted(
            p
            for p in list(script_dir.rglob("*.scn.json")) + list(script_dir.rglob("*.psb.json"))
            if not p.name.lower().endswith(".resx.json")
        )
        if not json_files:
            if any(script_dir.rglob("*.scn")):
                psb_tool = find_tool("PsbDecompile")
                if not psb_tool:
                    raise ExtractionError(
                        "Found binary .scn files without .scn.json and `PsbDecompile` is missing from PATH. "
                        "Decompile with FreeMote first and pass --from-extracted."
                    )
                for scn in sorted(script_dir.rglob("*.scn")):
                    run_tool([psb_tool, str(scn)], cwd=scn.parent)
                json_files = sorted(
                    p
                    for p in list(script_dir.rglob("*.scn.json"))
                    + list(script_dir.rglob("*.psb.json"))
                    if not p.name.lower().endswith(".resx.json")
                )

        if not json_files:
            return ParseResult(warnings=[f"No .scn.json / .psb.json files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        for jf in json_files:
            rel = jf.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue
            if not isinstance(data, dict):
                continue

            scenes = data.get("scenes")
            if not isinstance(scenes, list):
                scenes = [data]

            for scene in scenes:
                if not isinstance(scene, dict):
                    continue
                self._parse_scene(scene, rel, extra, units, skipped)

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

    def _parse_scene(
        self,
        scene: dict[str, Any],
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
    ) -> None:
        texts = scene.get("texts")
        if isinstance(texts, list):
            for entry in texts:
                if not isinstance(entry, list) or len(entry) < 2:
                    continue
                internal_spk = _extract_speaker_str(entry[0])
                disp_spk = _extract_speaker_str(entry[1]) if len(entry) >= 2 else None
                text_slot = entry[2] if len(entry) >= 3 else entry[1]
                spk_override, ja_text = _extract_ja_line(text_slot)
                speaker = spk_override or disp_spk or internal_spk

                if speaker and has_japanese(speaker):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="speaker",
                            text=speaker,
                            speaker=speaker,
                            is_extra=extra,
                        )
                    )
                if ja_text and has_japanese(ja_text):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue" if speaker else "narration",
                            text=ja_text,
                            speaker=speaker,
                            is_extra=extra,
                        )
                    )
                elif ja_text:
                    skipped.append(
                        SkippedUnit(source_file=rel, text=ja_text, reason="psb_non_jp")
                    )

        selects = scene.get("selects")
        if isinstance(selects, list):
            for sel in selects:
                if isinstance(sel, dict):
                    _, txt = _extract_ja_line(
                        sel.get("language") or sel.get("text") or sel.get("title")
                    )
                    if txt and has_japanese(txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=txt, is_extra=extra
                            )
                        )
                elif isinstance(sel, list) and sel:
                    _, txt = _extract_ja_line(sel[0])
                    if txt and has_japanese(txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=txt, is_extra=extra
                            )
                        )

"""TyranoScript / TyranoBuilder plugin (ASAR unpacker + Tyrano .ks parser)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
from typing import Any

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_ISCRIPT_RE = re.compile(r"\[iscript\b.*?\].*?\[endscript\]", re.DOTALL | re.IGNORECASE)
_AT_ISCRIPT_RE = re.compile(
    r"^\s*@iscript\b.*?^\s*@endscript\b[^\r\n]*",
    re.DOTALL | re.IGNORECASE | re.MULTILINE,
)
_HTML_BLOCK_RE = re.compile(r"\[html\b.*?\].*?\[endhtml\]", re.DOTALL | re.IGNORECASE)
_RUBY_TAG_RE = re.compile(r"\[ruby\s+[^\]]*\]", re.IGNORECASE)
_CHOICE_TAG_RE = re.compile(
    r"\[(?:glink|button)\b[^\]]*?\btext\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\]]+))",
    re.IGNORECASE,
)
_INLINE_TAG_RE = re.compile(r"\[[^\[\]\r\n]+\]")
_SPEAKER_CLEAR_TAG_RE = re.compile(
    r"(?:^@|\[)\s*(?:_tb_end_text|cm|er|ct|chara_hide)\b", re.IGNORECASE
)
_TYRANO_MARKERS_IN_KS = (
    "[tb_start_text",
    "[tb_show_message_window",
    "[glink",
    "@chara_show",
    "[tb_eval",
)


def _is_ignored_tyrano_rel(rel: str) -> bool:
    parts = [p.lower() for p in rel.replace("\\", "/").split("/") if p]
    if any(p in ("others", "plugin", "docs", "tyrano") for p in parts):
        return True
    for i in range(len(parts) - 1):
        if parts[i] == "scenario" and parts[i + 1] == "system":
            return True
    return False


def _read_asar_tree(asar_path: Path) -> tuple[dict[str, Any], int]:
    """Read Electron ASAR Pickle header and return (json_tree, payload_base_offset)."""
    try:
        with asar_path.open("rb") as fh:
            prefix = fh.read(16)
            if len(prefix) < 16:
                raise ExtractionError(f"Truncated ASAR header in {asar_path.name}")
            size_field_len, header_buf_len, _payload_size, json_len = struct.unpack(
                "<IIII", prefix
            )
            if size_field_len != 4 or header_buf_len < 8 + json_len:
                raise ExtractionError(f"Invalid ASAR Pickle header in {asar_path.name}")
            json_bytes = fh.read(json_len)
            if len(json_bytes) != json_len:
                raise ExtractionError(f"Truncated ASAR JSON header in {asar_path.name}")
        tree = json.loads(json_bytes.decode("utf-8"))
        return tree, 8 + header_buf_len
    except (OSError, struct.error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ExtractionError(f"Failed to read ASAR archive {asar_path.name}: {exc}") from exc


def _asar_has_tyrano(asar_path: Path) -> bool:
    try:
        tree, _ = _read_asar_tree(asar_path)
    except ExtractionError:
        return False
    files = tree.get("files")
    if not isinstance(files, dict):
        return False
    if "tyrano" in files:
        return True
    data = files.get("data")
    if isinstance(data, dict):
        data_files = data.get("files")
        if isinstance(data_files, dict) and "scenario" in data_files:
            return True
    return False


def _extract_ks_from_asar(asar_path: Path, dest_dir: Path) -> int:
    tree, base_offset = _read_asar_tree(asar_path)
    extracted = 0

    def _walk(node: dict[str, Any], rel_parts: list[str]) -> None:
        nonlocal extracted
        children = node.get("files")
        if isinstance(children, dict):
            for name, child in children.items():
                if isinstance(child, dict):
                    _walk(child, rel_parts + [name])
            return

        rel = "/".join(rel_parts)
        low = rel.lower()
        if not low.endswith(".ks"):
            return
        if "scenario/" not in low and not low.startswith("scenario/"):
            # Still extract any .ks if outside tyrano engine internals
            if low.startswith("tyrano/"):
                return
        if "offset" not in node or "size" not in node:
            return
        offset = base_offset + int(node["offset"])
        size = int(node["size"])
        out_path = dest_dir / Path(*rel_parts)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with asar_path.open("rb") as fh:
            fh.seek(offset)
            out_path.write_bytes(fh.read(size))
        extracted += 1

    _walk(tree, [])
    return extracted


class TyranoPlugin(EnginePlugin):
    engine_id = "tyrano"
    display_name = "TyranoScript / TyranoBuilder"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        scenario_ks = ctx.glob_rel("data/scenario/*.ks") or ctx.glob_rel("data/scenario/**/*.ks")
        has_tyrano_dir = "tyrano" in ctx.top_dirs or ctx.has_file("tyrano/tyrano.js")

        if scenario_ks and has_tyrano_dir:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.96,
                reason="Found tyrano/ directory and data/scenario/*.ks scripts",
            )

        if scenario_ks and ctx.has_name("index.html"):
            idx_html = ctx.path_for("index.html")
            try:
                head = idx_html.read_text(encoding="utf-8", errors="ignore")[:8192].lower()
                if "tyrano" in head:
                    return DetectResult(
                        engine_id=self.engine_id,
                        display_name=self.display_name,
                        confidence=0.95,
                        reason="Found data/scenario/*.ks and TyranoScript index.html",
                    )
            except OSError:
                pass

        for asar in ctx.find_by_name("app.asar"):
            if _asar_has_tyrano(asar):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.96,
                    reason=f"Found TyranoScript bundle inside {asar.name}",
                )

        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for ks in sorted(script_dir.rglob("*.ks"))[:25]:
            try:
                sample = read_text_file(ks)[:8192]
            except OSError:
                continue
            low = sample.lower()
            if any(m in low for m in _TYRANO_MARKERS_IN_KS):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        scenario_ks = ctx.glob_rel("data/scenario/*.ks") or ctx.glob_rel("data/scenario/**/*.ks")
        if scenario_ks:
            for src in scenario_ks:
                rel = src.relative_to(ctx.root)
                dst = work_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            return work_dir

        for asar in ctx.find_by_name("app.asar"):
            if _asar_has_tyrano(asar):
                count = _extract_ks_from_asar(asar, work_dir)
                if count > 0:
                    return work_dir

        raise ExtractionError(f"No TyranoScript .ks files found or extracted from {game_dir}.")

    def parse(self, script_dir: Path) -> ParseResult:
        all_ks = sorted(script_dir.rglob("*.ks"))
        if not all_ks:
            return ParseResult(warnings=[f"No .ks files found in {script_dir}"])
        ks_files = [
            p for p in all_ks if not _is_ignored_tyrano_rel(p.relative_to(script_dir).as_posix())
        ]
        if not ks_files:
            ks_files = all_ks

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        for ks_path in ks_files:
            rel = ks_path.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            try:
                text = read_text_file(ks_path)
            except OSError as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue

            text = _ISCRIPT_RE.sub("", text)
            text = _AT_ISCRIPT_RE.sub("", text)
            text = _HTML_BLOCK_RE.sub("", text)
            current_speaker: str | None = None

            for raw_line in text.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if stripped.startswith(";"):
                    continue
                if stripped.startswith("*"):
                    current_speaker = None
                    continue

                # #Speaker or bare # (clears speaker); strip :emotion suffix
                if stripped.startswith("#"):
                    spk = stripped[1:].strip().split(":", 1)[0].strip()
                    if not spk:
                        current_speaker = None
                    else:
                        current_speaker = spk
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="speaker",
                                text=spk,
                                speaker=spk,
                                is_extra=extra,
                            )
                        )
                    continue

                has_clear = bool(_SPEAKER_CLEAR_TAG_RE.search(stripped))

                # Extract [glink ...] / [button ...] choices before stripping inline tags
                for cm in _CHOICE_TAG_RE.finditer(stripped):
                    choice_txt = (cm.group(1) or cm.group(2) or cm.group(3) or "").strip()
                    if choice_txt and has_japanese(choice_txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="choice",
                                text=choice_txt,
                                is_extra=extra,
                            )
                        )

                if stripped.startswith("@"):
                    if has_clear:
                        current_speaker = None
                    # Handle @glink text="..." / @button text="..."
                    if stripped.lower().startswith(("@glink", "@button")):
                        m_attr = re.search(
                            r'\btext\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))',
                            stripped,
                            re.IGNORECASE,
                        )
                        if m_attr:
                            c = (m_attr.group(1) or m_attr.group(2) or m_attr.group(3) or "").strip()
                            if c and has_japanese(c):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel,
                                        kind="choice",
                                        text=c,
                                        is_extra=extra,
                                    )
                                )
                                continue
                    if has_japanese(stripped):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=stripped, reason="tyrano_cmd")
                        )
                    continue

                # Strip inline [ruby ...] and other [tag ...] commands
                without_choices = _CHOICE_TAG_RE.sub("", stripped)
                for tag_m in _INLINE_TAG_RE.finditer(without_choices):
                    tag_str = tag_m.group(0)
                    if not _RUBY_TAG_RE.fullmatch(tag_str) and has_japanese(tag_str):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=tag_str, reason="tyrano_tag")
                        )

                dialogue_txt = _INLINE_TAG_RE.sub("", without_choices).strip()
                if dialogue_txt and has_japanese(dialogue_txt):
                    kind = classify_text_kind(dialogue_txt, speaker=current_speaker)
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=kind,
                            text=dialogue_txt,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )
                if has_clear:
                    current_speaker = None

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

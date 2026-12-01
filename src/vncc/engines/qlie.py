"""Qlie engine plugin (FilePackVer detector + .s script parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_QLIE_RUBY_RE = re.compile(r"\[rb,([^,\]]+),([^\]]+)\]", re.IGNORECASE)
_QLIE_TAG_RE = re.compile(r"\[[^\[\]\r\n]+\]")
_QLIE_SPEAKER_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_QLIE_SELECT_RE = re.compile(r"^\^(?:select|sel)\s*\((.*)\)$", re.IGNORECASE)
_QLIE_SELECT_COMMA_RE = re.compile(r"^\^(?:select|sel)\s*,\s*(.+)$", re.IGNORECASE)
_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_QUOTE_OPEN = ("「", "『", "（")
_QUOTE_CLOSE = ("」", "』", "）")


def _clean_qlie_text(text: str) -> str:
    s = _QLIE_RUBY_RE.sub(r"\1", text)
    s = _QLIE_TAG_RE.sub("", s)
    return s.strip()


def _has_filepack_trailer(pack_path: Path) -> bool:
    try:
        size = pack_path.stat().st_size
        if size < 16:
            return False
        with pack_path.open("rb") as fh:
            fh.seek(max(0, size - 64))
            tail = fh.read(64)
        return b"FilePackVer" in tail
    except OSError:
        return False


class QliePlugin(EnginePlugin):
    engine_id = "qlie"
    display_name = "Qlie"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        packs = ctx.find_by_ext(".pack")
        for p in packs:
            if _has_filepack_trailer(p):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found Qlie FilePackVer archive ({p.name})",
                    warnings=[
                        "Qlie .pack archives are usually encrypted; unpack with GARbro and pass --from-extracted if needed."
                    ],
                )
        if ctx.glob_rel("gamedata/*.pack"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.90,
                reason="Found GameData/*.pack Qlie archive",
            )
        if ctx.find_pe_markers([b"QLIE", b"FilePackVer"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason="Found Qlie executable marker",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.s"))[:15]:
            try:
                sample = read_text_file(p)[:4096]
            except OSError:
                continue
            if any(line.lstrip().startswith("^") for line in sample.splitlines()) or has_japanese(sample):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        s_files = sorted(game_dir.rglob("*.s"))
        if s_files:
            for p in s_files:
                dst = work_dir / p.relative_to(game_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
            return work_dir

        raise ExtractionError(
            "Qlie FilePackVer .pack archives are encrypted and require GARbro for unpacking. "
            "Extract .s scripts with GARbro and run with --from-extracted."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        s_files = sorted(script_dir.rglob("*.s"))
        if not s_files:
            return ParseResult(warnings=[f"No Qlie .s scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in s_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            content = read_text_file(p)
            current_speaker: str | None = None

            for raw_line in content.splitlines():
                raw_no_comment = raw_line.split("//", 1)[0]
                line = raw_no_comment.strip()
                if not line or line.startswith(("@", "％", "%")):
                    continue

                if line.startswith("\\"):
                    current_speaker = None
                    if has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="qlie_cmd")
                        )
                    continue

                if line.startswith("^"):
                    current_speaker = None
                    m_sel = _QLIE_SELECT_RE.match(line)
                    if m_sel:
                        for q in _QUOTED_STR_RE.findall(m_sel.group(1)):
                            c_txt = _clean_qlie_text(q)
                            if c_txt and has_japanese(c_txt):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel, kind="choice", text=c_txt, is_extra=extra
                                    )
                                )
                    elif m_comma := _QLIE_SELECT_COMMA_RE.match(line):
                        for part in m_comma.group(1).split(","):
                            c_txt = _clean_qlie_text(part.strip().strip("\"'"))
                            if c_txt and has_japanese(c_txt):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel, kind="choice", text=c_txt, is_extra=extra
                                    )
                                )
                    elif has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="qlie_cmd")
                        )
                    continue

                m_spk = _QLIE_SPEAKER_RE.match(line)
                if m_spk:
                    spk = m_spk.group(1).strip()
                    rest = _clean_qlie_text(m_spk.group(2))
                    if spk:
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
                    if rest and has_japanese(rest):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="dialogue",
                                text=rest,
                                speaker=current_speaker,
                                is_extra=extra,
                            )
                        )
                        if rest.endswith(_QUOTE_CLOSE):
                            current_speaker = None
                    continue

                if raw_no_comment.lstrip(" \t").startswith("\u3000") and not line.startswith(_QUOTE_OPEN):
                    current_speaker = None

                cleaned = _clean_qlie_text(line)
                if cleaned and has_japanese(cleaned):
                    is_dlg = bool(current_speaker) or cleaned.startswith(_QUOTE_OPEN)
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue" if is_dlg else "narration",
                            text=cleaned,
                            speaker=current_speaker if is_dlg else None,
                            is_extra=extra,
                        )
                    )
                    if current_speaker and cleaned.endswith(_QUOTE_CLOSE):
                        current_speaker = None

        return ParseResult(units=units, skipped=skipped)

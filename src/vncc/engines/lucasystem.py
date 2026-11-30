"""LucaSystem (PROTOTYPE / VisualArts) plugin."""

from __future__ import annotations

from pathlib import Path
import re

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_LUCA_RUBY_RE = re.compile(r"\$\[([^/\]]+)/([^\]]+)\]")
_LUCA_CODE_RE = re.compile(r"\$[A-Za-z]+|\$\[[^\]]+\]")
_LUCA_SELECT_RE = re.compile(r"^(?:\[?SELECT\]?|SELECT)\s+(.*)$", re.IGNORECASE)
_LUCA_SPEAKER_RE = re.compile(r"^(?:【([^】\r\n]+)】|\$([^\s]+)\s*)(.*)$")


def _clean_luca_text(text: str) -> str:
    s = _LUCA_RUBY_RE.sub(r"\1", text)
    s = s.replace("$n", "\n")
    s = _LUCA_CODE_RE.sub("", s)
    return s.strip()


class LucaSystemPlugin(EnginePlugin):
    engine_id = "lucasystem"
    display_name = "LucaSystem"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        has_script_pak = ctx.has_name("SCRIPT.PAK")
        has_markers = bool(ctx.find_pe_markers([b"LucaSystem", b"PROTOTYPE"]))
        if has_script_pak and has_markers:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.93,
                reason="Found SCRIPT.PAK and LucaSystem/PROTOTYPE executable markers",
            )
        for pak in ctx.find_by_ext(".pak"):
            if ctx.peek_magic(pak, 4) == b"PAK " and has_markers:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.90,
                    reason=f"Found LucaSystem PAK archive ({pak.name})",
                )
        if ctx.find_pe_markers([b"LucaSystem"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason="Found LucaSystem marker in executable",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.txt"))[:15]:
            try:
                head = read_text_file(p)[:4096]
            except OSError:
                continue
            if ("MESSAGE" in head or "SELECT" in head) and ("$[" in head or "【" in head):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        if self.can_parse_extracted(game_dir):
            return game_dir
        raise ExtractionError(
            "LucaSystem SCRIPT.PAK uses compressed/binary bytecode scripts. "
            "Extract/decompile script text dumps externally (e.g., LucaSystemTools / GARbro) and pass --from-extracted."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        txt_files = sorted(script_dir.rglob("*.txt"))
        if not txt_files:
            return ParseResult(warnings=[f"No extracted LucaSystem .txt files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            content = read_text_file(p)
            current_speaker: str | None = None

            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "//", "#")):
                    continue

                m_sel = _LUCA_SELECT_RE.match(line)
                if m_sel:
                    for opt in re.split(r"[,|]", m_sel.group(1)):
                        c_txt = _clean_luca_text(opt.strip().strip('"'))
                        if c_txt and has_japanese(c_txt):
                            units.append(
                                ScriptUnit(
                                    source_file=rel, kind="choice", text=c_txt, is_extra=extra
                                )
                            )
                    continue

                if line.startswith(("END", "GOTO ", "JUMP ", "BGM ", "BG ")):
                    if has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="luca_cmd")
                        )
                    continue

                if line.startswith("MESSAGE "):
                    line = line.split(None, 1)[1].strip()
                    if not line:
                        continue

                if line.startswith("【") and "】" in line:
                    m_spk = _LUCA_SPEAKER_RE.match(line)
                    if m_spk:
                        spk = (m_spk.group(1) or m_spk.group(2) or "").strip()
                        rest = _clean_luca_text(m_spk.group(3))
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
                        continue

                cleaned = _clean_luca_text(line)
                if cleaned and has_japanese(cleaned):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue" if current_speaker else "narration",
                            text=cleaned,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )

        return ParseResult(units=units, skipped=skipped)

"""NScripter / ONScripter plugin (nscript.dat XOR-0x84 decoder + script parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes, read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_NSCR_RUBY_RE = re.compile(r"\(([^/()\r\n]+)/([ぁ-ゖァ-ヶーｦ-ﾟ]+)\)")
_NSCR_WAIT_RE = re.compile(r"![wds]\d*|!sd|#[0-9A-Fa-f]{6}")
_NSCR_SELECT_RE = re.compile(r"^(?:select|selgosub|selnum)\b(.*)$", re.IGNORECASE)
_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_SPEAKER_BRACKET_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_NSCR_CMD_PREFIXES = (
    "bg ",
    "bgm ",
    "mp3 ",
    "wave ",
    "dwav ",
    "ld ",
    "cl ",
    "mov ",
    "add ",
    "sub ",
    "inc ",
    "dec ",
    "stralias ",
    "numalias ",
    "defsub ",
    "caption ",
    "versionstr ",
    "windoweffect ",
    "effect ",
    "setwindow ",
    "goto ",
    "gosub ",
    "return",
    "if ",
    "for ",
    "next",
    "reset",
    "end",
    "wait ",
    "delay ",
    "rmode ",
    "nsa",
)


def _strip_nscr_controls(text: str) -> str:
    s = _NSCR_RUBY_RE.sub(r"\1", text)
    s = _NSCR_WAIT_RE.sub("", s)
    s = s.replace("@", "").replace("\\", "").replace("/", "").replace("_", "")
    return s.strip()


def _find_nscr_txt_files(folder: Path) -> list[Path]:
    found: list[Path] = []
    for p in sorted(folder.rglob("*.txt")):
        low = p.name.lower()
        if low == "nscript.txt" or re.fullmatch(r"\d{1,2}\.txt", low):
            found.append(p)
    return found


class NScripterPlugin(EnginePlugin):
    engine_id = "nscripter"
    display_name = "NScripter / ONScripter"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        if ctx.has_name("nscript.dat"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.97,
                reason="Found nscript.dat",
            )
        has_num_txt = ctx.has_name("0.txt") or ctx.has_name("00.txt") or ctx.has_name("nscript.txt")
        has_support = (
            ctx.has_name("arc.nsa")
            or ctx.has_name("nscr.exe")
            or ctx.has_name("onscripter.exe")
            or bool(ctx.find_by_ext(".nsa"))
        )
        if has_num_txt and has_support:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.95,
                reason="Found NScripter scenario text (0.txt/00.txt) with .nsa / executable",
            )
        if ctx.has_name("0.txt") or ctx.has_name("00.txt"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.82,
                reason="Found numbered NScripter script (0.txt / 00.txt)",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.rglob("nscript.dat")) or bool(_find_nscr_txt_files(script_dir))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        dats = ctx.find_by_name("nscript.dat")
        if dats:
            raw = dats[0].read_bytes()
            decoded_bytes = bytes(b ^ 0x84 for b in raw)
            (work_dir / "nscript.txt").write_text(
                decode_bytes(decoded_bytes), encoding="utf-8"
            )
            return work_dir

        txt_files = _find_nscr_txt_files(game_dir)
        if txt_files:
            for p in txt_files:
                dst = work_dir / p.relative_to(game_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
            return work_dir

        raise ExtractionError(f"No nscript.dat or 0.txt/00.txt scripts found in {game_dir}.")

    def parse(self, script_dir: Path) -> ParseResult:
        dat_files = sorted(script_dir.rglob("nscript.dat"))
        txt_files = _find_nscr_txt_files(script_dir)

        sources: list[tuple[str, str]] = []
        for d in dat_files:
            rel = d.relative_to(script_dir).as_posix()
            decoded = decode_bytes(bytes(b ^ 0x84 for b in d.read_bytes()))
            sources.append((rel, decoded))
        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            sources.append((rel, read_text_file(p)))

        if not sources:
            return ParseResult(warnings=[f"No NScripter scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for rel, content in sources:
            extra = is_extra_script(rel)
            current_speaker: str | None = None

            for raw_line in content.splitlines():
                line = raw_line.split(";", 1)[0].strip()
                if not line:
                    current_speaker = None
                    continue
                if line.startswith(("*", "~")):
                    current_speaker = None
                    continue

                m_sel = _NSCR_SELECT_RE.match(line)
                if m_sel:
                    current_speaker = None
                    for q in _QUOTED_STR_RE.findall(m_sel.group(1)):
                        c_txt = _strip_nscr_controls(q)
                        if c_txt and has_japanese(c_txt):
                            units.append(
                                ScriptUnit(
                                    source_file=rel, kind="choice", text=c_txt, is_extra=extra
                                )
                            )
                    continue

                low = line.lower()
                if low.startswith(_NSCR_CMD_PREFIXES) or low in ("return", "next", "reset", "end", "nsa"):
                    current_speaker = None
                    if has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="nscr_cmd")
                        )
                    continue

                had_wait = line.endswith(("@", "\\"))
                m_spk = _SPEAKER_BRACKET_RE.match(line)
                if m_spk:
                    spk = m_spk.group(1).strip()
                    rest = _strip_nscr_controls(m_spk.group(2))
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
                        if had_wait or rest.endswith(("」", "』", "）", "”")):
                            current_speaker = None
                    continue

                cleaned = _strip_nscr_controls(line)
                if cleaned and has_japanese(cleaned):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=classify_text_kind(cleaned, speaker=current_speaker),
                            text=cleaned,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )
                    if (
                        had_wait
                        or cleaned.endswith(("」", "』", "）", "”"))
                        or current_speaker is None
                    ):
                        current_speaker = None

        return ParseResult(units=units, skipped=skipped)

"""Kirikiri2 / KirikiriZ KAG (.ks) plugin."""

from __future__ import annotations

from pathlib import Path
import re
import shutil

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.engines.kirikiri_common import (
    extract_xp3_scripts,
    find_kirikiri_warnings,
    sort_xp3_archives,
)
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_ISCRIPT_RE = re.compile(r"\[iscript\b.*?\].*?\[endscript\]", re.DOTALL | re.IGNORECASE)
_MACRO_BLOCK_RE = re.compile(r"\[macro\b.*?\].*?\[endmacro\]", re.DOTALL | re.IGNORECASE)
_SPEAKER_BRACKET_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_SPEAKER_TAG_RE = re.compile(
    r"\[(?:cn|talk|name|speaker|nm)\b[^\]]*?\b(?:name|text|str)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\]]+))[^\]]*\]",
    re.IGNORECASE,
)
_SPEAKER_AT_RE = re.compile(
    r"^@(?:cn|talk|name|speaker|nm)\s+(?:(?:name|text|str)\s*=\s*)?(?:\"([^\"]*)\"|([^\s]+))",
    re.IGNORECASE,
)
_CHOICE_TAG_RE = re.compile(
    r"\[(?:sel|select|addselect|choice)\b[^\]]*?\b(?:text|str)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\]]+))[^\]]*\]",
    re.IGNORECASE,
)
_LINK_RE = re.compile(r"\[link\b[^\]]*\](.*?)\[endlink\]", re.IGNORECASE)
_RUBY_TEXT_RE = re.compile(r"\[ruby\s+[^\]]*\]", re.IGNORECASE)
_INLINE_TAG_RE = re.compile(r"\[[^\[\]\r\n]+\]")
_TYRANO_MARKERS = ("[tb_start_text", "[tb_show_message_window", "@chara_show", "[glink")


class KirikiriKagPlugin(EnginePlugin):
    engine_id = "kirikiri_kag"
    display_name = "Kirikiri (KAG .ks)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        xp3s = ctx.find_by_ext(".xp3")
        has_krkr_pe = bool(ctx.find_pe_markers([b"TVP(KIRIKIRI)", b"Kirikiri"]))
        if not xp3s and not has_krkr_pe:
            return None

        warnings = find_kirikiri_warnings(ctx)
        reason = "Found .xp3 archive(s)" if xp3s else "Found TVP(KIRIKIRI) executable markers"
        return DetectResult(
            engine_id=self.engine_id,
            display_name=self.display_name,
            confidence=0.90,
            reason=reason,
            warnings=warnings,
        )

    def can_parse_extracted(self, script_dir: Path) -> bool:
        ks_files = sorted(script_dir.rglob("*.ks"))
        if not ks_files:
            return False
        # Avoid claiming TyranoScript .ks folders.
        for ks in ks_files[:15]:
            try:
                low = read_text_file(ks)[:8192].lower()
            except OSError:
                continue
            if any(m in low for m in _TYRANO_MARKERS):
                return False
        return True

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"))
        extracted_total = 0
        encrypted_total = 0
        seen_by_basename: dict[str, Path] = {}

        for xp3 in xp3s:
            ext, enc = extract_xp3_scripts(
                xp3,
                work_dir,
                (".ks", ".tjs", ".txt"),
                seen_by_basename=seen_by_basename,
            )
            extracted_total += ext
            encrypted_total += enc

        loose_ks = ctx.find_by_ext(".ks")
        for ks in loose_ks:
            dst = work_dir / ks.relative_to(ctx.root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ks, dst)
            extracted_total += 1

        if extracted_total == 0 or encrypted_total > extracted_total:
            if encrypted_total > 0:
                raise ExtractionError(
                    f"XP3 archive scripts are encrypted ({encrypted_total} encrypted vs {extracted_total} readable; cxdec/custom protection). "
                    "Unpack scripts with KrkrExtract or GARbro and pass --from-extracted."
                )
            raise ExtractionError(f"No .ks scripts extracted from {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        ks_files = sorted(script_dir.rglob("*.ks"))
        if not ks_files:
            return ParseResult(warnings=[f"No .ks files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        for ks_path in ks_files:
            rel = ks_path.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            try:
                content = read_text_file(ks_path)
            except OSError as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue

            content = _ISCRIPT_RE.sub("", content)
            content = _MACRO_BLOCK_RE.sub("", content)
            current_speaker: str | None = None

            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "*")):
                    continue

                if line.startswith("@"):
                    m_spk = _SPEAKER_AT_RE.match(line)
                    if m_spk:
                        spk = (m_spk.group(1) or m_spk.group(2) or "").strip()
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
                        continue
                    if line.lower().startswith(("@addselect", "@sel", "@select")):
                        m_ch = re.search(
                            r'\b(?:text|str)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))',
                            line,
                            re.IGNORECASE,
                        )
                        if m_ch:
                            ch_txt = (m_ch.group(1) or m_ch.group(2) or m_ch.group(3) or "").strip()
                            if ch_txt and has_japanese(ch_txt):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel,
                                        kind="choice",
                                        text=ch_txt,
                                        is_extra=extra,
                                    )
                                )
                                continue
                    if has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="kag_at_cmd")
                        )
                    continue

                # Handle inline speaker tags like [cn name="紗雪"]
                for m_spk_tag in _SPEAKER_TAG_RE.finditer(line):
                    spk = (m_spk_tag.group(1) or m_spk_tag.group(2) or m_spk_tag.group(3) or "").strip()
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
                line = _SPEAKER_TAG_RE.sub("", line).strip()

                # Handle [link ...]Choice Text[endlink]
                for m_link in _LINK_RE.finditer(line):
                    choice_txt = _INLINE_TAG_RE.sub("", m_link.group(1)).strip()
                    if choice_txt and has_japanese(choice_txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="choice",
                                text=choice_txt,
                                is_extra=extra,
                            )
                        )
                line = _LINK_RE.sub("", line).strip()

                # Handle [sel text="..."]
                for m_choice in _CHOICE_TAG_RE.finditer(line):
                    ch_txt = (m_choice.group(1) or m_choice.group(2) or m_choice.group(3) or "").strip()
                    if ch_txt and has_japanese(ch_txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="choice",
                                text=ch_txt,
                                is_extra=extra,
                            )
                        )
                line = _CHOICE_TAG_RE.sub("", line).strip()

                if not line:
                    continue

                # Check 【Speaker】Prefix
                m_brk = _SPEAKER_BRACKET_RE.match(line)
                if m_brk:
                    spk = m_brk.group(1).strip()
                    rest = m_brk.group(2).strip()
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
                    line = rest
                    if not line:
                        continue

                for tag_m in _INLINE_TAG_RE.finditer(line):
                    tag_str = tag_m.group(0)
                    if not _RUBY_TEXT_RE.fullmatch(tag_str) and has_japanese(tag_str):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=tag_str, reason="kag_tag")
                        )

                dialogue_txt = _INLINE_TAG_RE.sub("", line).strip()
                if dialogue_txt and has_japanese(dialogue_txt):
                    kind = "dialogue" if current_speaker else "narration"
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=kind,  # type: ignore[arg-type]
                            text=dialogue_txt,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

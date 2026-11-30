"""Type-Moon mrgd00 (Tsukihime / Mahoyo / Switch) plugin."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_MRGD_MAGIC = b"mrgd00"
_TM_RUBY_ANGLE_RE = re.compile(r"<([^|<>\r\n]+)\|([^>\r\n]+)>")
_TM_CTRL_RE = re.compile(r"@[A-Za-z]\d*|@[A-Za-z]")


def _clean_tm_text(text: str) -> str:
    s = _TM_RUBY_ANGLE_RE.sub(r"\1", text)
    s = _TM_CTRL_RE.sub("", s)
    return s.replace("\r", "").strip()


def _parse_mrgd_entries(data: bytes) -> list[tuple[int, int]]:
    if len(data) < 8 or data[:6] != _MRGD_MAGIC:
        raise ExtractionError("Invalid Type-Moon mrgd00 header")
    count = struct.unpack_from("<H", data, 6)[0]
    base = 8 + count * 8
    if count == 0 or base > len(data):
        raise ExtractionError("Corrupt Type-Moon mrgd00 table")

    starts: list[int] = []
    for i in range(count):
        so, ro, _sc, _rs = struct.unpack_from("<HHHH", data, 8 + i * 8)
        starts.append(base + so * 2048 + ro)

    spans: list[tuple[int, int]] = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(data)
        start = min(start, len(data))
        end = min(max(end, start), len(data))
        spans.append((start, end))
    return spans


class TypeMoonPlugin(EnginePlugin):
    engine_id = "typemoon"
    display_name = "Type-Moon (mrgd00)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        for p in ctx.find_by_name("script_text.mrg"):
            if ctx.peek_magic(p, 6) == _MRGD_MAGIC:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.96,
                    reason=f"Found Type-Moon mrgd00 script archive ({p.name})",
                )
        if ctx.has_name("allpac.hed"):
            for mrg in ctx.find_by_ext(".mrg"):
                if ctx.peek_magic(mrg, 6) == _MRGD_MAGIC:
                    return DetectResult(
                        engine_id=self.engine_id,
                        display_name=self.display_name,
                        confidence=0.94,
                        reason=f"Found Type-Moon allpac.hed + {mrg.name}",
                    )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in script_dir.rglob("script_text.mrg"):
            try:
                if p.read_bytes()[:6] == _MRGD_MAGIC:
                    return True
            except OSError:
                continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        targets = [
            p for p in ctx.find_by_name("script_text.mrg") if ctx.peek_magic(p, 6) == _MRGD_MAGIC
        ]
        if not targets:
            raise ExtractionError(f"No valid script_text.mrg found in {game_dir}.")
        for p in targets:
            dst = work_dir / p.relative_to(ctx.root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        mrg_files = sorted(script_dir.rglob("script_text.mrg"))
        if not mrg_files:
            return ParseResult(warnings=[f"No script_text.mrg found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        for p in mrg_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            data = p.read_bytes()
            try:
                spans = _parse_mrgd_entries(data)
            except ExtractionError as exc:
                warnings.append(f"{rel}: {exc}")
                continue

            if len(spans) < 2:
                continue

            idx_blob = data[spans[0][0] : spans[0][1]]
            text_blob = data[spans[1][0] : spans[1][1]]

            raw_lines: list[str] = []
            if len(idx_blob) >= 8 and len(idx_blob) % 4 == 0:
                offs = list(struct.unpack(f">{len(idx_blob) // 4}I", idx_blob))
                # Check if big-endian offsets are non-decreasing and bounded by text_blob length.
                if offs and offs[0] == 0 and offs[-1] <= len(text_blob) and all(
                    offs[i] <= offs[i + 1] for i in range(len(offs) - 1)
                ):
                    for i in range(len(offs)):
                        s_off = offs[i]
                        e_off = offs[i + 1] if i + 1 < len(offs) else len(text_blob)
                        chunk = text_blob[s_off:e_off].rstrip(b"\x00")
                        if chunk:
                            raw_lines.append(chunk.decode("utf-8", errors="replace"))

            if not raw_lines:
                raw_lines = text_blob.decode("utf-8", errors="replace").splitlines()

            for line in raw_lines:
                cleaned = _clean_tm_text(line)
                if not cleaned or not has_japanese(cleaned):
                    continue
                kind = "dialogue" if cleaned.startswith(("「", "『")) else "narration"
                units.append(
                    ScriptUnit(source_file=rel, kind=kind, text=cleaned, is_extra=extra)  # type: ignore[arg-type]
                )

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

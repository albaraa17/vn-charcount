"""Softpal / AmuseCraft plugin (PAC unpacker + TEXT.DAT parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_PAC_MAGIC = b"PAC \x00\x00\x00\x00"
_TEXT_MAGICS = (b"_TEXT_LIST__", b"$TEXT_LIST__")
_SOFTPAL_TAG_RE = re.compile(r"<[^>\r\n]+>")
_FONT_NAMES = frozenset({"MS ゴシック", "MS 明朝", "MS Pゴシック", "MS P明朝", "ＭＳ ゴシック", "ＭＳ 明朝"})
_SENTENCE_PUNCT = set("。！？…、「」『』（）")


def _find_pac_table_offset(fh, count: int, file_size: int) -> int | None:
    for table_off in (0x804, 0x3FE):
        if table_off + count * 40 > file_size:
            continue
        fh.seek(table_off)
        sample = fh.read(32).split(b"\x00", 1)[0]
        if sample and all(0x20 <= b < 0x7F for b in sample):
            return table_off
    return None


def _looks_like_softpal_pac(pac_path: Path) -> bool:
    try:
        size = pac_path.stat().st_size
        if size < 0x830:
            return False
        with pac_path.open("rb") as fh:
            hdr = fh.read(16)
            if hdr[:8] != _PAC_MAGIC:
                return False
            count = struct.unpack_from("<I", hdr, 8)[0]
            if count == 0 or count > 200_000:
                return False
            return _find_pac_table_offset(fh, count, size) is not None
    except OSError:
        return False


def _unpack_softpal_pac(pac_path: Path, dest_dir: Path) -> int:
    file_size = pac_path.stat().st_size
    with pac_path.open("rb") as fh:
        hdr = fh.read(16)
        count = struct.unpack_from("<I", hdr, 8)[0]
        table_off = _find_pac_table_offset(fh, count, file_size)
        if table_off is None:
            return 0

        fh.seek(table_off)
        table = fh.read(count * 40)
        extracted = 0
        for i in range(count):
            pos = i * 40
            raw_name = table[pos : pos + 32].split(b"\x00", 1)[0]
            name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
            size, offset = struct.unpack_from("<II", table, pos + 32)
            if offset + size > file_size:
                continue
            low = name.lower()
            if low not in ("text.dat", "script.src") and not low.endswith(".dat"):
                continue
            fh.seek(offset)
            payload = fh.read(size)
            if not payload.startswith(_TEXT_MAGICS):
                continue
            out_path = dest_dir / Path(name).name
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1
        return extracted


_SYSTEM_SUBSTRINGS = (
    "ボイス有効",
    "ボイス無効",
    "修飾子がありません",
    "登録されていません",
    "インデックスの数",
    "最大数は",
    "画面サイズより小さい",
    "見切れている可能性",
    "():",
)
_DIGIT_IKA_RE = re.compile(r"^\d+以下$")


def _is_system_entry(s: str) -> bool:
    if s in _FONT_NAMES or s == "オリジナル":
        return True
    if s.startswith(("**", "\\")):
        return True
    if any(ext in s.lower() for ext in (".txt", ".csv", ".dat", ".png", ".jpg", ".ogg", ".wav")):
        return True
    if any(fmt in s for fmt in ("%d", "%s", "%x", "%f", "%u", "%c")):
        return True
    if any(sub in s for sub in _SYSTEM_SUBSTRINGS):
        return True
    if _DIGIT_IKA_RE.match(s):
        return True
    if len(s) == 1 and "\u3041" <= s <= "\u3096":
        return True
    return False


def _clean_softpal_text(raw: str) -> str:
    s = raw.replace("<br>", "\n").replace("<BR>", "\n")
    s = _SOFTPAL_TAG_RE.sub("", s)
    return s.strip()


def _is_speaker_name(s: str) -> bool:
    return 0 < len(s) <= 15 and not any(ch in _SENTENCE_PUNCT for ch in s)


class SoftpalPlugin(EnginePlugin):
    engine_id = "softpal"
    display_name = "Softpal / AmuseCraft"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        for pac in ctx.find_by_ext(".pac"):
            if _looks_like_softpal_pac(pac):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found Softpal PAC archive ({pac.name})",
                )
        for dat in ctx.find_by_name("TEXT.DAT"):
            if ctx.peek_magic(dat, 12) in _TEXT_MAGICS:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason="Found Softpal TEXT.DAT",
                )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in script_dir.rglob("TEXT.DAT"):
            try:
                if p.read_bytes()[:12] in _TEXT_MAGICS:
                    return True
            except OSError:
                continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        pacs = sorted(
            ctx.find_by_ext(".pac"),
            key=lambda p: (1 if "patch" in p.name.lower() else 0, p.name.lower()),
        )
        extracted_total = 0
        for pac in pacs:
            if _looks_like_softpal_pac(pac):
                extracted_total += _unpack_softpal_pac(pac, work_dir)

        for dat in ctx.find_by_name("TEXT.DAT"):
            if ctx.peek_magic(dat, 12) in _TEXT_MAGICS:
                shutil.copy2(dat, work_dir / dat.name)
                extracted_total += 1

        if extracted_total == 0:
            raise ExtractionError(f"No Softpal TEXT.DAT found in {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        text_dats = sorted(
            p
            for p in script_dir.rglob("*")
            if p.is_file() and p.read_bytes()[:12] in _TEXT_MAGICS
        )
        if not text_dats:
            return ParseResult(warnings=[f"No Softpal TEXT.DAT files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for dat_path in text_dats:
            rel = dat_path.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            data = dat_path.read_bytes()
            if len(data) < 16:
                continue
            count = struct.unpack_from("<I", data, 12)[0]
            pos = 16
            entries: list[str] = []
            for _ in range(count):
                if pos + 4 > len(data):
                    break
                pos += 4
                end = data.find(b"\x00", pos)
                if end == -1:
                    end = len(data)
                raw_s = data[pos:end].decode("cp932", errors="replace")
                pos = end + 1
                cleaned = _clean_softpal_text(raw_s)
                if not cleaned or not has_japanese(cleaned):
                    continue
                if _is_system_entry(cleaned):
                    skipped.append(
                        SkippedUnit(source_file=rel, text=cleaned, reason="softpal_system")
                    )
                    continue
                entries.append(cleaned)

            i = 0
            while i < len(entries):
                cur = entries[i]
                if (
                    _is_speaker_name(cur)
                    and i + 1 < len(entries)
                    and entries[i + 1].startswith(("「", "『", "（"))
                ):
                    units.append(
                        ScriptUnit(
                            source_file=rel, kind="speaker", text=cur, speaker=cur, is_extra=extra
                        )
                    )
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue",
                            text=entries[i + 1],
                            speaker=cur,
                            is_extra=extra,
                        )
                    )
                    i += 2
                    continue

                kind = "dialogue" if cur.startswith(("「", "『")) else "narration"
                units.append(
                    ScriptUnit(source_file=rel, kind=kind, text=cur, is_extra=extra)  # type: ignore[arg-type]
                )
                i += 1

        return ParseResult(units=units, skipped=skipped)

"""Majiro Script Engine plugin (MajiroArcV2/V3 unpacker + MajiroObj .mjo parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import struct

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_ARC_V2_MAGIC = b"MajiroArcV2.000\x00"
_ARC_V3_MAGIC = b"MajiroArcV3.000\x00"
_MJO_PLAIN_MAGIC = b"MajiroObjV1.000\x00"
_MJO_XOR_MAGIC = b"MajiroObjX1.000\x00"
_SPEAKER_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_INLINE_SPEAKER_QUOTE_RE = re.compile(
    r"^([^\s「」『』（）()【】]{1,12})([「『（].*)$", re.DOTALL
)
_MAJIRO_NON_SPEAKER_CHARS = set("_/\\=;:、。「」『』\n\r\t")
_MAJIRO_NON_SPEAKER_START = ("「", "『", "（", "(", "[", "@", "#", "/", "\\")
_MAJIRO_SENTENCE_END = ("。", "！", "？", "…", "」", "』", "）", ")")


def _is_plausible_majiro_speaker(s: str) -> bool:
    if not s or len(s) > 20:
        return False
    if s.startswith(_MAJIRO_NON_SPEAKER_START):
        return False
    if any(ch in _MAJIRO_NON_SPEAKER_CHARS for ch in s):
        return False
    if s.endswith(_MAJIRO_SENTENCE_END) and not all(ch in ("？", "?") for ch in s):
        return False
    return True


def _build_crc32_xor_key() -> bytes:
    table: list[bytes] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if (c & 1) else (c >> 1)
        table.append(struct.pack("<I", c))
    return b"".join(table)


_MAJIRO_XOR_KEY = _build_crc32_xor_key()


def _unpack_majiro_arc(arc_path: Path, dest_dir: Path) -> int:
    file_size = arc_path.stat().st_size
    if file_size < 28:
        raise ExtractionError(f"Truncated Majiro archive: {arc_path.name}")

    with arc_path.open("rb") as fh:
        hdr = fh.read(28)
        magic = hdr[:16]
        if magic == _ARC_V3_MAGIC:
            entry_fmt = "<QII"
            entry_size = 16
        elif magic == _ARC_V2_MAGIC:
            entry_fmt = "<III"
            entry_size = 12
        else:
            raise ExtractionError(f"Unsupported Majiro archive header in {arc_path.name}")

        count, names_off, data_off = struct.unpack_from("<III", hdr, 16)
        if count > 200_000 or data_off > file_size or names_off > data_off:
            raise ExtractionError(f"Corrupt Majiro archive table in {arc_path.name}")

        table_bytes = fh.read(count * entry_size)
        fh.seek(names_off)
        names_bytes = fh.read(data_off - names_off)
        raw_names = [n for n in names_bytes.split(b"\x00") if n]

        extracted = 0
        for i in range(min(count, len(raw_names))):
            name = decode_bytes(raw_names[i]).replace("\\", "/").lstrip("/")
            if not name.lower().endswith(".mjo"):
                continue
            _h, off, sz = struct.unpack_from(entry_fmt, table_bytes, i * entry_size)
            if off + sz > file_size:
                continue
            fh.seek(off)
            payload = fh.read(sz)
            safe_parts = [p for p in name.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue
            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1
        return extracted


def _parse_mjo_bytes(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
) -> None:
    if len(data) < 32:
        return
    magic = data[:16]
    if magic not in (_MJO_PLAIN_MAGIC, _MJO_XOR_MAGIC):
        return

    extra = is_extra_script(rel)
    _main_off, _line_cnt, ent_cnt = struct.unpack_from("<III", data, 16)
    pos = 28 + ent_cnt * 8
    if pos + 4 > len(data):
        return
    bc_size = struct.unpack_from("<I", data, pos)[0]
    bc_raw = data[pos + 4 : pos + 4 + bc_size]

    if magic == _MJO_XOR_MAGIC:
        arr = bytearray(bc_raw)
        key = _MAJIRO_XOR_KEY
        for i in range(len(arr)):
            arr[i] ^= key[i & 1023]
        bc = bytes(arr)
    else:
        bc = bc_raw

    text_buf: list[str] = []
    candidate_speaker: str | None = None
    last_unused_jp: str | None = None
    active_quote: str | None = None
    active_quote_speaker: str | None = None
    active_quote_lines: int = 0

    def _emit_speaker(spk: str) -> None:
        if spk:
            units.append(
                ScriptUnit(
                    source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
                )
            )

    def _flush_text() -> None:
        nonlocal candidate_speaker, last_unused_jp
        nonlocal active_quote, active_quote_speaker, active_quote_lines
        joined = "".join(text_buf).replace("\\n", "\n").strip()
        text_buf.clear()
        if not joined or not has_japanese(joined):
            return

        m_spk = _SPEAKER_RE.match(joined)
        if m_spk:
            spk = m_spk.group(1).strip()
            rest = m_spk.group(2).strip()
            _emit_speaker(spk)
            if rest and has_japanese(rest):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="dialogue",
                        text=rest,
                        speaker=spk or None,
                        is_extra=extra,
                    )
                )
                if rest.startswith("「") and "」" not in rest:
                    active_quote = "」"
                    active_quote_speaker = spk or None
                    active_quote_lines = 1
                else:
                    active_quote = None
                    active_quote_speaker = None
                    active_quote_lines = 0
            else:
                active_quote = None
                active_quote_speaker = None
                active_quote_lines = 0
            candidate_speaker = None
            last_unused_jp = None
            return

        m_inline = _INLINE_SPEAKER_QUOTE_RE.match(joined)
        if m_inline:
            spk = m_inline.group(1).strip()
            rest = m_inline.group(2).strip()
            if _is_plausible_majiro_speaker(spk) and classify_text_kind(rest) == "dialogue":
                _emit_speaker(spk)
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="dialogue",
                        text=rest,
                        speaker=spk,
                        is_extra=extra,
                    )
                )
                candidate_speaker = None
                last_unused_jp = None
                if rest.startswith("「") and "」" not in rest:
                    active_quote = "」"
                    active_quote_speaker = spk
                    active_quote_lines = 1
                else:
                    active_quote = None
                    active_quote_speaker = None
                    active_quote_lines = 0
                return

        if active_quote is not None:
            if candidate_speaker or active_quote_lines >= 6:
                active_quote = None
                active_quote_speaker = None
                active_quote_lines = 0
            else:
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="dialogue",
                        text=joined,
                        speaker=active_quote_speaker,
                        is_extra=extra,
                    )
                )
                active_quote_lines += 1
                if active_quote in joined:
                    active_quote = None
                    active_quote_speaker = None
                    active_quote_lines = 0
                return

        spk = candidate_speaker
        if spk:
            _emit_speaker(spk)
            candidate_speaker = None
            last_unused_jp = None

        units.append(
            ScriptUnit(
                source_file=rel,
                kind=classify_text_kind(joined, speaker=spk),
                text=joined,
                speaker=spk,
                is_extra=extra,
            )
        )
        if joined.startswith("「") and "」" not in joined:
            active_quote = "」"
            active_quote_speaker = spk
            active_quote_lines = 1

    i = 0
    n = len(bc)
    while i + 2 <= n:
        op = struct.unpack_from("<H", bc, i)[0]
        i += 2

        if op == 0x0840:  # text string
            if i + 2 > n:
                break
            slen = struct.unpack_from("<H", bc, i)[0]
            i += 2
            raw_s = bc[i : i + slen].split(b"\x00", 1)[0]
            i += slen
            text_buf.append(raw_s.decode("cp932", errors="replace"))
        elif op == 0x0841:  # proc / flush line
            _flush_text()
        elif op == 0x0842:  # ctrl
            if i + 2 > n:
                break
            slen = struct.unpack_from("<H", bc, i)[0]
            i += 2 + slen
            _flush_text()
        elif op == 0x0801:  # ldstr
            if i + 2 > n:
                break
            slen = struct.unpack_from("<H", bc, i)[0]
            i += 2
            raw_s = bc[i : i + slen].split(b"\x00", 1)[0]
            i += slen
            s = raw_s.decode("cp932", errors="replace").strip()
            if s and has_japanese(s):
                if last_unused_jp:
                    skipped.append(
                        SkippedUnit(source_file=rel, text=last_unused_jp, reason="majiro_ldstr")
                    )
                if _is_plausible_majiro_speaker(s):
                    candidate_speaker = s
                    last_unused_jp = None
                else:
                    candidate_speaker = None
                    last_unused_jp = s
        elif op in (0x0800, 0x0803, 0x082C, 0x082D, 0x082E, 0x082F, 0x0830, 0x0831, 0x0832, 0x0833, 0x0837, 0x0838, 0x0839, 0x083B):
            i += 4
        elif op in (0x080F, 0x0810):  # syscall / call (4B hash + 4B flags + 2B argc)
            i += 10
        elif op in (0x0802, 0x0834, 0x0835):  # var / hash+var
            i += 6
        elif op in (0x0829, 0x0836, 0x083A):  # 2B operand (line/bsf)
            i += 2
        elif op == 0x0850:  # switch
            if i + 2 > n:
                break
            cnt_sw = struct.unpack_from("<H", bc, i)[0]
            i += 2 + cnt_sw * 4

    _flush_text()
    if last_unused_jp:
        skipped.append(
            SkippedUnit(source_file=rel, text=last_unused_jp, reason="majiro_ldstr")
        )


class MajiroPlugin(EnginePlugin):
    engine_id = "majiro"
    display_name = "Majiro Script Engine"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        for arc in ctx.find_by_ext(".arc"):
            magic = ctx.peek_magic(arc, 16)
            if magic in (_ARC_V2_MAGIC, _ARC_V3_MAGIC):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.96,
                    reason=f"Found Majiro archive ({arc.name})",
                )
        for mss in ctx.find_by_ext(".mss"):
            if ctx.peek_magic(mss, 10).startswith(b"MajiroSysV"):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.92,
                    reason=f"Found Majiro system file ({mss.name})",
                )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for mjo in sorted(script_dir.rglob("*.mjo"))[:15]:
            try:
                if mjo.read_bytes()[:16] in (_MJO_PLAIN_MAGIC, _MJO_XOR_MAGIC):
                    return True
            except OSError:
                continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        extracted_total = 0
        for arc in sorted(ctx.find_by_ext(".arc")):
            magic = ctx.peek_magic(arc, 16)
            if magic in (_ARC_V2_MAGIC, _ARC_V3_MAGIC):
                rel_parent = arc.relative_to(ctx.root).parent
                sub_dest = work_dir / rel_parent
                extracted_total += _unpack_majiro_arc(arc, sub_dest)

        for mjo in ctx.find_by_ext(".mjo"):
            dst = work_dir / mjo.relative_to(ctx.root)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(mjo, dst)
            extracted_total += 1

        if extracted_total == 0:
            raise ExtractionError(f"No Majiro .mjo scripts extracted from {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        mjos = sorted(script_dir.rglob("*.mjo"))
        if not mjos:
            return ParseResult(warnings=[f"No .mjo files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        for mjo in mjos:
            rel = mjo.relative_to(script_dir).as_posix()
            _parse_mjo_bytes(mjo.read_bytes(), rel, units, skipped)
        return ParseResult(units=units, skipped=skipped)

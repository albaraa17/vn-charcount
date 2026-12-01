"""WillPlus / AdvHD plugin (Rio.arc v2 unpacker + ROR-2 / WS2 bytecode parser)."""

from __future__ import annotations

from pathlib import Path
import re
import struct

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_ADVHD_CTRL_RE = re.compile(r"%[A-Za-z]+")


def _ror2_bytes(data: bytes) -> bytes:
    """Undo AdvHD's standard 2-bit right rotation on .ws2 scripts."""
    return bytes(((b >> 2) | ((b << 6) & 0xFF)) for b in data)


def _looks_like_advhd_arc(arc_path: Path) -> bool:
    try:
        with arc_path.open("rb") as fh:
            head = fh.read(20)
        if len(head) < 20:
            return False
        type_count = struct.unpack_from("<I", head, 0)[0]
        if not (1 <= type_count <= 64):
            return False
        ext_raw = head[4:12].decode("utf-16-le", errors="strict").rstrip("\x00")
        return bool(ext_raw) and ext_raw.isascii() and ext_raw.isalnum()
    except (OSError, UnicodeDecodeError, struct.error):
        return False


def _unpack_advhd_arc(arc_path: Path, dest_dir: Path) -> int:
    data = arc_path.read_bytes()
    if len(data) < 20:
        raise ExtractionError(f"Truncated AdvHD archive: {arc_path.name}")

    try:
        type_count = struct.unpack_from("<I", data, 0)[0]
        if not (1 <= type_count <= 64) or 4 + type_count * 16 > len(data):
            raise ExtractionError(f"Invalid AdvHD header in {arc_path.name}")

        dirs: list[tuple[str, int, int]] = []
        pos = 4
        for _ in range(type_count):
            ext = data[pos : pos + 8].decode("utf-16-le", errors="replace").rstrip("\x00").lower()
            file_count, index_offset = struct.unpack_from("<II", data, pos + 8)
            dirs.append((ext, file_count, index_offset))
            pos += 16

        entries: list[tuple[str, int, int]] = []
        max_cursor = pos
        for ext, file_count, index_offset in dirs:
            cur = index_offset
            for _ in range(file_count):
                size, offset = struct.unpack_from("<II", data, cur)
                cur += 8
                name_end = cur
                while name_end + 1 < len(data):
                    if data[name_end] == 0 and data[name_end + 1] == 0:
                        break
                    name_end += 2
                name = data[cur:name_end].decode("utf-16-le", errors="replace")
                cur = name_end + 2
                full_name = f"{name}.{ext}" if ext and not name.lower().endswith(f".{ext}") else name
                entries.append((full_name, size, offset))
            if cur > max_cursor:
                max_cursor = cur

        data_base = max_cursor
        extracted = 0
        for name, size, offset in entries:
            if not name.lower().endswith((".ws2", ".wsc")):
                continue
            abs_off = data_base + offset
            if abs_off + size > len(data):
                # Fallback if archive stores absolute offsets directly.
                if offset >= data_base and offset + size <= len(data):
                    abs_off = offset
                else:
                    continue
            out_path = dest_dir / Path(name.replace("\\", "/")).name
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(data[abs_off : abs_off + size])
            extracted += 1
        return extracted
    except (struct.error, UnicodeDecodeError) as exc:
        raise ExtractionError(f"Failed unpacking AdvHD archive {arc_path.name}: {exc}") from exc


def _clean_ws2_text(raw: str) -> str:
    cleaned = _ADVHD_CTRL_RE.sub("", raw)
    return cleaned.replace("\\n", "\n").strip()


def _decode_ws2_payload(raw_bytes: bytes) -> bytes:
    """Choose raw vs ROR-2 decoded bytes based on %K/%P/opcode CP932 signatures."""
    ror = _ror2_bytes(raw_bytes)

    def _score(buf: bytes) -> int:
        s = 0
        for marker in (b"%K", b"%P", b"%LC", b"%N"):
            s += buf.count(marker) * 5
        s += buf.count(b"\x14")
        s += buf.count(b"\x15")
        return s

    return ror if _score(ror) > _score(raw_bytes) else raw_bytes


def _read_cstr_cp932(buf: bytes, pos: int) -> tuple[str, int]:
    end = buf.find(b"\x00", pos)
    if end == -1:
        end = len(buf)
    text = buf[pos:end].decode("cp932", errors="replace")
    return text, min(end + 1, len(buf))


def _parse_ws2_bytes(
    raw_bytes: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
) -> None:
    buf = _decode_ws2_payload(raw_bytes)
    extra = is_extra_script(rel)
    n = len(buf)
    pos = 0
    current_speaker: str | None = None

    while pos < n:
        op = buf[pos]
        if op == 0x15 and pos + 2 < n:
            spk_raw, nxt = _read_cstr_cp932(buf, pos + 1)
            spk = _clean_ws2_text(spk_raw)
            if spk and has_japanese(spk):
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
                pos = nxt
                continue
        elif op == 0x14 and pos + 6 < n:
            # 0x14 + uint32 line_id + [optional chara_tag\0] + text\0
            cur = pos + 5
            s1, nxt1 = _read_cstr_cp932(buf, cur)
            # Often s1 is empty or an ASCII chara tag before the dialogue string.
            if (not s1 or (s1.isascii() and len(s1) <= 32)) and nxt1 < n:
                s2, nxt2 = _read_cstr_cp932(buf, nxt1)
                if s2 and has_japanese(s2):
                    dlg = _clean_ws2_text(s2)
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=classify_text_kind(dlg, speaker=current_speaker),
                            text=dlg,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )
                    current_speaker = None
                    pos = nxt2
                    continue
            if s1 and has_japanese(s1):
                dlg = _clean_ws2_text(s1)
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(dlg, speaker=current_speaker),
                        text=dlg,
                        speaker=current_speaker,
                        is_extra=extra,
                    )
                )
                current_speaker = None
                pos = nxt1
                continue
        elif op == 0x0F and pos + 3 < n:
            # Choice block: 0x0F + count (1 byte) + repeated (id_or_flags + text\0 + ...)
            count = buf[pos + 1]
            if 1 <= count <= 16:
                cur = pos + 2
                parsed_choices = 0
                for _ in range(count):
                    # Skip optional 2-byte index if present
                    if cur + 2 < n and buf[cur] < 0x20 and buf[cur + 1] == 0:
                        cur += 2
                    c_raw, cur_nxt = _read_cstr_cp932(buf, cur)
                    c_txt = _clean_ws2_text(c_raw)
                    if c_txt and has_japanese(c_txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=c_txt, is_extra=extra
                            )
                        )
                        parsed_choices += 1
                    cur = cur_nxt
                    # Skip trailing 0x00 / jump params up to next plausible string or small gap
                    while cur < n and buf[cur] == 0:
                        cur += 1
                if parsed_choices > 0:
                    current_speaker = None
                    pos = cur
                    continue
        pos += 1


class WillPlusPlugin(EnginePlugin):
    engine_id = "willplus"
    display_name = "WillPlus / AdvHD"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        if ctx.has_name("AdvHD.exe"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.97,
                reason="Found AdvHD.exe",
            )

        for arc in ctx.find_by_ext(".arc"):
            if arc.name.lower() == "rio.arc" or _looks_like_advhd_arc(arc):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found AdvHD archive ({arc.name})",
                )

        if ctx.find_pe_markers([b"AdvHD", b"WillPlus"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason="Found AdvHD/WillPlus executable marker",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.rglob("*.ws2")) or any(script_dir.rglob("*.wsc"))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        extracted_total = 0
        for arc in sorted(ctx.find_by_ext(".arc")):
            if _looks_like_advhd_arc(arc):
                extracted_total += _unpack_advhd_arc(arc, work_dir)

        if extracted_total == 0:
            if self.can_parse_extracted(game_dir):
                return game_dir
            raise ExtractionError(
                f"No .ws2/.wsc scripts extracted from {game_dir}. "
                "Unpack Rio.arc with GARbro and pass --from-extracted."
            )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        files = sorted(
            list(script_dir.rglob("*.ws2")) + list(script_dir.rglob("*.wsc"))
        )
        if not files:
            return ParseResult(warnings=[f"No .ws2/.wsc files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        for p in files:
            rel = p.relative_to(script_dir).as_posix()
            _parse_ws2_bytes(p.read_bytes(), rel, units, skipped)
        return ParseResult(units=units, skipped=skipped)

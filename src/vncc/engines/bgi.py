"""BGI / Ethornell plugin (.arc PackFile/BURIKO ARC20 unpacker + bytecode parser)."""

from __future__ import annotations

from pathlib import Path
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_ARC_V1_MAGIC = b"PackFile    "
_ARC_V2_MAGIC = b"BURIKO ARC20"
_SCRIPT_MAGIC = b"BurikoCompiledScriptVer1.00"
_SKIP_EXTS = (".ogg", ".wav", ".png", ".jpg", ".jpeg", ".bmp", ".webp", ".ttf", ".otf")

_OP_PUSH_STR = 0x00000003
_OP_MSG_SHOW = 0x00000140
_OP_CHOICE = 0x00000142


def _read_c_string(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("cp932", errors="replace")


def _unpack_bgi_arc(arc_path: Path, dest_dir: Path) -> int:
    data = arc_path.read_bytes()
    if len(data) < 16:
        raise ExtractionError(f"Truncated BGI archive: {arc_path.name}")

    magic = data[:12]
    if magic == _ARC_V1_MAGIC:
        entry_size = 32
        name_len = 16
    elif magic == _ARC_V2_MAGIC:
        entry_size = 128
        name_len = 96
    else:
        raise ExtractionError(
            f"Unsupported BGI archive header {magic!r} in {arc_path.name}; "
            "unpack manually with GARbro and pass --from-extracted."
        )

    try:
        count = struct.unpack_from("<I", data, 12)[0]
        table_end = 16 + count * entry_size
        if table_end > len(data):
            raise ExtractionError(f"Corrupt BGI entry table in {arc_path.name}")

        extracted = 0
        for i in range(count):
            pos = 16 + i * entry_size
            raw_name = data[pos : pos + name_len].split(b"\x00", 1)[0]
            name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
            if not name or name.lower().endswith(_SKIP_EXTS):
                continue
            rel_offset, size = struct.unpack_from("<II", data, pos + name_len)
            abs_offset = table_end + rel_offset
            if abs_offset + size > len(data):
                continue
            payload = data[abs_offset : abs_offset + size]
            if not payload.startswith(_SCRIPT_MAGIC):
                continue
            safe_parts = [p for p in name.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue
            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1
        return extracted
    except struct.error as exc:
        raise ExtractionError(f"Failed parsing BGI archive {arc_path.name}: {exc}") from exc


def _parse_bgi_script(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
    warnings: list[str],
) -> None:
    if not data.startswith(_SCRIPT_MAGIC) or len(data) < 32:
        return

    extra = is_extra_script(rel)
    header_extra = struct.unpack_from("<I", data, 28)[0]
    code_start = 28 + header_extra if header_extra >= 4 and 28 + header_extra < len(data) else 32

    # First locate string pool boundary from valid push_str targets.
    string_pool_start = len(data)
    pos = code_start
    while pos + 4 <= string_pool_start:
        op = struct.unpack_from("<I", data, pos)[0]
        if op == _OP_PUSH_STR and pos + 8 <= len(data):
            rel_off = struct.unpack_from("<I", data, pos + 4)[0]
            target = code_start + rel_off
            if pos + 8 <= target < len(data) and target < string_pool_start:
                string_pool_start = target
            pos += 8
            continue
        pos += 4

    # Walk instructions using discovered string_pool_start.
    pushed_strings: list[str] = []
    found_display_op = False
    pos = code_start
    while pos + 4 <= string_pool_start:
        op = struct.unpack_from("<I", data, pos)[0]
        if op == _OP_PUSH_STR and pos + 8 <= string_pool_start:
            rel_off = struct.unpack_from("<I", data, pos + 4)[0]
            target = code_start + rel_off
            if code_start <= target < len(data):
                s = _read_c_string(data, target)
                pushed_strings.append(s)
            pos += 8
            continue

        if op == _OP_MSG_SHOW:
            found_display_op = True
            jp_strs = [s for s in pushed_strings if s and has_japanese(s)]
            if len(jp_strs) >= 2:
                spk = jp_strs[-2].strip()
                txt = jp_strs[-1].strip()
                units.append(
                    ScriptUnit(
                        source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
                    )
                )
                units.append(
                    ScriptUnit(
                        source_file=rel, kind="dialogue", text=txt, speaker=spk, is_extra=extra
                    )
                )
            elif len(jp_strs) == 1:
                units.append(
                    ScriptUnit(
                        source_file=rel, kind="narration", text=jp_strs[0].strip(), is_extra=extra
                    )
                )
            pushed_strings.clear()
        elif op == _OP_CHOICE:
            found_display_op = True
            for s in pushed_strings:
                if s and has_japanese(s):
                    units.append(
                        ScriptUnit(source_file=rel, kind="choice", text=s.strip(), is_extra=extra)
                    )
            pushed_strings.clear()
        elif len(pushed_strings) > 8:
            # Flush old unconsumed string arguments cleanly.
            for old in pushed_strings[:-4]:
                if old and has_japanese(old):
                    skipped.append(
                        SkippedUnit(source_file=rel, text=old, reason="bgi_non_dialogue")
                    )
            pushed_strings = pushed_strings[-4:]

        pos += 4

    for leftover in pushed_strings:
        if leftover and has_japanese(leftover):
            skipped.append(
                SkippedUnit(source_file=rel, text=leftover, reason="bgi_non_dialogue")
            )

    # Fallback if an unusual BGI version doesn't use 0x140/0x142 opcodes.
    if not found_display_op and string_pool_start < len(data):
        warnings.append(
            f"{rel}: no standard BGI display opcodes found; falling back to string pool scan."
        )
        raw_pool = data[string_pool_start:]
        for chunk in raw_pool.split(b"\x00"):
            if not chunk:
                continue
            s = chunk.decode("cp932", errors="replace").strip()
            if s and has_japanese(s):
                units.append(
                    ScriptUnit(source_file=rel, kind="narration", text=s, is_extra=extra)
                )


class BgiPlugin(EnginePlugin):
    engine_id = "bgi"
    display_name = "BGI / Ethornell"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        if ctx.has_name("BGI.exe") or ctx.has_name("BHVC.exe"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.96,
                reason="Found BGI.exe / BHVC.exe",
            )

        for arc in ctx.find_by_ext(".arc"):
            magic = ctx.peek_magic(arc, 12)
            if magic in (_ARC_V1_MAGIC, _ARC_V2_MAGIC):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found BGI archive ({arc.name}, {magic.decode('ascii', errors='ignore').strip()})",
                )

        if ctx.find_pe_markers([b"Ethornell", b"BurikoGeneralInterpreter", b"BURIKO"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.88,
                reason="Found Ethornell/BURIKO executable marker",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*"))[:40]:
            if p.is_file() and p.suffix.lower() not in _SKIP_EXTS:
                try:
                    with p.open("rb") as fh:
                        if fh.read(len(_SCRIPT_MAGIC)) == _SCRIPT_MAGIC:
                            return True
                except OSError:
                    continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        arcs = ctx.find_by_ext(".arc")
        extracted_total = 0
        for arc in sorted(arcs):
            magic = ctx.peek_magic(arc, 12)
            if magic in (_ARC_V1_MAGIC, _ARC_V2_MAGIC):
                extracted_total += _unpack_bgi_arc(arc, work_dir)

        if extracted_total == 0:
            if self.can_parse_extracted(game_dir):
                return game_dir
            raise ExtractionError(
                f"No BGI compiled scripts extracted from {game_dir}. "
                "If scripts are packed in an unsupported archive variant, extract with GARbro and pass --from-extracted."
            )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        script_files = []
        for p in sorted(script_dir.rglob("*")):
            if not p.is_file() or p.suffix.lower() in _SKIP_EXTS:
                continue
            try:
                with p.open("rb") as fh:
                    if fh.read(len(_SCRIPT_MAGIC)) == _SCRIPT_MAGIC:
                        script_files.append(p)
            except OSError:
                continue

        if not script_files:
            return ParseResult(warnings=[f"No BurikoCompiledScriptVer1.00 files found in {script_dir}"])

        for p in script_files:
            rel = p.relative_to(script_dir).as_posix()
            _parse_bgi_script(p.read_bytes(), rel, units, skipped, warnings)

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

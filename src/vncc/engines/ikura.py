"""IKURA GDL / D.O. plugin (.isf bytecode, SM2MPX10 packer, and SECRETFILTER100a decryption)."""

from __future__ import annotations

from pathlib import Path
import re
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_MPX_MAGIC = b"SM2MPX10"
_SECRETFILTER_TRAILER = b"SECRETFILTER100a"
_KEY_TABLE_RE = re.compile(rb"[0-9A-Z]{2048}")
_ALNUM36_SET = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ROR2_TABLE = bytes(((b >> 2) | ((b << 6) & 0xFF)) for b in range(256))
_SKIP_DETECT_EXTS = frozenset(
    {
        ".mpg",
        ".mpeg",
        ".mp4",
        ".avi",
        ".wmv",
        ".mkv",
        ".png",
        ".jpg",
        ".jpeg",
        ".bmp",
        ".gif",
        ".webp",
        ".ggd",
        ".ogg",
        ".wav",
        ".mp3",
        ".wma",
        ".exe",
        ".dll",
        ".txt",
        ".ini",
        ".hlp",
        ".cnt",
        ".sav",
        ".suf",
        ".reg",
        ".bin",
        ".log",
    }
)
_SYSTEM_ISF_STEMS = frozenset(
    {
        "bgmload",
        "bgmmode",
        "cglib",
        "cgmode",
        "init",
        "load",
        "seload",
        "sexmode",
        "staff",
        "start",
        "tcg",
        "title",
    }
)


def _archive_sort_key(path: Path) -> tuple[int, str]:
    low_name = path.name.lower()
    if low_name == "isf":
        return (0, low_name)
    if path.suffix.lower() in ("", ".mpx", ".isf", ".pak", ".dat", ".arc"):
        return (1, low_name)
    return (2, low_name)


def extract_secretfilter_key_from_exe(exe_path: Path) -> tuple[bytes, bytes] | None:
    """Locate the 2048-byte SECRETFILTER100a key table and 36-char permutation in a game EXE."""
    try:
        blob = exe_path.read_bytes()
    except OSError:
        return None

    for match in _KEY_TABLE_RE.finditer(blob):
        tail = blob[match.end() : match.end() + 48]
        # Skip NUL alignment padding between the 2048-byte table and 36-char permutation alphabet.
        idx = 0
        while idx < len(tail) and tail[idx] == 0:
            idx += 1
        if idx + 36 > len(tail):
            continue
        alpha36 = tail[idx : idx + 36]
        if frozenset(alpha36) == _ALNUM36_SET:
            return (match.group(), alpha36)
    return None


def _parse_hex_ascii(bs: bytes) -> int:
    val = 0
    for c in bs:
        if 48 <= c <= 57:
            val = (val << 4) + (c - 48)
        elif 65 <= c <= 90:
            val = (val << 4) + (c - 55)
        elif 97 <= c <= 122:
            val = (val << 4) + (c - 87)
    return val


def decrypt_secretfilter100a(raw: bytes, tbl: bytes, alpha36: bytes) -> bytes:
    """Decrypt a ``SECRETFILTER100a`` IKURA payload using ``(tbl, alpha36)`` from the EXE."""
    if not raw.endswith(_SECRETFILTER_TRAILER):
        return raw
    if len(tbl) < 0x520 or len(alpha36) != 36:
        raise ExtractionError("Invalid SECRETFILTER100a key table or alphabet.")

    inv36 = [0] * 256
    for i, b in enumerate(alpha36):
        inv36[b] = i
        if 65 <= b <= 90:
            inv36[b + 32] = i

    len_bytes = bytes(
        alpha36[(inv36[tbl[0x500 + i]] - inv36[tbl[0x100 + i]]) % 36] for i in range(2)
    )
    seed_len = _parse_hex_ascii(len_bytes)
    if not (1 <= seed_len <= 16):
        raise ExtractionError(f"Invalid SECRETFILTER100a seed length: {seed_len}")

    seed = [
        alpha36[(inv36[tbl[0x510 + i]] - inv36[tbl[0x110 + i]]) % 36] for i in range(seed_len)
    ]
    kb = bytearray(alpha36[(inv36[seed[i]] + inv36[tbl[i]]) % 36] for i in range(seed_len))

    body = bytearray(raw[: -len(_SECRETFILTER_TRAILER)])
    blk = 0
    pos = 0
    for idx in range(len(body)):
        body[idx] ^= kb[pos]
        pos += 1
        if pos >= seed_len:
            pos = 0
            blk += 1
            off = (blk & 0x3F) * 16
            for i in range(seed_len):
                kb[i] = alpha36[(inv36[kb[i]] + inv36[tbl[off + i]]) % 36]
    return bytes(body)


def unpack_sm2mpx10_isf(
    arc_path: Path,
    dest_dir: Path,
    *,
    key_info: tuple[bytes, bytes] | None = None,
) -> int:
    """Extract ``.isf`` script entries from an ``SM2MPX10`` archive into ``dest_dir``."""
    file_size = arc_path.stat().st_size
    if file_size < 32:
        return 0

    with arc_path.open("rb") as fh:
        hdr = fh.read(32)
        if not hdr.startswith(_MPX_MAGIC):
            return 0
        count = struct.unpack_from("<I", hdr, 8)[0]
        if count == 0 or 32 + count * 20 > file_size:
            return 0

        table = fh.read(count * 20)
        if len(table) < count * 20:
            return 0

        extracted = 0
        for i in range(count):
            pos = i * 20
            raw_name = table[pos : pos + 12].split(b"\x00", 1)[0]
            name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
            if not name or not name.lower().endswith(".isf"):
                continue

            rel_off, size = struct.unpack_from("<II", table, pos + 12)
            if size == 0 or rel_off + size > file_size:
                continue

            safe_parts = [part for part in name.split("/") if part and part not in (".", "..")]
            if not safe_parts:
                continue

            fh.seek(rel_off)
            payload = fh.read(size)
            if key_info is not None and payload.endswith(_SECRETFILTER_TRAILER):
                payload = decrypt_secretfilter100a(payload, key_info[0], key_info[1])

            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1

    return extracted


def _decode_isf_code(data: bytes) -> bytes:
    hdr_off, ver = struct.unpack_from("<II", data, 0)
    code_raw = data[hdr_off:] if 8 <= hdr_off < len(data) else data
    rotated = code_raw.translate(_ROR2_TABLE)
    if ver == 0x9795:
        return rotated
    # Fallback heuristic for decrypted ISF versions with varying header tags.
    rot_hits = rotated.count(b"\x03\xff") + rotated.count(b"\x06\xff")
    raw_hits = code_raw.count(b"\x03\xff") + code_raw.count(b"\x06\xff")
    return rotated if rot_hits > raw_hits else code_raw


def parse_isf_bytes(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
    warnings: list[str],
) -> bool:
    """Parse one IKURA ``.isf`` bytecode file into dialogue, narration, and choice units."""
    del skipped  # Reserved for future non-story filtering parity across plugins.
    if data.endswith(_SECRETFILTER_TRAILER):
        warnings.append(
            f"{rel}: encrypted with SECRETFILTER100a; provide the matching game .exe to extract key table."
        )
        return False
    if len(data) < 12:
        return False

    code = _decode_isf_code(data)
    extra = is_extra_script(rel) or (Path(rel).stem.lower() in _SYSTEM_ISF_STEMS)
    n = len(code)
    pos = 0

    while pos + 5 < n:
        op = code[pos]
        if op in (0x2B, 0xD6):
            b1 = code[pos + 1]
            if b1 & 0x80:
                if pos + 6 > n or code[pos + 3] != 0x00:
                    pos += 1
                    continue
                blen = ((b1 & 0x7F) << 8) | code[pos + 2]
                hdr_sz = 4
            else:
                if code[pos + 2] != 0x00:
                    pos += 1
                    continue
                blen = b1
                hdr_sz = 3

            if hdr_sz + 3 <= blen <= 4096 and pos + blen <= n and code[pos + blen - 1] == 0x00:
                inner = code[pos + hdr_sz : pos + blen - 1]
                if inner and (inner[0] <= 0x10 or inner[0] == 0xFF) and b"\xff" in inner:
                    seg_pos = 0
                    parts: list[str] = []
                    has_speaker = False
                    ok = True
                    while seg_pos < len(inner):
                        b = inner[seg_pos]
                        if b == 0xFF:
                            end = inner.find(b"\x00", seg_pos + 1)
                            if end == -1:
                                ok = False
                                break
                            parts.append(inner[seg_pos + 1 : end].decode("cp932", errors="replace"))
                            seg_pos = end + 1
                        elif b == 0x04:
                            has_speaker = True
                            seg_pos += 2
                        elif b == 0x0A:
                            seg_pos += 3
                        else:
                            seg_pos += 1

                    if ok and parts:
                        txt = "".join(parts)
                        if txt and has_japanese(txt):
                            kind = (
                                "dialogue"
                                if (has_speaker or txt.lstrip().startswith(("「", "『", "（")))
                                else "narration"
                            )
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind=kind,
                                    text=txt,
                                    is_extra=extra,
                                )
                            )
                        pos += blen
                        continue

        elif op == 0x15 and pos + 20 < n:
            blen = struct.unpack_from("<H", code, pos + 1)[0]
            idx_b = code[pos + 3]
            if 22 <= blen <= 256 and idx_b <= 32 and pos + blen <= n:
                x, y, w, h = struct.unpack_from("<IIII", code, pos + 4)
                if x <= 1024 and y <= 1024 and 16 <= w <= 1024 and 8 <= h <= 200:
                    raw_txt = code[pos + 20 : pos + blen]
                    if b"\x00" not in raw_txt:
                        try:
                            txt = raw_txt.decode("cp932")
                        except UnicodeDecodeError:
                            txt = ""
                        if txt and (
                            has_japanese(txt)
                            or any(0xFF10 <= ord(ch) <= 0xFF5A for ch in txt)
                        ):
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind="choice",
                                    text=txt,
                                    is_extra=extra,
                                )
                            )
                            pos += blen
                            continue

        pos += 1

    return True


def _find_game_key_info(ctx: ScanContext) -> tuple[bytes, bytes] | None:
    exes = [ctx.root / rel for rel in ctx.exe_files if rel.lower().endswith(".exe")]
    # Prefer top-level game executables before nested patch/utility binaries.
    exes.sort(key=lambda p: (0 if p.parent == ctx.root else 1, p.name.lower()))
    for exe in exes:
        key_info = extract_secretfilter_key_from_exe(exe)
        if key_info is not None:
            return key_info
    return None


class IkuraPlugin(EnginePlugin):
    engine_id = "ikura"
    display_name = "IKURA GDL (D.O. / SM2MPX10)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        top_candidates = sorted(
            (
                ctx.root / rel
                for rel in ctx.rel_files
                if "/" not in rel and Path(rel).suffix.lower() not in _SKIP_DETECT_EXTS
            ),
            key=_archive_sort_key,
        )
        for cand in top_candidates:
            if ctx.peek_magic(cand, len(_MPX_MAGIC)) == _MPX_MAGIC:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.97,
                    reason=f"Found IKURA SM2MPX10 archive ({cand.name})",
                )

        if ctx.find_by_ext(".isf"):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.88,
                reason="Found IKURA .isf script files",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.rglob("*.isf"))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        key_info = _find_game_key_info(ctx)

        top_candidates = sorted(
            (
                ctx.root / rel
                for rel in ctx.rel_files
                if "/" not in rel and Path(rel).suffix.lower() not in _SKIP_DETECT_EXTS
            ),
            key=_archive_sort_key,
        )
        extracted = 0
        for cand in top_candidates:
            if ctx.peek_magic(cand, len(_MPX_MAGIC)) == _MPX_MAGIC:
                extracted += unpack_sm2mpx10_isf(cand, work_dir, key_info=key_info)

        if extracted == 0:
            nested_mpx = sorted(
                (
                    ctx.root / rel
                    for rel in ctx.rel_files
                    if "/" in rel and Path(rel).suffix.lower() == ".mpx"
                ),
                key=_archive_sort_key,
            )
            for cand in nested_mpx:
                if ctx.peek_magic(cand, len(_MPX_MAGIC)) == _MPX_MAGIC:
                    extracted += unpack_sm2mpx10_isf(cand, work_dir, key_info=key_info)

        if extracted > 0:
            return work_dir

        loose_isfs = sorted(ctx.find_by_ext(".isf"))
        if loose_isfs:
            for isf in loose_isfs:
                raw = isf.read_bytes()
                if key_info is not None and raw.endswith(_SECRETFILTER_TRAILER):
                    raw = decrypt_secretfilter100a(raw, key_info[0], key_info[1])
                rel = isf.relative_to(ctx.root)
                out_path = work_dir / rel
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(raw)
            return work_dir

        raise ExtractionError(
            f"No .isf scripts extracted from SM2MPX10 archives in {game_dir}."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        isf_files = sorted(p for p in script_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".isf")
        if not isf_files:
            return ParseResult(warnings=[f"No .isf files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []
        parsed_any = False

        for isf in isf_files:
            rel = isf.relative_to(script_dir).as_posix()
            try:
                raw = isf.read_bytes()
            except OSError as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue
            if parse_isf_bytes(raw, rel, units, skipped, warnings):
                parsed_any = True

        if not parsed_any and warnings:
            raise ExtractionError(warnings[0])

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

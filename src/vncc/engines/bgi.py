"""BGI / Ethornell plugin (.arc PackFile/BURIKO ARC20 + DSC 1.00 + bytecode parser)."""

from __future__ import annotations

from pathlib import Path
import struct

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.parallel import parallel_map_ordered
from vncc.utils.scan import ScanContext

_ARC_V1_MAGIC = b"PackFile    "
_ARC_V2_MAGIC = b"BURIKO ARC20"
_DSC_MAGIC = b"DSC FORMAT 1.00\x00"
_SCRIPT_MAGIC = b"BurikoCompiledScriptVer1.00"
_SKIP_EXTS = (".ogg", ".wav", ".png", ".jpg", ".jpeg", ".bmp", ".webp", ".ttf", ".otf")
_NON_SCRIPT_MAGICS = (
    b"CompressedBG",
    b"BM",
    b"\x89PNG",
    b"OggS",
    b"RIFF",
    b"\xff\xd8\xff",
)

_OP_PUSH_STR = 0x00000003
_OP_MSG_SHOW = 0x00000140
_OP_CHOICE = 0x00000142
_BGI_NON_SPEAKER_CHARS = set("、。！…「」『』（）_/\\=\n\r\t")


def _is_plausible_bgi_speaker(s: str) -> bool:
    if not s or len(s) > 16:
        return False
    if any(ch in _BGI_NON_SPEAKER_CHARS for ch in s):
        return False
    if ("？" in s or "?" in s) and not all(ch in ("？", "?") for ch in s):
        return False
    return True


def _bgi_update_key(key: int) -> tuple[int, int]:
    v0 = (20021 * (key & 0xFFFF)) & 0xFFFFFFFF
    v1 = (20021 * ((key >> 16) & 0xFFFF) + 346 * (key & 0xFFFF) + (v0 >> 16)) & 0xFFFFFFFF
    new_key = ((((v1 & 0xFFFF) << 16) | (v0 & 0xFFFF)) + 1) & 0xFFFFFFFF
    return (new_key >> 16) & 0x7FFF, new_key


def _decompress_bgi_dsc(
    data: bytes,
    *,
    max_out: int | None = None,
    require_prefix: bytes | None = None,
) -> bytes:
    """Decompress a BGI `DSC FORMAT 1.00\\0` Huffman + LZ77 payload."""
    if len(data) < 544 or data[:16] != _DSC_MAGIC:
        raise ExtractionError("Invalid BGI DSC header")

    key, uncomp_size, dec_count, _resv = struct.unpack_from("<IIII", data, 16)
    if uncomp_size == 0:
        return b""
    if uncomp_size > 64 * 1024 * 1024:
        raise ExtractionError("BGI DSC uncompressed size out of bounds")
    target_limit = min(uncomp_size, max_out) if max_out is not None else uncomp_size

    syms_by_len: list[tuple[int, int]] = []
    for sym in range(512):
        val, key = _bgi_update_key(key)
        bit_len = (data[32 + sym] - (val & 0xFF)) & 0xFF
        if bit_len > 0:
            syms_by_len.append((bit_len, sym))

    if not syms_by_len:
        raise ExtractionError("Empty BGI DSC Huffman table")

    syms_by_len.sort()
    max_len = syms_by_len[-1][0]
    if max_len > 32:
        raise ExtractionError("Corrupt BGI DSC Huffman bit length")

    # Build flat canonical Huffman tree + 8-bit fast lookup table.
    left: list[int] = [-1]
    right: list[int] = [-1]
    leaf: list[int] = [-1]
    level: list[int] = [0]
    by_depth: dict[int, list[int]] = {}
    for bl, sym in syms_by_len:
        by_depth.setdefault(bl, []).append(sym)

    for depth in range(1, max_len + 1):
        slots: list[tuple[int, int]] = []
        for node_idx in level:
            slots.append((node_idx, 0))
            slots.append((node_idx, 1))
        leaves = by_depth.get(depth, ())
        if len(leaves) > len(slots):
            raise ExtractionError("Corrupt BGI DSC canonical Huffman tree")
        for idx, sym in enumerate(leaves):
            parent_idx, branch = slots[idx]
            child_idx = len(left)
            left.append(-1)
            right.append(-1)
            leaf.append(sym)
            if branch == 0:
                left[parent_idx] = child_idx
            else:
                right[parent_idx] = child_idx
        next_level: list[int] = []
        for parent_idx, branch in slots[len(leaves) :]:
            child_idx = len(left)
            left.append(-1)
            right.append(-1)
            leaf.append(-1)
            if branch == 0:
                left[parent_idx] = child_idx
            else:
                right[parent_idx] = child_idx
            next_level.append(child_idx)
        level = next_level
        if not level:
            break

    # Encode 8-bit LUT: >=0 is symbol, <=-2 means internal node -(val+2) after 8 bits, -1 is invalid.
    fast_val = [-1] * 256
    fast_len = [0] * 256
    for idx in range(256):
        node = 0
        for step in range(1, 9):
            bit = (idx >> (8 - step)) & 1
            nxt = right[node] if bit else left[node]
            if nxt < 0:
                node = -1
                break
            node = nxt
            sym = leaf[node]
            if sym >= 0:
                fast_val[idx] = sym
                fast_len[idx] = step
                break
        else:
            if node >= 0:
                fast_val[idx] = -node - 2
                fast_len[idx] = 8

    src = data
    src_pos = 544
    src_len = len(src)
    bit_buf = 0
    bit_cnt = 0

    out = bytearray()
    req_len = len(require_prefix) if require_prefix is not None else 0

    for _ in range(dec_count):
        while bit_cnt < 8:
            b = src[src_pos] if src_pos < src_len else 0
            src_pos += 1
            bit_buf = (bit_buf << 8) | b
            bit_cnt += 8

        top8 = (bit_buf >> (bit_cnt - 8)) & 0xFF
        fval = fast_val[top8]
        if fval >= 0:
            bit_cnt -= fast_len[top8]
            bit_buf &= (1 << bit_cnt) - 1
            sym = fval
        elif fval == -1:
            raise ExtractionError("Corrupt BGI DSC bitstream")
        else:
            node = -fval - 2
            bit_cnt -= 8
            bit_buf &= (1 << bit_cnt) - 1
            while True:
                if bit_cnt == 0:
                    b = src[src_pos] if src_pos < src_len else 0
                    src_pos += 1
                    bit_buf = b
                    bit_cnt = 8
                bit_cnt -= 1
                bit = (bit_buf >> bit_cnt) & 1
                bit_buf &= (1 << bit_cnt) - 1
                node = right[node] if bit else left[node]
                if node < 0:
                    raise ExtractionError("Corrupt BGI DSC bitstream")
                sym = leaf[node]
                if sym >= 0:
                    break

        if sym < 256:
            out.append(sym)
        else:
            length = (sym & 0xFF) + 2
            while bit_cnt < 12:
                b = src[src_pos] if src_pos < src_len else 0
                src_pos += 1
                bit_buf = (bit_buf << 8) | b
                bit_cnt += 8
            bit_cnt -= 12
            dist = ((bit_buf >> bit_cnt) & 0xFFF) + 2
            bit_buf &= (1 << bit_cnt) - 1
            if dist <= len(out):
                if dist >= length:
                    start = len(out) - dist
                    out.extend(out[start : start + length])
                else:
                    for _ in range(length):
                        out.append(out[len(out) - dist])
            else:
                for _ in range(length):
                    out.append(out[len(out) - dist] if dist <= len(out) else 0)

        if require_prefix is not None and len(out) >= req_len:
            if out[:req_len] != require_prefix:
                return b""
            require_prefix = None

        if len(out) >= target_limit:
            break

    return bytes(out[:target_limit])


def _looks_like_headerless_bgi_script(payload: bytes) -> bool:
    if len(payload) < 16 or payload.startswith(_NON_SCRIPT_MAGICS):
        return False
    has_push = False
    has_msg = False
    limit = min(len(payload) - 3, 65536)
    pos = 0
    while pos < limit:
        op = struct.unpack_from("<I", payload, pos)[0]
        if op == _OP_PUSH_STR and pos + 8 <= len(payload):
            off = struct.unpack_from("<I", payload, pos + 4)[0]
            if pos + 8 <= off < len(payload):
                has_push = True
            pos += 8
            continue
        if op in (_OP_MSG_SHOW, _OP_CHOICE):
            has_msg = True
        pos += 4
    return has_push and has_msg


def _is_valid_bgi_string(data: bytes, target: int, code_start: int) -> bool:
    """Validate that `target` points to a real NUL-terminated CP932 string in the pool."""
    if not (code_start < target < len(data)):
        return False
    if data[target - 1] != 0:
        return False
    end = data.find(b"\x00", target)
    if end == -1 or end == target or (end - target) > 4096:
        return False
    raw = data[target:end]
    try:
        s = raw.decode("cp932", errors="strict")
    except UnicodeDecodeError:
        return False
    for ch in s:
        if ord(ch) < 32 and ch not in "\t\r\n":
            return False
    if has_japanese(s) and not any(0x3040 <= ord(ch) <= 0x9FFF for ch in s):
        # Reject halfwidth-katakana-only sequences decoded from binary bytecode.
        return False
    return True


def _read_c_string(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("cp932", errors="replace")


def _unpack_bgi_arc(arc_path: Path, dest_dir: Path) -> int:
    file_size = arc_path.stat().st_size
    if file_size < 16:
        raise ExtractionError(f"Truncated BGI archive: {arc_path.name}")

    with arc_path.open("rb") as fh:
        hdr = fh.read(16)
        magic = hdr[:12]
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
            count = struct.unpack_from("<I", hdr, 12)[0]
            table_end = 16 + count * entry_size
            if count > 200_000 or table_end > file_size:
                raise ExtractionError(f"Corrupt BGI entry table in {arc_path.name}")

            table_bytes = fh.read(count * entry_size)
            extracted = 0
            dsc_jobs: list[tuple[bytes, Path]] = []
            dsc_bytes = 0
            for i in range(count):
                pos = i * entry_size
                raw_name = table_bytes[pos : pos + name_len].split(b"\x00", 1)[0]
                name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
                if not name or name.lower().endswith(_SKIP_EXTS):
                    continue
                rel_offset, size = struct.unpack_from("<II", table_bytes, pos + name_len)
                abs_offset = table_end + rel_offset
                if size < 32 or abs_offset + size > file_size:
                    continue

                fh.seek(abs_offset)
                head = fh.read(min(size, 32))
                if head.startswith(_NON_SCRIPT_MAGICS):
                    continue
                if head.startswith(b"bw\x00") or (len(head) >= 8 and head[4:8] == b"bw  "):
                    continue

                safe_parts = [p for p in name.split("/") if p and p not in (".", "..")]
                if not safe_parts:
                    continue
                out_path = dest_dir / Path(*safe_parts)

                if head.startswith(_SCRIPT_MAGIC):
                    payload = head + fh.read(size - len(head))
                elif head.startswith(_DSC_MAGIC):
                    if size > 4 * 1024 * 1024:
                        continue
                    raw_dsc = head + fh.read(size - len(head))
                    dsc_jobs.append((raw_dsc, out_path))
                    dsc_bytes += len(raw_dsc)
                    if dsc_bytes >= 64 * 1024 * 1024:
                        extracted += _flush_dsc_jobs(dsc_jobs)
                        dsc_bytes = 0
                    continue
                else:
                    if size > 4 * 1024 * 1024:
                        continue
                    payload = head + fh.read(size - len(head))
                    if not _looks_like_headerless_bgi_script(payload):
                        continue

                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(payload)
                extracted += 1
            extracted += _flush_dsc_jobs(dsc_jobs)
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
    if data.startswith(_DSC_MAGIC):
        try:
            data = _decompress_bgi_dsc(data)
        except ExtractionError as exc:
            warnings.append(f"{rel}: {exc}")
            return

    if data.startswith(_SCRIPT_MAGIC):
        if len(data) < 32:
            return
        header_extra = struct.unpack_from("<I", data, 28)[0]
        code_start = (
            28 + header_extra if header_extra >= 4 and 28 + header_extra < len(data) else 32
        )
    elif _looks_like_headerless_bgi_script(data):
        code_start = 0
    else:
        return

    extra = is_extra_script(rel)

    # First locate string pool boundary from valid push_str targets.
    word_count = (len(data) - code_start) // 4
    words = struct.unpack_from(f"<{word_count}I", data, code_start)
    string_pool_start = len(data)
    wi = 0
    while code_start + (wi + 1) * 4 <= string_pool_start and wi < word_count:
        if words[wi] == _OP_PUSH_STR and wi + 1 < word_count:
            target = code_start + words[wi + 1]
            pos = code_start + wi * 4
            if (
                pos + 8 <= target < string_pool_start
                and _is_valid_bgi_string(data, target, code_start)
            ):
                string_pool_start = target
            wi += 2
            continue
        wi += 1

    # Walk instructions using discovered string_pool_start.
    pushed_strings: list[str] = []
    found_display_op = False
    limit_wi = min(word_count, max(0, (string_pool_start - code_start) // 4))
    wi = 0
    while wi < limit_wi:
        op = words[wi]
        if op == _OP_PUSH_STR and wi + 1 < limit_wi:
            target = code_start + words[wi + 1]
            if _is_valid_bgi_string(data, target, code_start):
                pushed_strings.append(_read_c_string(data, target))
            wi += 2
            continue

        if op == _OP_MSG_SHOW:
            found_display_op = True
            jp_strs = [s for s in pushed_strings if s and has_japanese(s)]
            if len(jp_strs) >= 2:
                cand_spk = jp_strs[-2].strip()
                txt = jp_strs[-1].strip()
                if _is_plausible_bgi_speaker(cand_spk) and classify_text_kind(txt) == "dialogue":
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="speaker",
                            text=cand_spk,
                            speaker=cand_spk,
                            is_extra=extra,
                        )
                    )
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue",
                            text=txt,
                            speaker=cand_spk,
                            is_extra=extra,
                        )
                    )
                else:
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=classify_text_kind(txt),
                            text=txt,
                            is_extra=extra,
                        )
                    )
            elif len(jp_strs) == 1:
                txt = jp_strs[0].strip()
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(txt),
                        text=txt,
                        is_extra=extra,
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
            for old in pushed_strings[:-4]:
                if old and has_japanese(old):
                    skipped.append(
                        SkippedUnit(source_file=rel, text=old, reason="bgi_non_dialogue")
                    )
            pushed_strings = pushed_strings[-4:]

        wi += 1

    for leftover in pushed_strings:
        if leftover and has_japanese(leftover):
            skipped.append(
                SkippedUnit(source_file=rel, text=leftover, reason="bgi_non_dialogue")
            )

    if not found_display_op and string_pool_start < len(data):
        warnings.append(
            f"{rel}: no standard BGI display opcodes found; falling back to string pool scan."
        )
        raw_pool = data[string_pool_start:]
        for chunk in raw_pool.split(b"\x00"):
            if not chunk:
                continue
            try:
                s = chunk.decode("cp932", errors="strict").strip()
            except UnicodeDecodeError:
                continue
            if s and has_japanese(s) and any(0x3040 <= ord(ch) <= 0x9FFF for ch in s):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(s),
                        text=s,
                        is_extra=extra,
                    )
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
                    head = p.read_bytes()[:64]
                    if head.startswith((_SCRIPT_MAGIC, _DSC_MAGIC)):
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
                head = p.read_bytes()[:32]
                if head.startswith((_SCRIPT_MAGIC, _DSC_MAGIC)):
                    script_files.append(p)
                elif _looks_like_headerless_bgi_script(p.read_bytes()):
                    script_files.append(p)
            except OSError:
                continue

        if not script_files:
            return ParseResult(warnings=[f"No BGI script files found in {script_dir}"])

        script_jobs = [(p, p.relative_to(script_dir).as_posix()) for p in script_files]
        weights = [p.stat().st_size for p in script_files]
        batch_results = parallel_map_ordered(
            _parse_bgi_batch,
            script_jobs,
            weights=weights,
            min_items=8,
            min_total_weight=256 * 1024,
        )

        for file_units, file_skipped, file_warnings in batch_results:
            units.extend(file_units)
            skipped.extend(file_skipped)
            warnings.extend(file_warnings)

        return ParseResult(units=units, skipped=skipped, warnings=warnings)


def _decompress_bgi_dsc_batch(batch: list[bytes]) -> list[bytes | None]:
    """Decompress a batch of BGI DSC 1.00 script blobs in a worker process."""
    results: list[bytes | None] = []
    for raw_dsc in batch:
        try:
            payload = _decompress_bgi_dsc(raw_dsc, require_prefix=_SCRIPT_MAGIC)
        except ExtractionError:
            results.append(None)
            continue
        if not payload.startswith(_SCRIPT_MAGIC):
            results.append(None)
            continue
        results.append(payload)
    return results


def _flush_dsc_jobs(dsc_jobs: list[tuple[bytes, Path]]) -> int:
    if not dsc_jobs:
        return 0
    raw_blobs = [raw for raw, _ in dsc_jobs]
    weights = [len(raw) for raw in raw_blobs]
    results = parallel_map_ordered(
        _decompress_bgi_dsc_batch,
        raw_blobs,
        weights=weights,
        min_items=8,
        min_total_weight=256 * 1024,
    )
    written = 0
    for (_, out_path), payload in zip(dsc_jobs, results, strict=True):
        if payload is None:
            continue
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
        written += 1
    dsc_jobs.clear()
    return written


def _parse_bgi_batch(
    batch: list[tuple[Path, str]],
) -> list[tuple[list[ScriptUnit], list[SkippedUnit], list[str]]]:
    """Parse a batch of BGI script files in a worker process."""
    results: list[tuple[list[ScriptUnit], list[SkippedUnit], list[str]]] = []
    for path, rel in batch:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []
        _parse_bgi_script(path.read_bytes(), rel, units, skipped, warnings)
        results.append((units, skipped, warnings))
    return results

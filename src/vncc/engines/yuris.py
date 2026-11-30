"""YU-RIS engine plugin (standard .ypf reader + YSTB .ybn parser)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
import struct
import zlib

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_KNOWN_YURIS_KEYS = (
    b"\x00\x00\x00\x00",
    b"\xd3\x6f\xac\x96",
    b"\x96\xac\x6f\xd3",
    b"\x12\x34\x09\x16",
)
_SPEAKER_LINE_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_TAG_STRIP_RE = re.compile(r"<[^>\r\n]+>")


def _xor4(data: bytes, key: bytes) -> bytes:
    if key == b"\x00\x00\x00\x00" or len(key) != 4:
        return data
    out = bytearray(data)
    k0, k1, k2, k3 = key[0], key[1], key[2], key[3]
    for i in range(len(out)):
        m = i & 3
        if m == 0:
            out[i] ^= k0
        elif m == 1:
            out[i] ^= k1
        elif m == 2:
            out[i] ^= k2
        else:
            out[i] ^= k3
    return bytes(out)


def _unpack_ypf(ypf_path: Path, dest_dir: Path) -> int:
    data = ypf_path.read_bytes()
    if len(data) < 32 or data[:4] != b"YPF\x00":
        raise ExtractionError(f"Invalid YPF header in {ypf_path.name}")

    version, file_count, index_size = struct.unpack_from("<III", data, 4)
    if file_count == 0 or file_count > 100_000 or 32 + index_size > len(data):
        raise ExtractionError(
            f"Unsupported or custom-obfuscated YPF archive ({ypf_path.name}, v{version}); "
            "unpack with GARbro and pass --from-extracted."
        )

    # Try standard unscrambled and bitwise-NOT name decoding.
    for invert_name in (False, True):
        pos = 32
        entries: list[tuple[str, int, int, int, int]] = []
        valid = True
        try:
            for _ in range(file_count):
                if pos + 5 > 32 + index_size:
                    valid = False
                    break
                name_len_raw = data[pos + 4]
                name_len = (~name_len_raw & 0xFF) if invert_name else name_len_raw
                pos += 5
                if name_len == 0 or pos + name_len + 18 > 32 + index_size:
                    valid = False
                    break
                raw_name = data[pos : pos + name_len]
                if invert_name:
                    raw_name = bytes((~b & 0xFF) for b in raw_name)
                name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
                pos += name_len
                _ftype, comp_flag, orig_size, comp_size, offset = struct.unpack_from(
                    "<BBIII", data, pos
                )
                pos += 14
                # Skip 4-byte CRC (v200+) or 8-byte fields when present
                if version >= 200 and pos + 4 <= 32 + index_size:
                    pos += 4
                if offset + comp_size > len(data):
                    valid = False
                    break
                entries.append((name, comp_flag, orig_size, comp_size, offset))
        except struct.error:
            valid = False

        if not valid or len(entries) != file_count:
            continue

        extracted = 0
        for name, comp_flag, _orig_size, comp_size, offset in entries:
            if not name.lower().endswith(".ybn"):
                continue
            payload = data[offset : offset + comp_size]
            if comp_flag:
                try:
                    payload = zlib.decompress(payload)
                except zlib.error as exc:
                    raise ExtractionError(
                        f"Failed decompressing {name} in {ypf_path.name}: {exc}"
                    ) from exc
            safe_parts = [p for p in name.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue
            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1
        return extracted

    raise ExtractionError(
        f"Custom-obfuscated YPF entry table in {ypf_path.name}; "
        "unpack scripts with GARbro and pass --from-extracted."
    )


def _infer_ystb_key(cmd_sec: bytes, arg_sec: bytes, line_sec: bytes, res_sec: bytes) -> bytes:
    """Detect whether YSTB sections are plain or XORed with a 4-byte key."""
    candidates: list[bytes] = list(_KNOWN_YURIS_KEYS)

    # Top aligned DWORDs across arg/cmd/line tables frequently equal the XORed zero pattern.
    for sec in (arg_sec, cmd_sec, line_sec):
        if len(sec) >= 16:
            dwords = [sec[i : i + 4] for i in range(0, len(sec) - 3, 4)]
            for dw, count in Counter(dwords).most_common(5):
                if count >= 2 and dw not in candidates:
                    candidates.append(dw)

    # Per-byte-lane mode of arg_sec also recovers the key when high bytes/lengths are mostly 0.
    if len(arg_sec) >= 16:
        mode_key = bytes(
            Counter(arg_sec[i : len(arg_sec) : 4]).most_common(1)[0][0] for i in range(4)
        )
        if mode_key not in candidates:
            candidates.append(mode_key)

    res_sample = res_sec[:1024]
    line_sample_len = min(len(line_sec) - (len(line_sec) % 4), 256)
    arg_sample_len = min(len(arg_sec) - (len(arg_sec) % 12), 50 * 12)

    best_key = b"\x00\x00\x00\x00"
    best_score = -10_000_000

    for key in candidates:
        score = 0

        # Primary signal: line_sec contains small, monotonically non-decreasing line numbers.
        if line_sample_len >= 8:
            ldec = _xor4(line_sec[:line_sample_len], key)
            vals = struct.unpack_from(f"<{line_sample_len // 4}I", ldec, 0)
            if all(v < 500_000 for v in vals):
                mono = sum(1 for a, b in zip(vals, vals[1:]) if 0 <= b - a <= 500)
                if mono * 5 >= (len(vals) - 1) * 4:
                    score += 10_000 + mono * 50

        # Secondary signal: arg_sec 12-byte structs stay in-bounds of res_sec.
        if arg_sample_len >= 12:
            adec = _xor4(arg_sec[:arg_sample_len], key)
            valid_args = 0
            for off in range(0, arg_sample_len, 12):
                _aid, atype, rlen, roff = struct.unpack_from("<HHII", adec, off)
                if atype <= 16 and rlen <= len(res_sec) and roff + rlen <= len(res_sec):
                    valid_args += 1
            score += valid_args * 40

        # Tertiary signal: res_sec decodes as clean ASCII/CP932 without replacement/halfwidth noise.
        dec = _xor4(res_sample, key)
        nul_count = dec.count(b"\x00")
        txt = dec.decode("cp932", errors="replace")
        bad_chars = txt.count("\ufffd")
        halfwidth_kana = sum(1 for ch in txt if 0xFF61 <= ord(ch) <= 0xFF9F)
        jp_chars = sum(1 for ch in txt if "\u3040" <= ch <= "\u9fff")
        ascii_print = sum(1 for ch in txt if 0x20 <= ord(ch) < 0x7F)
        score += jp_chars * 4 + ascii_print + nul_count * 2 - bad_chars * 80 - halfwidth_kana * 40

        if score > best_score:
            best_score = score
            best_key = key

    return best_key


def _load_ystl_map(script_dir: Path) -> dict[int, str]:
    """Load YSTL (yst_list.ybn) script-ID to virtual source path mapping if present."""
    for p in sorted(script_dir.rglob("yst_list.ybn")):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if len(data) < 12 or data[:4] != b"YSTL":
            continue
        _ver, cnt = struct.unpack_from("<II", data, 4)
        pos = 12
        mapping: dict[int, str] = {}
        for _ in range(cnt):
            if pos + 8 > len(data):
                break
            sid, plen = struct.unpack_from("<II", data, pos)
            pos += 8
            if pos + plen + 20 > len(data):
                break
            vpath = data[pos : pos + plen].decode("cp932", errors="replace").replace("\\", "/")
            pos += plen + 20
            mapping[sid] = vpath
        if mapping:
            return mapping
    return {}


def _is_yuris_extra_path(vpath: str) -> bool:
    norm = vpath.replace("\\", "/").strip("/")
    low = f"/{norm.lower()}"
    if "/eris/" in low or "/userdefine/" in low or "/userdesign/" in low:
        return True
    name = norm.rsplit("/", 1)[-1]
    if name.startswith("_"):
        return True
    return is_extra_script(norm)


def _emit_yuris_text(
    raw_text: str,
    source_label: str,
    extra: bool,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
) -> None:
    cleaned = _TAG_STRIP_RE.sub("", raw_text).strip()
    if not cleaned or not has_japanese(cleaned):
        return
    if len(cleaned) >= 2 and cleaned[0] in ('"', "'") and cleaned[-1] == cleaned[0]:
        inner = cleaned[1:-1].strip()
        if inner:
            skipped.append(
                SkippedUnit(source_file=source_label, text=inner, reason="yuris_quoted_arg")
            )
        return

    m_spk = _SPEAKER_LINE_RE.match(cleaned)
    if m_spk:
        spk = m_spk.group(1).strip()
        rest = m_spk.group(2).strip()
        if spk:
            units.append(
                ScriptUnit(
                    source_file=source_label,
                    kind="speaker",
                    text=spk,
                    speaker=spk,
                    is_extra=extra,
                )
            )
        if rest and has_japanese(rest):
            units.append(
                ScriptUnit(
                    source_file=source_label,
                    kind="dialogue",
                    text=rest,
                    speaker=spk or None,
                    is_extra=extra,
                )
            )
        return

    kind = "dialogue" if cleaned.startswith(("「", "『")) else "narration"
    units.append(
        ScriptUnit(
            source_file=source_label,
            kind=kind,  # type: ignore[arg-type]
            text=cleaned,
            is_extra=extra,
        )
    )


def _parse_ystb_bytes(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
    *,
    ystl_map: dict[int, str] | None = None,
) -> None:
    if len(data) < 32 or data[:4] != b"YSTB":
        return

    source_label = rel
    extra = is_extra_script(rel)
    if ystl_map:
        m_id = re.search(r"yst(\d+)\.ybn$", Path(rel).name, re.IGNORECASE)
        if m_id:
            vpath = ystl_map.get(int(m_id.group(1)))
            if vpath:
                source_label = vpath
                extra = _is_yuris_extra_path(vpath)

    _ver, cmd_cnt, cmd_size, arg_size, res_size, line_size, _resv = struct.unpack_from(
        "<IIIIIII", data, 4
    )
    off_cmd = 32
    off_arg = off_cmd + cmd_size
    off_res = off_arg + arg_size
    off_line = off_res + res_size
    if off_line + line_size > len(data):
        return

    cmd_sec = data[off_cmd:off_arg]
    arg_sec = data[off_arg:off_res]
    res_sec = data[off_res:off_line]
    line_sec = data[off_line : off_line + line_size]

    key = _infer_ystb_key(cmd_sec, arg_sec, line_sec, res_sec)
    res_dec = _xor4(res_sec, key)

    if cmd_cnt > 0 and cmd_size >= cmd_cnt * 4 and arg_size >= 12:
        cmd_dec = _xor4(cmd_sec, key)
        arg_dec = _xor4(arg_sec, key)
        arg_count_total = len(arg_dec) // 12
        arg_structs = [
            struct.unpack_from("<HHII", arg_dec, i * 12) for i in range(arg_count_total)
        ]
        has_arg_table = any(
            atype <= 16 and rlen >= 2 and roff + rlen <= len(res_dec)
            for _aid, atype, rlen, roff in arg_structs
        )
        if has_arg_table:
            arg_idx = 0
            for ci in range(cmd_cnt):
                _op, argc, _unk = struct.unpack_from("<BBH", cmd_dec, ci * 4)
                for _ai in range(argc):
                    if arg_idx >= arg_count_total:
                        break
                    _aid, atype, rlen, roff = arg_structs[arg_idx]
                    arg_idx += 1
                    if atype != 0 or not (2 <= rlen <= 8192) or roff + rlen > len(res_dec):
                        continue
                    chunk = res_dec[roff : roff + rlen]
                    if any(b < 0x20 and b not in (9, 10, 13) for b in chunk):
                        continue
                    if chunk.startswith((b"H\x03\x00", b"V\x03\x00")):
                        continue
                    if chunk.startswith(b"M") and len(chunk) >= 4:
                        mlen = struct.unpack_from("<H", chunk, 1)[0]
                        if mlen <= len(chunk) - 3:
                            continue
                    s = chunk.decode("cp932", errors="replace").strip()
                    if s:
                        _emit_yuris_text(s, source_label, extra, units, skipped)
            return

    # Fallback for older/synthetic YSTB files without an active arg table.
    raw_strings: list[str] = []
    for chunk in res_dec.split(b"\x00"):
        if not chunk:
            continue
        if len(chunk) >= 4 and chunk[0] == ord("M"):
            slen = struct.unpack_from("<H", chunk, 1)[0]
            if 3 + slen <= len(chunk):
                chunk = chunk[3 : 3 + slen]
        s = chunk.decode("cp932", errors="replace").strip()
        if s:
            raw_strings.append(s)

    for s in raw_strings:
        _emit_yuris_text(s, source_label, extra, units, skipped)


class YurisPlugin(EnginePlugin):
    engine_id = "yuris"
    display_name = "YU-RIS"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        ypfs = ctx.find_by_ext(".ypf")
        for ypf in ypfs:
            if ctx.peek_magic(ypf, 4) == b"YPF\x00":
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found YU-RIS archive ({ypf.name}, YPF\\0)",
                )
        if ypfs:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.88,
                reason=f"Found .ypf archive ({ypfs[0].name})",
            )
        if ctx.find_pe_markers([b"YU-RIS", b"YURIS"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason="Found YU-RIS marker in executable",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.ybn"))[:15]:
            try:
                if p.read_bytes()[:4] == b"YSTB":
                    return True
            except OSError:
                continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        ypfs = sorted(ctx.find_by_ext(".ypf"))
        # Prefer script archives first (ysbin.ypf / pac)
        ypfs.sort(key=lambda p: (0 if "bin" in p.name.lower() else 1, p.name.lower()))

        extracted_total = 0
        last_err: ExtractionError | None = None
        for ypf in ypfs:
            try:
                extracted_total += _unpack_ypf(ypf, work_dir)
            except ExtractionError as exc:
                last_err = exc

        if extracted_total == 0:
            if self.can_parse_extracted(game_dir):
                return game_dir
            if last_err is not None:
                raise last_err
            raise ExtractionError(f"No .ybn scripts extracted from {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        ybns = sorted(script_dir.rglob("*.ybn"))
        if not ybns:
            return ParseResult(warnings=[f"No .ybn files found in {script_dir}"])

        ystl_map = _load_ystl_map(script_dir)
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        for ybn in ybns:
            rel = ybn.relative_to(script_dir).as_posix()
            _parse_ystb_bytes(ybn.read_bytes(), rel, units, skipped, ystl_map=ystl_map)
        return ParseResult(units=units, skipped=skipped)

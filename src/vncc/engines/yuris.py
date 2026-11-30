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
    # Check if already plaintext (contains valid Japanese CP932 or ASCII NUL runs)
    candidates: list[bytes] = list(_KNOWN_YURIS_KEYS)

    # In YSTB arg/line tables, zero-valued DWORDs repeat heavily and leak the 4-byte key.
    for sec in (line_sec, arg_sec, cmd_sec):
        if len(sec) >= 16:
            dwords = [sec[i : i + 4] for i in range(0, len(sec) - 3, 4)]
            top_dw, count = Counter(dwords).most_common(1)[0]
            if count >= 2 and top_dw not in candidates:
                candidates.append(top_dw)

    best_key = b"\x00\x00\x00\x00"
    best_score = -1
    for key in candidates:
        dec = _xor4(res_sec, key)
        nul_count = dec.count(b"\x00")
        try:
            txt = dec.decode("cp932", errors="ignore")
        except Exception:
            txt = ""
        jp_chars = sum(1 for ch in txt if "\u3040" <= ch <= "\u9fff")
        score = jp_chars * 3 + nul_count
        if score > best_score:
            best_score = score
            best_key = key
    return best_key


def _parse_ystb_bytes(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
) -> None:
    if len(data) < 32 or data[:4] != b"YSTB":
        return

    extra = is_extra_script(rel)
    _ver, _cmd_cnt, cmd_size, arg_size, res_size, line_size, _resv = struct.unpack_from(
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

    # Extract string entries from res_dec: handle length-prefixed ("M\x00..." or 2-byte len) and NUL-delimited pools.
    raw_strings: list[str] = []
    for chunk in res_dec.split(b"\x00"):
        if not chunk:
            continue
        # Strip optional 3-byte YSTB string wrapper header ('M' + uint16 len) if present.
        if len(chunk) >= 4 and chunk[0] == ord("M"):
            slen = struct.unpack_from("<H", chunk, 1)[0]
            if 3 + slen <= len(chunk):
                chunk = chunk[3 : 3 + slen]
        s = chunk.decode("cp932", errors="replace").strip()
        if s:
            raw_strings.append(s)

    for s in raw_strings:
        cleaned = _TAG_STRIP_RE.sub("", s).strip()
        if not cleaned or not has_japanese(cleaned):
            continue
        # Filter quoted resource/command strings like '"bg01"' or '"白"'
        if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
            inner = cleaned[1:-1].strip()
            if inner:
                skipped.append(
                    SkippedUnit(source_file=rel, text=inner, reason="yuris_quoted_arg")
                )
            continue

        m_spk = _SPEAKER_LINE_RE.match(cleaned)
        if m_spk:
            spk = m_spk.group(1).strip()
            rest = m_spk.group(2).strip()
            if spk:
                units.append(
                    ScriptUnit(
                        source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
                    )
                )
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
            continue

        units.append(
            ScriptUnit(source_file=rel, kind="narration", text=cleaned, is_extra=extra)
        )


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

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        for ybn in ybns:
            rel = ybn.relative_to(script_dir).as_posix()
            _parse_ystb_bytes(ybn.read_bytes(), rel, units, skipped)
        return ParseResult(units=units, skipped=skipped)

"""LucaSystem (PROTOTYPE / VisualArts) plugin."""

from __future__ import annotations

from pathlib import Path
import re
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_LUCA_RUBY_FHD_RE = re.compile(r"\$\[([^$\]]+)\$/[^$\]]+\$\]")
_LUCA_RUBY_RE = re.compile(r"\$\[([^/\]]+)/([^\]]+)\]")
_LUCA_CODE_RE = re.compile(
    r"\$I\d*(?:\{[^}]*\})?|\$S\([^)]*\)|\$[A-Za-z@]|\$\[[^\]]+\]"
)
_LUCA_SELECT_RE = re.compile(r"^(?:\[?SELECT\]?|SELECT)\s+(.*)$", re.IGNORECASE)
_LUCA_SPEAKER_RE = re.compile(r"^(?:【([^】\r\n]+)】|\$([^\s]+)\s*)(.*)$", re.DOTALL)
_LUCA_AT_SPEAKER_RE = re.compile(r"^@([^@\r\n]{1,40})@(.*)$", re.DOTALL)
_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

_VALID_PAK_BLOCK_SIZES = frozenset({1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096})
# Opcode -> byte offset of uint16 UTF-16LE character length inside instruction body.
_TEXT_OPCODE_OFFSETS = {
    0x24: 6,  # MESSAGE
    0x2B: 7,  # SUBTITLE / VOICE-OVER NARRATION
}
_SELECT_OPCODE = 0x28
_SELECT_LEN_OFFSET = 10


def _clean_luca_text(text: str) -> str:
    """Normalize inline LucaSystem ruby and formatting tags to plain text."""
    s = _LUCA_RUBY_FHD_RE.sub(r"\1", text)
    s = _LUCA_RUBY_RE.sub(r"\1", s)
    s = s.replace("$d", "\n").replace("$n", "\n")
    s = _LUCA_CODE_RE.sub("", s)
    return s.strip()


def _sanitize_pak_name(raw_name: str, fallback_idx: int) -> str:
    """Convert an archive entry name into a safe single-component Windows filename."""
    cleaned = _INVALID_WIN_CHARS_RE.sub("_", raw_name).strip(". ")
    if not cleaned:
        cleaned = f"{fallback_idx:04d}"
    if "." not in cleaned:
        cleaned = f"{cleaned}.lsc"
    elif not cleaned.lower().endswith(".lsc"):
        cleaned = f"{cleaned}.lsc"
    return cleaned


def unpack_luca_pak(pak_path: Path, out_dir: Path) -> list[Path]:
    """Unpack a Prototype/LucaSystem SCRIPT.PAK container into .lsc bytecode files."""
    data = pak_path.read_bytes()
    if len(data) < 0x28:
        raise ExtractionError(f"{pak_path.name} is too small to be a valid LucaSystem PAK archive.")

    data_off, count, _id_start, block_size = struct.unpack_from("<IIII", data, 0)
    if (
        count == 0
        or count > 100_000
        or block_size not in _VALID_PAK_BLOCK_SIZES
        or data_off < 0x28
        or data_off >= len(data)
    ):
        raise ExtractionError(
            f"Unsupported or encrypted LucaSystem PAK header in {pak_path.name} "
            f"(count={count}, block_size={block_size}, data_off={data_off:#x})."
        )

    flags, name_off = struct.unpack_from("<II", data, 0x20)
    names: list[str] = []
    if (
        0x28 + count * 8 <= data_off
        and ((flags & 0x200) or name_off == 0x28 + count * 8)
        and (0x28 + count * 8) <= name_off < data_off
    ):
        table_off = 0x28
        raw_names = [n for n in data[name_off:data_off].split(b"\x00") if n]
        names = [n.decode("cp932", errors="replace") for n in raw_names]
    elif flags == 0 and 0x20 + count * 8 <= data_off:
        table_off = 0x20
    else:
        raise ExtractionError(
            f"Unsupported LucaSystem PAK entry table layout in {pak_path.name} "
            f"(flags={flags:#x}, name_off={name_off:#x})."
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    used_names: set[str] = set()

    for idx in range(count):
        off_sec, length = struct.unpack_from("<II", data, table_off + idx * 8)
        byte_off = off_sec * block_size
        if length == 0 or byte_off < data_off or byte_off + length > len(data):
            continue

        raw_name = names[idx] if idx < len(names) else f"{idx:04d}"
        safe_name = _sanitize_pak_name(raw_name, idx)
        if safe_name.lower() in used_names:
            stem = safe_name[:-4] if safe_name.lower().endswith(".lsc") else safe_name
            safe_name = f"{stem}_{idx:04d}.lsc"
        used_names.add(safe_name.lower())

        dst = out_dir / safe_name
        dst.write_bytes(data[byte_off : byte_off + length])
        written.append(dst)

    if not written:
        raise ExtractionError(
            f"No valid script entries found in LucaSystem archive {pak_path.name}. "
            "Extract externally and pass --from-extracted."
        )
    return written


def _emit_luca_line(
    raw: str,
    rel: str,
    extra: bool,
    units: list[ScriptUnit],
    current_speaker: str | None,
) -> str | None:
    """Classify and emit speaker/dialogue/narration units for one LucaSystem line."""
    text = raw.strip()
    if not text:
        return current_speaker

    m_at = _LUCA_AT_SPEAKER_RE.match(text)
    if m_at:
        spk = m_at.group(1).strip()
        rest = _clean_luca_text(m_at.group(2))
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
        if rest and has_japanese(rest):
            units.append(
                ScriptUnit(
                    source_file=rel,
                    kind="dialogue",
                    text=rest,
                    speaker=current_speaker,
                    is_extra=extra,
                )
            )
        return current_speaker

    if text.startswith("【") and "】" in text:
        m_spk = _LUCA_SPEAKER_RE.match(text)
        if m_spk:
            spk = (m_spk.group(1) or m_spk.group(2) or "").strip()
            rest = _clean_luca_text(m_spk.group(3))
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
            if rest and has_japanese(rest):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="dialogue",
                        text=rest,
                        speaker=current_speaker,
                        is_extra=extra,
                    )
                )
            return current_speaker

    cleaned = _clean_luca_text(text)
    if cleaned and has_japanese(cleaned):
        kind = (
            "dialogue"
            if (current_speaker or cleaned.startswith(("「", "『")))
            else "narration"
        )
        units.append(
            ScriptUnit(
                source_file=rel,
                kind=kind,  # type: ignore[arg-type]
                text=cleaned,
                speaker=current_speaker,
                is_extra=extra,
            )
        )
    return current_speaker


def _decode_len_unicode(body: bytes, len_off: int) -> str | None:
    """Decode a uint16 character-count-prefixed UTF-16LE string at len_off."""
    if len_off < 0 or len_off + 2 > len(body):
        return None
    slen = struct.unpack_from("<H", body, len_off)[0]
    end = len_off + 2 + slen * 2
    if slen == 0 or end > len(body):
        return None
    return body[len_off + 2 : end].decode("utf-16-le", errors="replace")


def _parse_luca_bytecode(blob: bytes, rel: str, extra: bool) -> list[ScriptUnit]:
    """Parse raw LucaSystem bytecode (.lsc) instructions into ScriptUnits."""
    instructions: list[tuple[int, int, bytes]] = []
    pos = 0
    while pos + 4 <= len(blob):
        inst_len = struct.unpack_from("<H", blob, pos)[0]
        if inst_len < 4 or pos + inst_len > len(blob):
            break
        op = blob[pos + 2]
        flg = blob[pos + 3]
        instructions.append((op, flg, blob[pos + 4 : pos + inst_len]))
        pos += inst_len + (inst_len & 1)

    if not instructions:
        return []

    units: list[ScriptUnit] = []
    for op, _flg, body in instructions:
        if op in _TEXT_OPCODE_OFFSETS:
            raw_text = _decode_len_unicode(body, _TEXT_OPCODE_OFFSETS[op])
            if raw_text is not None:
                _emit_luca_line(raw_text, rel, extra, units, current_speaker=None)
        elif op == _SELECT_OPCODE:
            raw_choices = _decode_len_unicode(body, _SELECT_LEN_OFFSET)
            if raw_choices is not None:
                for opt in raw_choices.split("$d"):
                    c_txt = _clean_luca_text(opt.strip().strip('"'))
                    if c_txt and has_japanese(c_txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="choice",
                                text=c_txt,
                                is_extra=extra,
                            )
                        )

    # Fallback only if instruction decoding succeeded but known text opcodes yielded nothing.
    if not units and pos == len(blob):
        for _op, flg, body in instructions:
            if flg not in (1, 2, 3) or len(body) < 6:
                continue
            for off in range(len(body) - 4):
                slen = struct.unpack_from("<H", body, off)[0]
                end = off + 2 + slen * 2
                if not (2 <= slen <= 500) or end + 2 > len(body):
                    continue
                if body[end : end + 2] != b"\x00\x00":
                    continue
                try:
                    cand = body[off + 2 : end].decode("utf-16-le")
                except UnicodeDecodeError:
                    continue
                if any(ord(ch) < 0x20 and ch not in "\r\n\t" for ch in cand):
                    continue
                if has_japanese(cand):
                    _emit_luca_line(cand, rel, extra, units, current_speaker=None)
                    break

    return units


class LucaSystemPlugin(EnginePlugin):
    engine_id = "lucasystem"
    display_name = "LucaSystem"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        has_script_pak = ctx.has_name("SCRIPT.PAK")
        has_markers = bool(ctx.find_pe_markers([b"LucaSystem", b"PROTOTYPE"]))
        if has_script_pak and has_markers:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.93,
                reason="Found SCRIPT.PAK and LucaSystem/PROTOTYPE executable markers",
            )
        for pak in ctx.find_by_ext(".pak"):
            if ctx.peek_magic(pak, 4) == b"PAK " and has_markers:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.90,
                    reason=f"Found LucaSystem PAK archive ({pak.name})",
                )
        if ctx.find_pe_markers([b"LucaSystem"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason="Found LucaSystem marker in executable",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        if any(script_dir.rglob("*.lsc")):
            return True
        for p in sorted(script_dir.rglob("*.txt"))[:15]:
            try:
                head = read_text_file(p)[:4096]
            except OSError:
                continue
            if ("MESSAGE" in head or "SELECT" in head) and ("$[" in head or "【" in head):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        if self.can_parse_extracted(game_dir):
            return game_dir
        ctx = ScanContext(game_dir)
        paks = ctx.find_by_name("SCRIPT.PAK")
        if paks:
            unpack_luca_pak(paks[0], work_dir)
            return work_dir
        raise ExtractionError(
            "LucaSystem SCRIPT.PAK not found or could not be unpacked. "
            "Extract script dumps externally and pass --from-extracted."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        lsc_files = sorted(script_dir.rglob("*.lsc"))
        if lsc_files:
            units: list[ScriptUnit] = []
            for p in lsc_files:
                if p.stem.startswith("_"):
                    continue
                rel = p.relative_to(script_dir).as_posix()
                extra = is_extra_script(rel)
                units.extend(_parse_luca_bytecode(p.read_bytes(), rel, extra))
            return ParseResult(units=units)

        txt_files = sorted(script_dir.rglob("*.txt"))
        if not txt_files:
            return ParseResult(warnings=[f"No extracted LucaSystem scripts found in {script_dir}"])

        units = []
        skipped: list[SkippedUnit] = []

        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            content = read_text_file(p)
            current_speaker: str | None = None

            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "//", "#")):
                    continue

                m_sel = _LUCA_SELECT_RE.match(line)
                if m_sel:
                    for opt in re.split(r"[,|]", m_sel.group(1)):
                        c_txt = _clean_luca_text(opt.strip().strip('"'))
                        if c_txt and has_japanese(c_txt):
                            units.append(
                                ScriptUnit(
                                    source_file=rel, kind="choice", text=c_txt, is_extra=extra
                                )
                            )
                    continue

                if line.startswith(("END", "GOTO ", "JUMP ", "BGM ", "BG ")):
                    if has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="luca_cmd")
                        )
                    continue

                if line.startswith("MESSAGE "):
                    line = line.split(None, 1)[1].strip()
                    if not line:
                        continue

                current_speaker = _emit_luca_line(line, rel, extra, units, current_speaker)

        return ParseResult(units=units, skipped=skipped)

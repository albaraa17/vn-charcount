"""Kogado Studio HyPack plugin (Symphonic Rain / HyPack .pak + .kgo / .txt)."""

from __future__ import annotations

from pathlib import Path
import re
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes, read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_HYPACK_MAGICS = (b"HyPack\x00\x03", b"HyPack\x01\x03")
_SPEAKER_BRACKET_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")


def _unpack_hypack_scripts(pak_path: Path, dest_dir: Path) -> tuple[int, int]:
    """Extract uncompressed script entries from a Kogado HyPack archive.

    Returns (extracted_count, compressed_skipped_count).
    """
    file_size = pak_path.stat().st_size
    if file_size < 16:
        return 0, 0

    with pak_path.open("rb") as fh:
        hdr = fh.read(16)
        if hdr[:8] not in _HYPACK_MAGICS:
            return 0, 0
        idx_off, count = struct.unpack_from("<II", hdr, 8)
        idx_start = 16 + idx_off
        if count > 200_000 or idx_start + count * 48 > file_size:
            raise ExtractionError(f"Corrupt HyPack index in {pak_path.name}")

        fh.seek(idx_start)
        table = fh.read(count * 48)
        extracted = 0
        compressed = 0

        for i in range(count):
            pos = i * 48
            name = table[pos : pos + 21].split(b"\x00", 1)[0].decode("cp932", errors="replace")
            ext = table[pos + 21 : pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            off, _osz, csz, flags = struct.unpack_from("<IIIH", table, pos + 24)
            full_name = f"{name}.{ext}" if ext else name
            if not full_name.lower().endswith((".kgo", ".txt", ".scr")):
                continue
            if flags & 2:
                compressed += 1
                continue
            if 16 + off + csz > file_size:
                continue
            fh.seek(16 + off)
            payload = fh.read(csz)
            out_path = dest_dir / Path(full_name).name
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1

    return extracted, compressed


def _emit_kogado_line(
    line: str,
    rel: str,
    extra: bool,
    units: list[ScriptUnit],
) -> None:
    """Emit speaker/dialogue/narration units for a single Kogado text string."""
    m_spk = _SPEAKER_BRACKET_RE.match(line)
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
        return

    kind = "dialogue" if line.startswith(("「", "『")) else "narration"
    units.append(
        ScriptUnit(source_file=rel, kind=kind, text=line, is_extra=extra)  # type: ignore[arg-type]
    )


def _parse_sr10_kgo(
    blob: bytes,
    rel: str,
    extra: bool,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
) -> bool:
    """Parse Symphonic Rain SR10 bytecode string pool (UTF-8 length-prefixed records)."""
    if len(blob) < 64 or blob[:4] != b"SR10":
        return False

    str_off, str_sz, _str_cnt = struct.unpack_from("<III", blob, 52)
    end = str_off + str_sz
    if str_off < 64 or end > len(blob):
        return False

    pos = str_off
    while pos + 2 <= end:
        slen = struct.unpack_from("<H", blob, pos)[0]
        if slen < 2 or pos + slen > end:
            break
        raw = blob[pos + 2 : pos + slen].rstrip(b"\x00")
        pos += slen
        if not raw:
            continue
        s = raw.decode("utf-8", errors="replace").strip()
        if not s or not has_japanese(s):
            continue
        if any(ext in s.lower() for ext in (".png", ".bmp", ".ogg", ".wav", ".bgm")):
            skipped.append(SkippedUnit(source_file=rel, text=s, reason="kogado_asset"))
            continue
        _emit_kogado_line(s, rel, extra, units)

    return True


class KogadoPlugin(EnginePlugin):
    engine_id = "kogado"
    display_name = "Kogado Studio (HyPack)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        for pak in ctx.find_by_ext(".pak"):
            if ctx.peek_magic(pak, 8) in _HYPACK_MAGICS:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found Kogado HyPack archive ({pak.name})",
                )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.rglob("*.kgo"))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        paks = [
            p for p in ctx.find_by_ext(".pak") if ctx.peek_magic(p, 8) in _HYPACK_MAGICS
        ]
        # Prefer Japanese script packs when multi-language packs exist.
        ja_scripts = [p for p in paks if "script_ja" in p.name.lower()]
        if ja_scripts:
            targets = ja_scripts
        else:
            targets = [p for p in paks if "script" in p.name.lower() and not any(
                lang in p.name.lower() for lang in ("_en", "_cn", "_zh", "_ru", "_tw")
            )] or paks

        extracted_total = 0
        compressed_total = 0
        for pak in sorted(targets):
            ext, comp = _unpack_hypack_scripts(pak, work_dir)
            extracted_total += ext
            compressed_total += comp

        if extracted_total == 0:
            if compressed_total > 0:
                raise ExtractionError(
                    f"Kogado HyPack compressed .kgo entries ({compressed_total}) require GARbro; "
                    "unpack Script_Ja.pak with GARbro and pass --from-extracted."
                )
            raise ExtractionError(f"No Kogado .kgo/.txt scripts found in {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        files = sorted(list(script_dir.rglob("*.kgo")) + list(script_dir.rglob("*.txt")))
        if not files:
            return ParseResult(warnings=[f"No Kogado .kgo/.txt scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            if p.suffix.lower() == ".txt":
                text = read_text_file(p)
                for raw_line in text.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith((";", "//")) or not has_japanese(line):
                        continue
                    _emit_kogado_line(line, rel, extra, units)
            else:
                raw = p.read_bytes()
                if _parse_sr10_kgo(raw, rel, extra, units, skipped):
                    continue
                for chunk in raw.split(b"\x00"):
                    if len(chunk) < 2:
                        continue
                    s = decode_bytes(chunk).strip()
                    if not s or not has_japanese(s):
                        continue
                    if s.isascii():
                        continue
                    if any(ext in s.lower() for ext in (".png", ".bmp", ".ogg", ".wav", ".bgm")):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=s, reason="kogado_asset")
                        )
                        continue
                    _emit_kogado_line(s, rel, extra, units)

        return ParseResult(units=units, skipped=skipped)

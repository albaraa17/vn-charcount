"""CatSystem2 plugin (.int KIF\\0 archive check + CatScene .cst parser)."""

from __future__ import annotations

from pathlib import Path
import re
import struct
import zlib

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_CST_CTRL_RE = re.compile(r"\\[@n]")


def _clean_cst_text(text: str) -> str:
    return _CST_CTRL_RE.sub("", text).strip()


def _unpack_kif_int(int_path: Path, dest_dir: Path) -> int:
    data = int_path.read_bytes()
    if len(data) < 8 or data[:4] != b"KIF\x00":
        raise ExtractionError(f"Unsupported .int header in {int_path.name}")

    count = struct.unpack_from("<I", data, 4)[0]
    table_end = 8 + count * 72
    if count == 0 or count > 100_000 or table_end > len(data):
        raise ExtractionError(
            f"Corrupt or unsupported KIF index in {int_path.name}; "
            "unpack with GARbro and pass --from-extracted."
        )

    extracted = 0
    encrypted_csts = 0
    for i in range(count):
        pos = 8 + i * 72
        raw_name = data[pos : pos + 64].split(b"\x00", 1)[0]
        name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
        offset, size = struct.unpack_from("<II", data, pos + 64)
        if not name.lower().endswith(".cst") or offset + size > len(data):
            continue
        payload = data[offset : offset + size]
        if not payload.startswith(b"CatScene"):
            encrypted_csts += 1
            continue
        out_path = dest_dir / Path(name).name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
        extracted += 1

    if encrypted_csts > 0 and extracted == 0:
        raise ExtractionError(
            f"CatSystem2 archive {int_path.name} uses Blowfish encryption. "
            "Unpack .cst scripts with GARbro and pass --from-extracted."
        )
    return extracted


def _parse_cst_bytes(
    data: bytes,
    rel: str,
    units: list[ScriptUnit],
    skipped: list[SkippedUnit],
    warnings: list[str],
) -> None:
    if len(data) < 16 or data[:8] != b"CatScene":
        return

    extra = is_extra_script(rel)
    comp_size, uncomp_size = struct.unpack_from("<II", data, 8)
    try:
        if comp_size > 0:
            body = zlib.decompress(data[16 : 16 + comp_size])
        else:
            body = data[16 : 16 + uncomp_size]
    except zlib.error as exc:
        warnings.append(f"Failed decompressing {rel}: {exc}")
        return

    if len(body) < 16:
        return

    _data_len, _line_count, _table_off, str_table_off = struct.unpack_from("<IIII", body, 0)
    pool_start = 16 + str_table_off
    if pool_start >= len(body):
        pool_start = 16

    pos = pool_start
    n = len(body)
    current_speaker: str | None = None

    while pos + 2 < n:
        if body[pos] != 0x01:
            pos += 1
            continue
        rec_type = body[pos + 1]
        end = body.find(b"\x00", pos + 2)
        if end == -1:
            end = n
        raw_str = body[pos + 2 : end].decode("cp932", errors="replace")
        cleaned = _clean_cst_text(raw_str)
        pos = end + 1

        if not cleaned:
            continue
        if rec_type == 0x21:
            if has_japanese(cleaned):
                current_speaker = cleaned
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="speaker",
                        text=cleaned,
                        speaker=cleaned,
                        is_extra=extra,
                    )
                )
        elif rec_type == 0x20:
            if has_japanese(cleaned):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(cleaned, speaker=current_speaker),
                        text=cleaned,
                        speaker=current_speaker,
                        is_extra=extra,
                    )
                )
            current_speaker = None
        elif rec_type == 0x30:
            current_speaker = None
            low = cleaned.lower()
            if low.startswith(("select ", "sel ")):
                for part in cleaned.split()[1:]:
                    if has_japanese(part):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=part, is_extra=extra
                            )
                        )
            elif has_japanese(cleaned):
                skipped.append(
                    SkippedUnit(source_file=rel, text=cleaned, reason="cst_command")
                )


class CatSystem2Plugin(EnginePlugin):
    engine_id = "catsystem2"
    display_name = "CatSystem2"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        ints = ctx.find_by_ext(".int")
        for p in ints:
            if ctx.peek_magic(p, 4) == b"KIF\x00":
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.95,
                    reason=f"Found CatSystem2 KIF archive ({p.name})",
                )
        for cst in ctx.find_by_ext(".cst"):
            if ctx.peek_magic(cst, 8) == b"CatScene":
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.94,
                    reason=f"Found CatScene script ({cst.name})",
                )
        if ints or ctx.find_pe_markers([b"CatSystem2", b"cs2.exe"]):
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.86,
                reason="Found CatSystem2 indicators",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for cst in sorted(script_dir.rglob("*.cst"))[:15]:
            try:
                if cst.read_bytes()[:8] == b"CatScene":
                    return True
            except OSError:
                continue
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        extracted_total = 0
        last_err: ExtractionError | None = None
        for p in sorted(ctx.find_by_ext(".int")):
            if ctx.peek_magic(p, 4) == b"KIF\x00":
                try:
                    extracted_total += _unpack_kif_int(p, work_dir)
                except ExtractionError as exc:
                    last_err = exc

        if extracted_total == 0:
            if self.can_parse_extracted(game_dir):
                return game_dir
            if last_err is not None:
                raise last_err
            raise ExtractionError(
                f"No .cst scripts extracted from {game_dir}. "
                "Unpack .int archives with GARbro and pass --from-extracted."
            )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        csts = sorted(script_dir.rglob("*.cst"))
        if not csts:
            return ParseResult(warnings=[f"No .cst files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []
        for cst in csts:
            rel = cst.relative_to(script_dir).as_posix()
            _parse_cst_bytes(cst.read_bytes(), rel, units, skipped, warnings)
        return ParseResult(units=units, skipped=skipped, warnings=warnings)

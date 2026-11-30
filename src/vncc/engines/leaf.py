"""Leaf / Aquaplus plugin (KCAP + Leaf LZSS unpacker + scenario .txt parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import struct

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes, read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_KCAP_MAGIC = b"KCAP"
_LEAF_RUBY_RE = re.compile(r"<R([^|>]+)\|[^>]+>")
_LEAF_TAG_RE = re.compile(r"<[^>\r\n]+>")
_LEAF_CTRL_RE = re.compile(r"\\[knpw]")
_SPEAKER_BRACKET_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_SENTENCE_PUNCT = set("。！？…、「」『』（）")


def _decompress_leaf_lzss(blob: bytes) -> bytes:
    if len(blob) < 8:
        return blob
    _comp_sz, orig_sz = struct.unpack_from("<II", blob, 0)
    src = blob[8:]
    ring = bytearray(4096)
    r = 0xFEE
    sp = 0
    src_len = len(src)
    out = bytearray()
    flags = 0

    while sp < src_len and len(out) < orig_sz:
        flags >>= 1
        if (flags & 0x100) == 0:
            flags = src[sp] | 0xFF00
            sp += 1
        if flags & 1:
            if sp >= src_len:
                break
            b = src[sp]
            sp += 1
            out.append(b)
            ring[r] = b
            r = (r + 1) & 0xFFF
        else:
            if sp + 1 >= src_len:
                break
            b0 = src[sp]
            b1 = src[sp + 1]
            sp += 2
            idx = b0 | ((b1 & 0xF0) << 4)
            ln = (b1 & 0x0F) + 3
            for k in range(ln):
                if len(out) >= orig_sz:
                    break
                b = ring[(idx + k) & 0xFFF]
                out.append(b)
                ring[r] = b
                r = (r + 1) & 0xFFF
    return bytes(out)


def _unpack_kcap_scripts(
    pak_path: Path,
    dest_dir: Path,
    *,
    seen_names: set[str] | None = None,
) -> int:
    file_size = pak_path.stat().st_size
    if file_size < 16:
        raise ExtractionError(f"Truncated KCAP archive: {pak_path.name}")

    with pak_path.open("rb") as fh:
        hdr = fh.read(16)
        if hdr[:4] != _KCAP_MAGIC:
            return 0
        count = struct.unpack_from("<I", hdr, 12)[0]
        if count > 200_000 or 16 + count * 44 > file_size:
            raise ExtractionError(f"Corrupt KCAP entry table in {pak_path.name}")

        table = fh.read(count * 44)
        extracted = 0
        for i in range(count):
            pos = i * 44
            flag, raw_name, _crc, _unk, offset, size = struct.unpack_from(
                "<I24sIIII", table, pos
            )
            name = decode_bytes(raw_name.split(b"\x00", 1)[0]).replace("\\", "/").lstrip("/")
            if not name.lower().endswith(".txt"):
                continue
            base_key = Path(name).name.lower()
            if seen_names is not None and base_key in seen_names:
                continue
            if offset + size > file_size:
                continue
            fh.seek(offset)
            payload = fh.read(size)
            if flag == 1:
                payload = _decompress_leaf_lzss(payload)
            safe_parts = [p for p in name.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue
            out_path = dest_dir / Path(*safe_parts)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            if seen_names is not None:
                seen_names.add(base_key)
            extracted += 1
        return extracted


def _clean_leaf_token(tok: str) -> str:
    s = _LEAF_RUBY_RE.sub(r"\1", tok)
    s = _LEAF_TAG_RE.sub("", s)
    s = _LEAF_CTRL_RE.sub("", s)
    return s.strip()


def _is_speaker_candidate(tok: str) -> bool:
    if not tok or len(tok) > 15:
        return False
    return not any(ch in _SENTENCE_PUNCT for ch in tok)


class LeafPlugin(EnginePlugin):
    engine_id = "leaf"
    display_name = "Leaf / Aquaplus"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        kcap_paks = [
            p for p in ctx.find_by_ext(".pak") if ctx.peek_magic(p, 4) == _KCAP_MAGIC
        ]
        if not kcap_paks:
            return None
        return DetectResult(
            engine_id=self.engine_id,
            display_name=self.display_name,
            confidence=0.95,
            reason=f"Found Leaf/Aquaplus KCAP archive ({kcap_paks[0].name})",
        )

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.txt"))[:15]:
            if re.fullmatch(r"\d{3,5}\.txt", p.name.lower()):
                try:
                    sample = read_text_file(p)[:2048]
                except OSError:
                    continue
                if ("MESSAGE " in sample or "$[" in sample) and not "<R" in sample:
                    continue
                if "," in sample or "<R" in sample:
                    return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        paks = sorted(ctx.find_by_ext(".pak"))
        # Process shallowest root script.pak before nested chapter packs (e.g. IC/script.pak)
        # so duplicated scripts in IC/script.pak are skipped.
        paks.sort(
            key=lambda p: (
                len(p.relative_to(ctx.root).parts),
                0 if "script" in p.name.lower() else 1,
                p.name.lower(),
            )
        )

        extracted_total = 0
        seen_names: set[str] = set()
        for pak in paks:
            if ctx.peek_magic(pak, 4) != _KCAP_MAGIC:
                continue
            rel_parent = pak.relative_to(ctx.root).parent
            extracted_total += _unpack_kcap_scripts(
                pak, work_dir / rel_parent, seen_names=seen_names
            )

        if extracted_total == 0:
            raise ExtractionError(f"No scenario .txt files extracted from KCAP archives in {game_dir}.")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        txt_files = sorted(script_dir.rglob("*.txt"))
        if not txt_files:
            return ParseResult(warnings=[f"No Leaf .txt scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            content = read_text_file(p)
            # Strip trailing binary garbage / EOF markers
            content = content.replace("\x00", "")

            tokens: list[str] = []
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith(("#", ";", "//")):
                    continue
                for part in line.split(","):
                    cleaned = _clean_leaf_token(part)
                    if cleaned:
                        tokens.append(cleaned)

            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if not has_japanese(tok):
                    i += 1
                    continue

                m_brk = _SPEAKER_BRACKET_RE.match(tok)
                if m_brk:
                    spk = m_brk.group(1).strip()
                    rest = m_brk.group(2).strip()
                    if spk:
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
                                speaker=spk or None,
                                is_extra=extra,
                            )
                        )
                    i += 1
                    continue

                # Check if tok is a speaker name immediately preceding a quoted dialogue token.
                if (
                    _is_speaker_candidate(tok)
                    and i + 1 < len(tokens)
                    and tokens[i + 1].startswith(("「", "『", "（"))
                ):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="speaker",
                            text=tok,
                            speaker=tok,
                            is_extra=extra,
                        )
                    )
                    dlg = tokens[i + 1]
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue",
                            text=dlg,
                            speaker=tok,
                            is_extra=extra,
                        )
                    )
                    i += 2
                    continue

                kind = "dialogue" if tok.startswith(("「", "『")) else "narration"
                units.append(
                    ScriptUnit(source_file=rel, kind=kind, text=tok, is_extra=extra)  # type: ignore[arg-type]
                )
                i += 1

        return ParseResult(units=units, skipped=skipped)

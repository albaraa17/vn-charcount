"""Shared XP3 archive inspection and unencrypted extraction helpers for Kirikiri2/Z."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import struct
import zlib

from vncc.models import ExtractionError
from vncc.utils.encoding import decode_bytes
from vncc.utils.scan import ScanContext

_XP3_MAGIC = b"XP3\r\n \n\x1a\x8b\x67\x01"
_PATCH_NUM_RE = re.compile(r"^patch\d*\.xp3$", re.IGNORECASE)
_MEDIA_XP3_RE = re.compile(
    r"^(?:voice\d*|bgm\d*|se\d*|bgimage\d*|evimage\d*|fgimage\d*|movie\d*|video\d*|sound\d*|cg\d*)(?:[_\-.\d].*)?$",
    re.IGNORECASE,
)


def is_media_xp3(xp3_path: Path) -> bool:
    """Return True if an XP3 archive filename clearly indicates audio/video/CG assets."""
    return bool(_MEDIA_XP3_RE.match(xp3_path.stem))


@dataclass(slots=True)
class Xp3Segment:
    compressed: bool
    start: int
    orig_size: int
    arch_size: int


@dataclass(slots=True)
class Xp3Entry:
    name: str
    flags: int
    orig_size: int
    arch_size: int
    segments: list[Xp3Segment]


def _read_xp3_entries(xp3_path: Path, *, need_segments: bool = True) -> list[Xp3Entry]:
    """Parse an XP3 archive index table without decompressing file payloads."""
    try:
        with xp3_path.open("rb") as fh:
            head = fh.read(19)
            if len(head) < 19 or head[:11] != _XP3_MAGIC:
                raise ExtractionError(f"Not a valid XP3 archive: {xp3_path.name}")

            index_offset = struct.unpack_from("<Q", head, 11)[0]
            file_size = xp3_path.stat().st_size

            for _ in range(4):
                if index_offset >= file_size:
                    raise ExtractionError(
                        f"XP3 index offset out of bounds in {xp3_path.name}"
                    )
                fh.seek(index_offset)
                flag_b = fh.read(1)
                if not flag_b:
                    raise ExtractionError(f"Unexpected EOF reading XP3 index in {xp3_path.name}")
                flag = flag_b[0]
                if flag == 0x80:
                    cont = fh.read(16)
                    if len(cont) < 16:
                        raise ExtractionError(f"Truncated XP3 v2 continuation in {xp3_path.name}")
                    _unused_size, index_offset = struct.unpack("<QQ", cont)
                    continue
                if flag == 0x00:
                    raw_size = struct.unpack("<Q", fh.read(8))[0]
                    index_bytes = fh.read(raw_size)
                    break
                if flag == 0x01:
                    comp_size, raw_size = struct.unpack("<QQ", fh.read(16))
                    comp_bytes = fh.read(comp_size)
                    index_bytes = zlib.decompress(comp_bytes)
                    break
                raise ExtractionError(
                    f"Unsupported XP3 index flag {flag:#x} in {xp3_path.name}; "
                    "archive header may be obfuscated (extract with GARbro/KrkrExtract and use --from-extracted)."
                )
            else:
                raise ExtractionError(f"XP3 index chain too deep in {xp3_path.name}")
    except (OSError, struct.error, zlib.error) as exc:
        raise ExtractionError(
            f"Failed reading XP3 index in {xp3_path.name}: {exc}. "
            "Use GARbro or KrkrExtract and pass --from-extracted."
        ) from exc

    entries: list[Xp3Entry] = []
    pos = 0
    total_len = len(index_bytes)
    while pos + 12 <= total_len:
        chunk_id = index_bytes[pos : pos + 4]
        chunk_size = struct.unpack_from("<Q", index_bytes, pos + 4)[0]
        pos += 12
        chunk_end = pos + chunk_size
        if chunk_end > total_len:
            break

        if chunk_id == b"File":
            sub_pos = pos
            name = ""
            flags = 0
            orig_size = 0
            arch_size = 0
            segments: list[Xp3Segment] = []

            while sub_pos + 12 <= chunk_end:
                sub_id = index_bytes[sub_pos : sub_pos + 4]
                sub_size = struct.unpack_from("<Q", index_bytes, sub_pos + 4)[0]
                sub_pos += 12
                sub_end = sub_pos + sub_size
                if sub_end > chunk_end:
                    break
                sub_data = index_bytes[sub_pos:sub_end]

                if sub_id == b"info" and len(sub_data) >= 22:
                    flags, orig_size, arch_size, name_len = struct.unpack_from(
                        "<IQQH", sub_data, 0
                    )
                    raw_name = sub_data[22 : 22 + name_len * 2]
                    name = raw_name.decode("utf-16-le", errors="replace").replace("\\", "/")
                elif need_segments and sub_id == b"segm":
                    for off in range(0, len(sub_data) - 27, 28):
                        s_flags, start, s_orig, s_arch = struct.unpack_from(
                            "<IQQQ", sub_data, off
                        )
                        segments.append(
                            Xp3Segment(
                                compressed=bool(s_flags & 1),
                                start=start,
                                orig_size=s_orig,
                                arch_size=s_arch,
                            )
                        )
                sub_pos = sub_end

            if name:
                entries.append(
                    Xp3Entry(
                        name=name.lstrip("/"),
                        flags=flags,
                        orig_size=orig_size,
                        arch_size=arch_size,
                        segments=segments,
                    )
                )
        pos = chunk_end

    return entries


def xp3_list_names(xp3_path: Path) -> list[str]:
    """Return file names in an unencrypted XP3 archive, or [] if encrypted/unreadable."""
    try:
        return [e.name for e in _read_xp3_entries(xp3_path, need_segments=False)]
    except ExtractionError:
        return []


def sort_xp3_archives(xp3s: list[Path]) -> list[Path]:
    """Order XP3 archives so base packs come first and patch packs overwrite them."""

    def _key(p: Path) -> tuple[int, str]:
        low = p.name.lower()
        if _PATCH_NUM_RE.match(low):
            return (1, low)
        if low.startswith("patch"):
            return (2, low)
        return (0, low)

    return sorted(xp3s, key=_key)


def _looks_like_valid_script(name: str, payload: bytes) -> bool:
    low = name.lower()
    if low.endswith(".scn"):
        return payload.startswith((b"PSB\x00", b"mdf\x00"))
    if low.endswith((".ks", ".tjs", ".txt", ".json")):
        if not payload:
            return True
        sample = decode_bytes(payload[:4096])
        if not sample:
            return True
        bad = sum(
            1
            for ch in sample
            if (ord(ch) < 32 and ch not in "\t\r\n\x0c") or ch == "\ufffd"
        )
        return (bad / len(sample)) < 0.05
    return True


def extract_xp3_scripts(
    xp3_path: Path,
    dest_dir: Path,
    extensions: tuple[str, ...],
    *,
    seen_by_basename: dict[str, Path] | None = None,
) -> tuple[int, int]:
    """Extract matching script files from an unencrypted XP3 archive.

    Returns (extracted_count, encrypted_skipped_count).
    """
    entries = _read_xp3_entries(xp3_path)
    extracted = 0
    encrypted = 0

    with xp3_path.open("rb") as fh:
        for entry in entries:
            low = entry.name.lower()
            if not low.endswith(extensions):
                continue
            if "$$$" in entry.name or len(Path(entry.name).name) > 180:
                continue

            safe_parts = [p for p in entry.name.split("/") if p and p not in (".", "..")]
            if not safe_parts:
                continue

            chunks: list[bytes] = []
            try:
                for seg in entry.segments:
                    fh.seek(seg.start)
                    raw = fh.read(seg.arch_size)
                    if seg.compressed:
                        raw = zlib.decompress(raw)
                    chunks.append(raw)
            except zlib.error as exc:
                if entry.flags & 0x80000000:
                    encrypted += 1
                    continue
                raise ExtractionError(
                    f"Failed decompressing {entry.name} in {xp3_path.name}: {exc}. "
                    "This XP3 may use cxdec/custom encryption—unpack with GARbro or KrkrExtract and use --from-extracted."
                ) from exc
            except OSError as exc:
                raise ExtractionError(
                    f"Failed reading {entry.name} in {xp3_path.name}: {exc}."
                ) from exc

            payload = b"".join(chunks)
            if not _looks_like_valid_script(entry.name, payload):
                encrypted += 1
                continue

            out_path = dest_dir / Path(*safe_parts)
            if seen_by_basename is not None:
                base_key = Path(entry.name).name.lower()
                prev = seen_by_basename.get(base_key)
                if prev is not None and prev != out_path and prev.exists():
                    prev.unlink()
                seen_by_basename[base_key] = out_path

            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1

    return extracted, encrypted


def find_kirikiri_warnings(ctx: ScanContext, *, check_pe_cxdec: bool = True) -> list[str]:
    """Check for Kirikiri .tpm plugins or cxdec indicators that often block static unpacking."""
    warnings: list[str] = []
    tpms = ctx.find_by_ext(".tpm")
    if tpms:
        names = ", ".join(p.name for p in tpms[:4])
        warnings.append(
            f"Kirikiri plugin(s) detected ({names}); archive may use custom encryption "
            "(use KrkrExtract/GARbro + --from-extracted if extraction fails)."
        )
    if check_pe_cxdec and ctx.find_pe_markers([b"cxdec"]):
        warnings.append(
            "cxdec encryption marker detected; if automatic XP3 extraction fails, "
            "dump scripts with KrkrExtract/GARbro and pass --from-extracted."
        )
    return warnings

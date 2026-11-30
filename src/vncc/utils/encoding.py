"""Encoding detection and safe text reading helpers for Japanese VN scripts."""

from __future__ import annotations

from pathlib import Path


def _looks_like_utf16le(data: bytes) -> bool:
    """Heuristic for BOM-less UTF-16LE buffers common in Windows VN engines."""
    if len(data) < 4 or len(data) % 2 != 0:
        return False
    sample = data[: min(len(data), 4096)]
    odd_bytes = sample[1::2]
    even_bytes = sample[0::2]
    if not odd_bytes:
        return False
    odd_nul_ratio = odd_bytes.count(0) / len(odd_bytes)
    even_nul_ratio = even_bytes.count(0) / len(even_bytes)
    return odd_nul_ratio > 0.30 and even_nul_ratio < 0.10


def decode_bytes(data: bytes) -> str:
    """Decode raw script bytes using BOMs, UTF-8, CP932, or UTF-16LE heuristics."""
    if not data:
        return ""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")

    if _looks_like_utf16le(data):
        try:
            return data.decode("utf-16-le", errors="strict")
        except UnicodeDecodeError:
            return data.decode("utf-16-le", errors="replace")

    for codec in ("utf-8", "cp932"):
        try:
            return data.decode(codec, errors="strict")
        except UnicodeDecodeError:
            pass

    return data.decode("cp932", errors="replace")


def read_text_file(path: Path) -> str:
    """Read a text file with VN-aware encoding detection."""
    return decode_bytes(path.read_bytes())

"""Single-pass directory scanner and lightweight PE inspection."""

from __future__ import annotations

from collections import defaultdict
from fnmatch import fnmatch
import os
from pathlib import Path
from typing import Iterable


class ScanContext:
    """Cached directory index and PE binary string scanner for a VN directory."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.rel_files: list[str] = []
        self.lower_to_rel: dict[str, str] = {}
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.by_ext: dict[str, list[str]] = defaultdict(list)
        self.top_dirs: set[str] = set()
        self.exe_files: list[str] = []
        self._magic_cache: dict[tuple[str, int], bytes] = {}
        self._pe_cache: dict[bytes, bool] = {}

        if not self.root.is_dir():
            return

        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(
                d for d in dirnames if d not in {".git", "__pycache__"}
            )
            rel_dir = os.path.relpath(dirpath, self.root)
            if rel_dir == ".":
                for d in dirnames:
                    self.top_dirs.add(d.lower())

            for fname in sorted(filenames):
                if rel_dir == ".":
                    rel = fname
                else:
                    rel = f"{rel_dir.replace(os.sep, '/')}/{fname}"
                low_rel = rel.lower()
                low_name = fname.lower()
                self.rel_files.append(rel)
                self.lower_to_rel[low_rel] = rel
                self.by_name[low_name].append(rel)

                suffix = Path(low_name).suffix
                if suffix:
                    self.by_ext[suffix].append(rel)
                if suffix in {".exe", ".dll"}:
                    self.exe_files.append(rel)

    def path_for(self, rel_path: str) -> Path:
        actual = self.lower_to_rel.get(rel_path.replace("\\", "/").lower(), rel_path)
        return self.root / actual

    def has_file(self, rel_path: str) -> bool:
        return rel_path.replace("\\", "/").lower() in self.lower_to_rel

    def has_name(self, filename: str) -> bool:
        return filename.lower() in self.by_name

    def find_by_name(self, filename: str) -> list[Path]:
        return [self.root / rel for rel in self.by_name.get(filename.lower(), ())]

    def find_by_ext(self, ext: str) -> list[Path]:
        norm = ext.lower() if ext.startswith(".") else f".{ext.lower()}"
        return [self.root / rel for rel in self.by_ext.get(norm, ())]

    def glob_rel(self, pattern: str) -> list[Path]:
        low_pat = pattern.replace("\\", "/").lower()
        return [
            self.root / rel
            for low_rel, rel in self.lower_to_rel.items()
            if fnmatch(low_rel, low_pat)
        ]

    def peek_magic(self, rel_or_path: str | Path, size: int = 32) -> bytes:
        if isinstance(rel_or_path, Path):
            try:
                rel = rel_or_path.resolve().relative_to(self.root).as_posix()
            except ValueError:
                rel = str(rel_or_path)
            target = rel_or_path
        else:
            rel = rel_or_path.replace("\\", "/")
            target = self.path_for(rel)

        key = (rel.lower(), size)
        if key in self._magic_cache:
            return self._magic_cache[key]
        try:
            with target.open("rb") as fh:
                data = fh.read(size)
        except OSError:
            data = b""
        self._magic_cache[key] = data
        return data

    def find_pe_markers(
        self, patterns: Iterable[bytes], max_bytes_per_file: int = 4 * 1024 * 1024
    ) -> set[bytes]:
        """Scan .exe and .dll files in bounded chunks for byte markers."""
        pattern_list = list(patterns)
        found: set[bytes] = set()
        remaining: list[bytes] = []
        for pat in pattern_list:
            if pat in self._pe_cache:
                if self._pe_cache[pat]:
                    found.add(pat)
            else:
                remaining.append(pat)

        if not remaining or not self.exe_files:
            return found

        # Prefer scanning .exe files before .dll files.
        ordered = sorted(
            self.exe_files,
            key=lambda p: (0 if p.lower().endswith(".exe") else 1, p.lower()),
        )
        chunk_size = 1024 * 1024
        max_pat_len = max((len(p) for p in remaining), default=1)
        overlap = max(max_pat_len - 1, 64)

        for rel in ordered:
            if not remaining:
                break
            target = self.root / rel
            try:
                with target.open("rb") as fh:
                    bytes_read = 0
                    tail = b""
                    while bytes_read < max_bytes_per_file:
                        chunk = fh.read(min(chunk_size, max_bytes_per_file - bytes_read))
                        if not chunk:
                            break
                        bytes_read += len(chunk)
                        buf = tail + chunk
                        still_missing: list[bytes] = []
                        for pat in remaining:
                            if pat in buf:
                                found.add(pat)
                                self._pe_cache[pat] = True
                            else:
                                still_missing.append(pat)
                        remaining = still_missing
                        if not remaining:
                            break
                        tail = buf[-overlap:] if len(buf) > overlap else buf
            except OSError:
                continue

        for pat in remaining:
            self._pe_cache[pat] = False
        return found

"""Artemis Engine plugin (.pfs PF6/PF8 unpacker + .ast Lua table parser)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
from typing import Any, BinaryIO

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes, read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.parallel import parallel_map_ordered
from vncc.utils.scan import ScanContext

_SCRIPT_EXTS = (".ast", ".lua")
_NON_JA_LANGS = frozenset({"en", "cn", "zh", "ko", "tw", "es", "fr", "de", "ru"})
_IGNORED_INLINE_TAGS = frozenset(
    {
        "ruby",
        "/ruby",
        "rt2",
        "wait",
        "ex",
        "exfont",
        "/exfont",
        "font",
        "/font",
        "savetitle",
    }
)
_LUA_WS_RE = re.compile(r"[ \t\r\n]+")
_LUA_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LUA_NUM_RE = re.compile(r"-?[0-9A-Za-z.]+")
_LUA_DQ_PLAIN_RE = re.compile(r'[^"\\]+')
_LUA_SQ_PLAIN_RE = re.compile(r"[^'\\]+")


class _LuaTable:
    """Lightweight representation of a Lua table preserving list items and key-values."""

    __slots__ = ("items", "kv")

    def __init__(self) -> None:
        self.items: list[Any] = []
        self.kv: dict[Any, Any] = {}


class _LuaParser:
    """Safe recursive-descent parser for Artemis .ast Lua data files (no eval)."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0

    def _skip_ws_and_comments(self) -> None:
        text = self.text
        n = self.n
        while self.pos < n:
            m_ws = _LUA_WS_RE.match(text, self.pos)
            if m_ws:
                self.pos = m_ws.end()
                if self.pos >= n:
                    break
            if text.startswith("--", self.pos):
                self.pos += 2
                long_eq = self._match_long_bracket_open()
                if long_eq is not None:
                    self._read_long_bracket(long_eq)
                else:
                    nl = text.find("\n", self.pos)
                    self.pos = n if nl == -1 else nl + 1
                continue
            break

    def _match_long_bracket_open(self) -> int | None:
        if self.pos >= self.n or self.text[self.pos] != "[":
            return None
        j = self.pos + 1
        while j < self.n and self.text[j] == "=":
            j += 1
        if j < self.n and self.text[j] == "[":
            eq_count = j - (self.pos + 1)
            self.pos = j + 1
            return eq_count
        return None

    def _read_long_bracket(self, eq_count: int) -> str:
        if self.pos < self.n and self.text[self.pos] == "\n":
            self.pos += 1
        elif self.text.startswith("\r\n", self.pos):
            self.pos += 2
        closing = "]" + ("=" * eq_count) + "]"
        end = self.text.find(closing, self.pos)
        if end == -1:
            val = self.text[self.pos :]
            self.pos = self.n
            return val
        val = self.text[self.pos : end]
        self.pos = end + len(closing)
        return val

    def _read_quoted_string(self, quote: str) -> str:
        text = self.text
        n = self.n
        pos = self.pos + 1
        if pos < n and text[pos] == quote:
            self.pos = pos + 1
            return ""
        plain_re = _LUA_DQ_PLAIN_RE if quote == '"' else _LUA_SQ_PLAIN_RE
        m = plain_re.match(text, pos)
        if m is not None:
            end = m.end()
            if end < n and text[end] == quote:
                self.pos = end + 1
                return m.group(0)

        out: list[str] = []
        self.pos = pos
        while self.pos < n:
            m_plain = plain_re.match(text, self.pos)
            if m_plain is not None:
                out.append(m_plain.group(0))
                self.pos = m_plain.end()
                if self.pos >= n:
                    break
            ch = text[self.pos]
            if ch == quote:
                self.pos += 1
                break
            if ch != "\\":
                out.append(ch)
                self.pos += 1
                continue
            self.pos += 1
            if self.pos >= n:
                break
            esc = text[self.pos]
            self.pos += 1
            if esc == "n":
                out.append("\n")
            elif esc == "r":
                out.append("\r")
            elif esc == "t":
                out.append("\t")
            elif esc == "a":
                out.append("\a")
            elif esc == "b":
                out.append("\b")
            elif esc == "f":
                out.append("\f")
            elif esc == "v":
                out.append("\v")
            elif esc in ("\\", '"', "'", "\n"):
                out.append(esc)
            elif esc == "x" and self.pos + 2 <= n:
                hx = text[self.pos : self.pos + 2]
                if re.fullmatch(r"[0-9A-Fa-f]{2}", hx):
                    out.append(chr(int(hx, 16)))
                    self.pos += 2
                else:
                    out.append("x")
            elif esc.isdigit():
                digits = esc
                for _ in range(2):
                    if self.pos < n and text[self.pos].isdigit():
                        digits += text[self.pos]
                        self.pos += 1
                    else:
                        break
                out.append(chr(int(digits) & 0xFF))
            else:
                out.append(esc)
        return "".join(out)

    def _read_identifier(self) -> str:
        m = _LUA_IDENT_RE.match(self.text, self.pos)
        if m is not None:
            self.pos = m.end()
            return m.group(0)
        return ""

    def _read_number(self) -> float | int:
        m = _LUA_NUM_RE.match(self.text, self.pos)
        if m is None:
            return 0
        self.pos = m.end()
        token = m.group(0)
        try:
            if token.lower().startswith(("0x", "-0x")):
                return int(token, 16)
            if "." in token or "e" in token.lower():
                return float(token)
            return int(token)
        except ValueError:
            return 0

    def parse_value(self) -> Any:
        self._skip_ws_and_comments()
        if self.pos >= self.n:
            return None
        ch = self.text[self.pos]
        if ch == "{":
            return self.parse_table()
        if ch in ('"', "'"):
            return self._read_quoted_string(ch)
        if ch == "[":
            eq = self._match_long_bracket_open()
            if eq is not None:
                return self._read_long_bracket(eq)
        if ch.isdigit() or (
            ch == "-" and self.pos + 1 < self.n and self.text[self.pos + 1].isdigit()
        ):
            return self._read_number()
        if ch.isalpha() or ch == "_":
            ident = self._read_identifier()
            if ident == "true":
                return True
            if ident == "false":
                return False
            if ident == "nil":
                return None
            return ident
        self.pos += 1
        return None

    def parse_table(self) -> _LuaTable:
        tbl = _LuaTable()
        self.pos += 1  # consume '{'
        while self.pos < self.n:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                break
            if self.text[self.pos] == "}":
                self.pos += 1
                break
            if self.text[self.pos] in (",", ";"):
                self.pos += 1
                continue

            saved = self.pos
            # Case 1: [key] = value
            if self.text[self.pos] == "[":
                eq = self._match_long_bracket_open()
                if eq is not None:
                    val = self._read_long_bracket(eq)
                    tbl.items.append(val)
                    continue
                self.pos += 1
                key = self.parse_value()
                self._skip_ws_and_comments()
                if self.pos < self.n and self.text[self.pos] == "]":
                    self.pos += 1
                self._skip_ws_and_comments()
                if self.pos < self.n and self.text[self.pos] == "=":
                    self.pos += 1
                    val = self.parse_value()
                    tbl.kv[key] = val
                    continue
                self.pos = saved

            # Case 2: ident = value
            if self.text[self.pos].isalpha() or self.text[self.pos] == "_":
                ident = self._read_identifier()
                self._skip_ws_and_comments()
                if self.pos < self.n and self.text[self.pos] == "=":
                    self.pos += 1
                    val = self.parse_value()
                    tbl.kv[ident] = val
                    continue
                self.pos = saved

            # Case 3: positional value
            val = self.parse_value()
            if val is not None:
                tbl.items.append(val)
        return tbl

    def parse_root(self) -> dict[str, Any]:
        assignments: dict[str, Any] = {}
        while self.pos < self.n:
            self._skip_ws_and_comments()
            if self.pos >= self.n:
                break
            ch = self.text[self.pos]
            if ch.isalpha() or ch == "_":
                ident = self._read_identifier()
                self._skip_ws_and_comments()
                if self.pos < self.n and self.text[self.pos] == "=":
                    self.pos += 1
                    assignments[ident] = self.parse_value()
                    continue
            self.pos += 1
        return assignments


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key or not data:
        return data
    n = len(data)
    klen = len(key)
    full_key = (key * ((n // klen) + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(full_key, "little")).to_bytes(
        n, "little"
    )


def _is_standalone_pfs(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(3) in (b"pf6", b"pf8")
    except OSError:
        return False


def _pfs_overlay_sort_key(path: Path) -> tuple[str, str, int, int]:
    low = path.name.lower()
    m = re.match(r"^(.*\.pfs)\.(\d{3})$", low)
    if m:
        return (str(path.parent).lower(), m.group(1), 1, int(m.group(2)))
    return (str(path.parent).lower(), low, 0, -1)


def _unpack_pfs_archive(pfs_path: Path, dest_dir: Path) -> int:
    """Unpack PF6/PF8 .pfs archive (including raw byte-split continuation volumes)."""
    volumes = [pfs_path]
    base_name = pfs_path.name
    if re.search(r"\.\d{3}$", base_name):
        stem_part, idx_str = base_name.rsplit(".", 1)
        idx = int(idx_str) + 1
        while True:
            nxt = pfs_path.with_name(f"{stem_part}.{idx:03d}")
            if not nxt.is_file() or _is_standalone_pfs(nxt):
                break
            volumes.append(nxt)
            idx += 1
    else:
        idx = 0
        while True:
            nxt = pfs_path.with_name(f"{base_name}.{idx:03d}")
            if not nxt.is_file() or _is_standalone_pfs(nxt):
                break
            volumes.append(nxt)
            idx += 1

    with pfs_path.open("rb") as fh:
        head7 = fh.read(7)
        if len(head7) < 7:
            raise ExtractionError(f"Truncated PFS archive: {pfs_path.name}")

        magic = head7[:3]
        if magic not in (b"pf6", b"pf8"):
            raise ExtractionError(
                f"Unsupported PFS version {magic!r} in {pfs_path.name}; unpack externally and pass --from-extracted."
            )

        try:
            index_size = struct.unpack_from("<I", head7, 3)[0]
            index_bytes = fh.read(index_size)
            if len(index_bytes) < index_size:
                raise ExtractionError(f"Corrupt PFS index size in {pfs_path.name}")
            xor_key = hashlib.sha1(index_bytes).digest() if magic == b"pf8" else b""

            count = struct.unpack_from("<I", index_bytes, 0)[0]
            pos = 4
            entries: list[tuple[str, int, int]] = []
            for _ in range(count):
                (name_len,) = struct.unpack_from("<I", index_bytes, pos)
                pos += 4
                raw_name = index_bytes[pos : pos + name_len]
                pos += name_len
                _reserved, offset, size = struct.unpack_from("<III", index_bytes, pos)
                pos += 12
                rel_name = decode_bytes(raw_name).replace("\\", "/").lstrip("/")
                entries.append((rel_name, offset, size))
        except (struct.error, IndexError) as exc:
            raise ExtractionError(f"Failed to parse PFS index in {pfs_path.name}: {exc}") from exc

    volume_sizes = [v.stat().st_size for v in volumes]
    extracted = 0
    vol_handles: dict[int, BinaryIO] = {}
    try:
        for rel_name, offset, size in entries:
            if not rel_name.lower().endswith(_SCRIPT_EXTS):
                continue
            safe_rel = Path(*[p for p in rel_name.split("/") if p and p not in (".", "..")])
            if not safe_rel.parts:
                continue

            remaining = size
            cur_offset = offset
            chunks: list[bytes] = []
            for vol_idx, (vol_path, vol_size) in enumerate(zip(volumes, volume_sizes)):
                if cur_offset >= vol_size:
                    cur_offset -= vol_size
                    continue
                to_read = min(remaining, vol_size - cur_offset)
                vfh = vol_handles.get(vol_idx)
                if vfh is None:
                    vfh = vol_path.open("rb")
                    vol_handles[vol_idx] = vfh
                vfh.seek(cur_offset)
                chunks.append(vfh.read(to_read))
                remaining -= to_read
                cur_offset = 0
                if remaining <= 0:
                    break

            if remaining > 0:
                raise ExtractionError(
                    f"Missing multi-volume data while reading {rel_name} from {pfs_path.name}"
                )

            payload = _xor_bytes(b"".join(chunks), xor_key)
            out_path = dest_dir / safe_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            extracted += 1
    finally:
        for vfh in vol_handles.values():
            try:
                vfh.close()
            except OSError:
                pass

    return extracted


class ArtemisPlugin(EnginePlugin):
    engine_id = "artemis"
    display_name = "Artemis Engine"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        pfs_candidates = [
            ctx.root / rel
            for rel in ctx.rel_files
            if rel.lower().endswith(".pfs") or rel.lower().endswith(".pfs.000")
        ]
        for pfs in pfs_candidates:
            magic = ctx.peek_magic(pfs, 4)
            if magic[:3] in (b"pf8", b"pf6"):
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.97,
                    reason=f"Found Artemis PFS archive ({pfs.name}, {magic[:3].decode('ascii')})",
                )
        if pfs_candidates:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.88,
                reason=f"Found .pfs archive ({pfs_candidates[0].name})",
            )

        markers = ctx.find_pe_markers([b"Artemis", b"artemis.ini"])
        if markers:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.80,
                reason="Found Artemis marker in executable",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.rglob("*.ast"))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        archives = [
            ctx.root / rel
            for rel in ctx.rel_files
            if re.search(r"\.pfs(?:\.\d{3})?$", rel, re.IGNORECASE)
        ]
        extracted_total = 0
        for arc in sorted(archives, key=_pfs_overlay_sort_key):
            magic = ctx.peek_magic(arc, 4)[:3]
            if magic in (b"pf6", b"pf8"):
                extracted_total += _unpack_pfs_archive(arc, work_dir)

        if extracted_total == 0:
            # Check for loose .ast files on disk.
            loose_ast = [ctx.root / rel for rel in ctx.rel_files if rel.lower().endswith(".ast")]
            if loose_ast:
                return game_dir
            raise ExtractionError(
                f"No .ast scripts extracted from Artemis archives in {game_dir}."
            )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        ast_files = sorted(script_dir.rglob("*.ast"))
        if not ast_files:
            return ParseResult(warnings=[f"No .ast files found in {script_dir}"])

        ast_jobs = [
            (ast_path, (rel := ast_path.relative_to(script_dir).as_posix()), is_extra_script(rel))
            for ast_path in ast_files
        ]
        weights = [ast_path.stat().st_size for ast_path in ast_files]
        batch_results = parallel_map_ordered(
            _parse_ast_batch,
            ast_jobs,
            weights=weights,
            min_items=8,
            min_total_weight=512 * 1024,
        )

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []
        for file_units, file_skipped, warning in batch_results:
            if warning is not None:
                warnings.append(warning)
                continue
            units.extend(file_units)
            skipped.extend(file_skipped)

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

    def _extract_ast_table(
        self,
        ast_tbl: _LuaTable,
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
    ) -> None:
        # Artemis v1 stores dialogue entries in top-level ast.text = { [1]={...}, ... }.
        top_text = ast_tbl.kv.get("text")
        if isinstance(top_text, _LuaTable):
            int_entries = [
                v
                for k, v in sorted(
                    ((k, v) for k, v in top_text.kv.items() if isinstance(k, int)),
                    key=lambda kv: kv[0],
                )
            ]
            other_entries = [
                v for k, v in top_text.kv.items() if not isinstance(k, int)
            ]
            for entry in int_entries + other_entries + list(top_text.items):
                if not isinstance(entry, _LuaTable):
                    continue
                outer_spk = self._extract_speaker_name(entry.kv.get("name"))
                if outer_spk:
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="speaker",
                            text=outer_spk,
                            speaker=outer_spk,
                            is_extra=extra,
                        )
                    )
                if "ja" in entry.kv:
                    self._extract_text_branch(
                        entry.kv["ja"],
                        rel,
                        extra,
                        units,
                        skipped,
                        inherited_speaker=outer_spk,
                    )
                    for lang_key, branch in entry.kv.items():
                        if isinstance(lang_key, str) and lang_key.lower() in _NON_JA_LANGS:
                            self._log_non_ja_branch(branch, rel, lang_key.lower(), skipped)
                elif entry.items:
                    self._extract_text_branch(
                        entry,
                        rel,
                        extra,
                        units,
                        skipped,
                        inherited_speaker=outer_spk,
                    )
                sel_val = entry.kv.get("select")
                if isinstance(sel_val, _LuaTable):
                    self._extract_select(sel_val, rel, extra, units)

        # Artemis v2 blocks live in kv (block_00000 = {...}) or items.
        blocks: list[Any] = list(ast_tbl.items) + [
            v for k, v in ast_tbl.kv.items() if k != "text"
        ]
        for block in blocks:
            if not isinstance(block, _LuaTable):
                continue

            text_val = block.kv.get("text")
            if isinstance(text_val, _LuaTable):
                if "ja" in text_val.kv:
                    self._extract_text_branch(text_val.kv["ja"], rel, extra, units, skipped)
                    for lang_key, branch in text_val.kv.items():
                        if isinstance(lang_key, str) and lang_key.lower() in _NON_JA_LANGS:
                            self._log_non_ja_branch(branch, rel, lang_key.lower(), skipped)
                else:
                    self._extract_text_branch(text_val, rel, extra, units, skipped)

            select_val = block.kv.get("select")
            if isinstance(select_val, _LuaTable):
                self._extract_select(select_val, rel, extra, units)

            for item in block.items:
                if isinstance(item, _LuaTable) and item.items and item.items[0] == "select":
                    self._extract_select(item, rel, extra, units)

    def _extract_text_branch(
        self,
        branch: Any,
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
        *,
        inherited_speaker: str | None = None,
    ) -> None:
        if not isinstance(branch, _LuaTable):
            return

        # A branch is either a list of sub-entries ({{name=..., "..."}}), or directly a sub-entry.
        entries = branch.items if branch.items and all(isinstance(x, _LuaTable) for x in branch.items) else [branch]
        for entry in entries:
            if not isinstance(entry, _LuaTable):
                continue
            own_speaker = self._extract_speaker_name(entry.kv.get("name"))
            if own_speaker:
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="speaker",
                        text=own_speaker,
                        speaker=own_speaker,
                        is_extra=extra,
                    )
                )
            speaker = own_speaker or inherited_speaker

            buf: list[str] = []
            self._collect_inline_text(entry, buf, rel, skipped)
            joined = "".join(buf).strip()
            if joined and has_japanese(joined):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind="dialogue" if speaker else "narration",
                        text=joined,
                        speaker=speaker,
                        is_extra=extra,
                    )
                )

    def _extract_speaker_name(self, name_obj: Any) -> str | None:
        if isinstance(name_obj, str):
            s = name_obj.strip()
            return s or None
        if isinstance(name_obj, _LuaTable):
            for key in ("ja", "name"):
                v = name_obj.kv.get(key)
                if isinstance(v, str) and v.strip():
                    return v.strip()
            for item in name_obj.items:
                if isinstance(item, str) and item.strip():
                    return item.strip()
        return None

    def _collect_inline_text(
        self,
        node: _LuaTable,
        buf: list[str],
        rel: str,
        skipped: list[SkippedUnit],
    ) -> None:
        # Inline tags like {"ruby", text="かんじ"} or {"/ruby"} or {"rt2"}
        if node.items and isinstance(node.items[0], str) and node.items[0] in _IGNORED_INLINE_TAGS:
            if node.items[0] == "ruby":
                ruby_txt = node.kv.get("text")
                if isinstance(ruby_txt, str) and has_japanese(ruby_txt):
                    skipped.append(
                        SkippedUnit(source_file=rel, text=ruby_txt, reason="artemis_ruby")
                    )
            return

        for item in node.items:
            if isinstance(item, str):
                buf.append(item)
            elif isinstance(item, _LuaTable):
                self._collect_inline_text(item, buf, rel, skipped)

    def _extract_select(
        self,
        select_tbl: _LuaTable,
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
    ) -> None:
        target = select_tbl.kv.get("ja", select_tbl)
        if not isinstance(target, _LuaTable):
            return
        for item in target.items:
            if isinstance(item, str):
                if item.strip() and has_japanese(item):
                    units.append(
                        ScriptUnit(source_file=rel, kind="choice", text=item.strip(), is_extra=extra)
                    )
            elif isinstance(item, _LuaTable):
                for sub in item.items:
                    if isinstance(sub, str) and sub.strip() and has_japanese(sub):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="choice",
                                text=sub.strip(),
                                is_extra=extra,
                            )
                        )
                        break
                txt = item.kv.get("text")
                if isinstance(txt, str) and txt.strip() and has_japanese(txt):
                    units.append(
                        ScriptUnit(source_file=rel, kind="choice", text=txt.strip(), is_extra=extra)
                    )

    def _log_non_ja_branch(
        self,
        branch: Any,
        rel: str,
        lang: str,
        skipped: list[SkippedUnit],
    ) -> None:
        if isinstance(branch, str):
            if has_japanese(branch):
                skipped.append(SkippedUnit(rel, branch, f"non_ja_{lang}"))
            return
        if isinstance(branch, _LuaTable):
            for v in branch.items:
                self._log_non_ja_branch(v, rel, lang, skipped)
            for k, v in branch.kv.items():
                if k != "name":
                    self._log_non_ja_branch(v, rel, lang, skipped)


def _parse_ast_batch(
    batch: list[tuple[Path, str, bool]],
) -> list[tuple[list[ScriptUnit], list[SkippedUnit], str | None]]:
    """Parse a batch of Artemis ``.ast`` files in a worker process."""
    plugin = ArtemisPlugin()
    results: list[tuple[list[ScriptUnit], list[SkippedUnit], str | None]] = []
    for ast_path, rel, extra in batch:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        try:
            content = read_text_file(ast_path)
            root = _LuaParser(content).parse_root()
        except Exception as exc:
            results.append((units, skipped, f"Failed parsing {rel}: {exc}"))
            continue

        ast_tbl = root.get("ast")
        if isinstance(ast_tbl, _LuaTable):
            plugin._extract_ast_table(ast_tbl, rel, extra, units, skipped)
        results.append((units, skipped, None))
    return results


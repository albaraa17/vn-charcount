"""Kirikiri PSB / FreeMote (.scn / mdf / .scn.json) plugin."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
from typing import Any
import zlib

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.engines.kirikiri_common import (
    extract_xp3_scripts,
    find_kirikiri_warnings,
    is_media_xp3,
    sort_xp3_archives,
    xp3_list_names,
)
from vncc.models import (
    DetectResult,
    ExtractionError,
    ParseResult,
    ScriptUnit,
    SkippedUnit,
    ToolStatus,
)
from vncc.utils.extra import is_extra_script
from vncc.utils.parallel import parallel_map_ordered
from vncc.utils.scan import ScanContext
from vncc.utils.subprocess import find_tool, run_tool

_EMOTE_CTRL_RE = re.compile(r"%[^;\s]*;")
_ROOT_TEXT_KEYS = frozenset({"scenes", "texts", "selects", "list"})
_SCENE_TEXT_KEYS = frozenset({"texts", "selects"})


def _read_psb_int_array(buf: bytes, pos: int) -> tuple[list[int], int]:
    if pos >= len(buf):
        raise ExtractionError("Unexpected EOF reading PSB int array")
    t = buf[pos]
    if not (0x0D <= t <= 0x10):
        raise ExtractionError(f"Invalid PSB int-array count tag {t:#x} at offset {pos}")
    pos += 1
    cnt_len = t - 0x0C
    cnt = int.from_bytes(buf[pos : pos + cnt_len], "little", signed=False)
    pos += cnt_len
    if pos >= len(buf):
        raise ExtractionError("Unexpected EOF reading PSB int-array element width")
    et = buf[pos]
    if not (0x0D <= et <= 0x10):
        raise ExtractionError(f"Invalid PSB int-array element tag {et:#x} at offset {pos}")
    pos += 1
    elen = et - 0x0C
    end = pos + cnt * elen
    if end > len(buf):
        raise ExtractionError("PSB int-array extends past end of buffer")
    if elen == 1:
        return list(buf[pos:end]), end
    if elen == 2:
        return list(struct.unpack_from(f"<{cnt}H", buf, pos)), end
    if elen == 4:
        return list(struct.unpack_from(f"<{cnt}I", buf, pos)), end
    arr = [
        int.from_bytes(buf[pos + i * elen : pos + (i + 1) * elen], "little", signed=False)
        for i in range(cnt)
    ]
    return arr, end


def parse_psb_bytes(data: bytes, *, text_only: bool = False) -> dict[str, Any]:
    """Decode an unencrypted binary PSB (.scn / mdf-wrapped PSB) into a Python dict."""
    try:
        if data[:4] == b"mdf\x00":
            if len(data) < 8:
                raise ExtractionError("Truncated mdf PSB header")
            _uncomp_size = struct.unpack_from("<I", data, 4)[0]
            data = zlib.decompress(data[8:])

        if len(data) < 40 or data[:4] != b"PSB\x00":
            raise ExtractionError("Not a valid PSB\\0 binary file")

        (
            _magic,
            _version,
            encrypt,
            _header_len,
            off_names,
            off_strs,
            off_strs_data,
            _off_co,
            _off_cl,
            _off_cd,
            off_entries,
        ) = struct.unpack_from("<4sHHIIIIIIII", data, 0)

        if encrypt != 0:
            raise ExtractionError(
                "PSB file is internally encrypted; decompile with FreeMote/PsbDecompile and pass --from-extracted."
            )

        offsets, p1 = _read_psb_int_array(data, off_names)
        tree, p2 = _read_psb_int_array(data, p1)
        tails, _ = _read_psb_int_array(data, p2)

        names: list[str] = []
        for t_idx in tails:
            chars: list[int] = []
            cur = t_idx
            while cur != 0:
                par = tree[cur]
                chars.append(cur - offsets[par])
                cur = par
            chars.reverse()
            names.append(bytes(chars).rstrip(b"\x00").decode("utf-8", errors="replace"))

        str_offs, _ = _read_psb_int_array(data, off_strs)
        str_cache: dict[int, str] = {}

        def _get_str(idx: int) -> str:
            cached = str_cache.get(idx)
            if cached is not None:
                return cached
            o = off_strs_data + str_offs[idx]
            end = data.find(b"\x00", o)
            if end == -1:
                end = len(data)
            val = data[o:end].decode("utf-8", errors="replace")
            str_cache[idx] = val
            return val

        def _decode_val(pos: int, filter_mode: str | None = None) -> Any:
            t = data[pos]
            pos += 1
            if t == 0x01:
                return None
            if t == 0x02:
                return False
            if t == 0x03:
                return True
            if t == 0x04:
                return 0
            if 0x05 <= t <= 0x0C:
                n = t - 0x04
                return int.from_bytes(data[pos : pos + n], "little", signed=True)
            if 0x0D <= t <= 0x10:
                arr, _ = _read_psb_int_array(data, pos - 1)
                return arr
            if 0x11 <= t <= 0x14:
                return None
            if 0x15 <= t <= 0x18:
                n = t - 0x14
                idx = int.from_bytes(data[pos : pos + n], "little", signed=False)
                return _get_str(idx)
            if 0x19 <= t <= 0x1C:
                return None
            if t == 0x1D:
                return 0.0
            if t == 0x1E:
                return struct.unpack_from("<f", data, pos)[0]
            if t == 0x1F:
                return struct.unpack_from("<d", data, pos)[0]
            if t == 0x20:
                item_offs, base = _read_psb_int_array(data, pos)
                if text_only and filter_mode == "scenes_list":
                    return [
                        _decode_val(
                            base + o,
                            "scenes_list" if data[base + o] == 0x20 else "scene",
                        )
                        for o in item_offs
                    ]
                return [_decode_val(base + o, None) for o in item_offs]
            if t == 0x21:
                k_ids, p_v = _read_psb_int_array(data, pos)
                v_offs, base = _read_psb_int_array(data, p_v)
                if not text_only or filter_mode not in ("root", "scene"):
                    return {names[k]: _decode_val(base + o, None) for k, o in zip(k_ids, v_offs)}
                allowed = _ROOT_TEXT_KEYS if filter_mode == "root" else _SCENE_TEXT_KEYS
                out: dict[str, Any] = {}
                for k, o in zip(k_ids, v_offs):
                    kname = names[k]
                    if kname in allowed:
                        sub_mode = (
                            "scenes_list" if (filter_mode == "root" and kname == "scenes") else None
                        )
                        out[kname] = _decode_val(base + o, sub_mode)
                return out
            raise ExtractionError(f"Unsupported PSB value tag {t:#x} at offset {pos - 1}")

        root = _decode_val(off_entries, "root" if text_only else None)
        if not isinstance(root, dict):
            raise ExtractionError("PSB root entry is not an object dictionary")
        return root
    except (IndexError, struct.error, zlib.error) as exc:
        raise ExtractionError(f"Failed decoding binary PSB data: {exc}") from exc


def _clean_psb_text(text: str) -> str:
    cleaned = _EMOTE_CTRL_RE.sub("", text)
    cleaned = cleaned.replace("\\n", "\n")
    return cleaned.strip()


def _extract_speaker_str(raw: Any) -> str | None:
    if isinstance(raw, str):
        s = _clean_psb_text(raw)
        return s or None
    if isinstance(raw, list) and raw:
        first = raw[0]
        if isinstance(first, str):
            s = _clean_psb_text(first)
            return s or None
        if isinstance(first, list) and len(first) >= 2 and isinstance(first[1], str):
            s = _clean_psb_text(first[1])
            return s or None
    return None


def _extract_ja_line(raw: Any) -> tuple[str | None, str | None]:
    """Return (optional_speaker_override, ja_text) from a PSB text entry slot."""
    if isinstance(raw, str):
        return None, _clean_psb_text(raw)
    if isinstance(raw, dict):
        for k in ("ja", "jp", "text"):
            v = raw.get(k)
            if isinstance(v, str):
                return None, _clean_psb_text(v)
        return None, None
    if isinstance(raw, list) and raw:
        first = raw[0]
        if isinstance(first, str):
            return None, _clean_psb_text(first)
        if isinstance(first, list):
            spk_override = _extract_speaker_str(first[0]) if len(first) >= 1 else None
            if len(first) >= 2 and isinstance(first[1], str):
                return spk_override, _clean_psb_text(first[1])
            for elem in first:
                if isinstance(elem, str) and has_japanese(elem):
                    return spk_override, _clean_psb_text(elem)
    return None, None


class KirikiriPsbPlugin(EnginePlugin):
    engine_id = "kirikiri_psb"
    display_name = "Kirikiri (PSB / FreeMote .scn)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"))
        if not xp3s and not ctx.find_pe_markers([b"TVP(KIRIKIRI)", b"Kirikiri"]):
            return None

        has_loose_scn = bool(ctx.find_by_ext(".scn"))
        if has_loose_scn:
            warnings = find_kirikiri_warnings(ctx, check_pe_cxdec=False)
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.95,
                reason="Found Kirikiri + Emote/PSB (.scn) indicators",
                warnings=warnings,
            )

        has_emote_dll = ctx.has_name("emotedriver.dll") or ctx.has_name("motionplayer.dll")
        scan_xp3s = [p for p in xp3s if not is_media_xp3(p)] or xp3s

        readable_xp3_count = 0
        has_xp3_scn = False
        has_xp3_ks = False
        for xp3 in scan_xp3s[:8]:
            names = xp3_list_names(xp3)
            if not names:
                continue
            readable_xp3_count += 1
            for name in names:
                low_n = name.lower()
                if low_n.endswith(".scn"):
                    has_xp3_scn = True
                    break
                elif low_n.endswith(".ks"):
                    has_xp3_ks = True
            if has_xp3_scn:
                break

        if has_xp3_scn:
            warnings = find_kirikiri_warnings(ctx, check_pe_cxdec=False)
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.95,
                reason="Found Kirikiri + Emote/PSB (.scn) indicators",
                warnings=warnings,
            )

        if readable_xp3_count > 0 and has_xp3_ks and not has_xp3_scn:
            return None

        if has_emote_dll and readable_xp3_count == 0:
            warnings = find_kirikiri_warnings(ctx)
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.92,
                reason="Found Kirikiri + Emote/motionplayer DLL (encrypted XP3)",
                warnings=warnings,
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        if any(script_dir.rglob("*.scn.json")) or any(script_dir.rglob("*.psb.json")):
            return True
        for scn in list(script_dir.rglob("*.scn"))[:10]:
            try:
                magic = scn.read_bytes()[:4]
                if magic in (b"PSB\x00", b"mdf\x00"):
                    return True
            except OSError:
                continue
        return False

    def check_tools(self) -> list[ToolStatus]:
        path = find_tool("PsbDecompile")
        return [
            ToolStatus(
                name="PsbDecompile",
                available=path is not None,
                path=path,
                note="Only needed for internally-encrypted PSB files (standard PSB\\0/mdf\\0 is parsed natively).",
            )
        ]

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        scn_jsons = list(ctx.root.rglob("*.scn.json")) + list(ctx.root.rglob("*.psb.json"))
        if scn_jsons:
            for src in scn_jsons:
                dst = work_dir / src.relative_to(ctx.root)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            return work_dir

        xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"))
        extracted_count = 0
        encrypted_count = 0
        seen_by_basename: dict[str, Path] = {}

        for xp3 in xp3s:
            ext, enc = extract_xp3_scripts(
                xp3,
                work_dir,
                (".scn", ".scn.json", ".psb.json"),
                seen_by_basename=seen_by_basename,
            )
            extracted_count += ext
            encrypted_count += enc

        for scn in ctx.find_by_ext(".scn"):
            base_key = scn.name.lower()
            dst = work_dir / scn.relative_to(ctx.root)
            prev = seen_by_basename.get(base_key)
            if prev is not None and prev != dst and prev.exists():
                prev.unlink()
            seen_by_basename[base_key] = dst
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(scn, dst)
            extracted_count += 1

        if extracted_count == 0:
            if encrypted_count > 0:
                raise ExtractionError(
                    "Found encrypted .scn entries inside XP3 archive. "
                    "Dump scripts with KrkrExtract or GARbro and run with --from-extracted."
                )
            raise ExtractionError(f"No .scn / .scn.json scripts found in {game_dir}.")

        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        json_files = sorted(
            p
            for p in list(script_dir.rglob("*.scn.json")) + list(script_dir.rglob("*.psb.json"))
            if not p.name.lower().endswith(".resx.json")
        )
        json_stems = {
            (
                p.parent / p.name[:-5]
                if p.name.lower().endswith(".scn.json")
                else p.parent / f"{p.name[:-9]}.scn"
            ).resolve()
            for p in json_files
        }
        scn_files = sorted(
            p for p in script_dir.rglob("*.scn") if p.resolve() not in json_stems
        )

        if not json_files and not scn_files:
            return ParseResult(warnings=[f"No .scn.json / .psb.json / .scn files found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []
        parsed_any = False

        for jf in json_files:
            rel = jf.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError) as exc:
                warnings.append(f"Failed reading {rel}: {exc}")
                continue
            if isinstance(data, dict):
                parsed_any = True
                self._parse_psb_dict(data, rel, extra, units, skipped)

        if scn_files:
            scn_jobs = [
                (scn, (rel := scn.relative_to(script_dir).as_posix()), is_extra_script(rel))
                for scn in scn_files
            ]
            weights = [scn.stat().st_size for scn in scn_files]
            scn_results = parallel_map_ordered(
                _parse_scn_batch,
                scn_jobs,
                weights=weights,
                min_items=8,
                min_total_weight=512 * 1024,
            )
            for (scn, rel, extra), (ok, file_units, file_skipped, err) in zip(
                scn_jobs, scn_results, strict=True
            ):
                if ok:
                    parsed_any = True
                    units.extend(file_units)
                    skipped.extend(file_skipped)
                    continue
                psb_tool = find_tool("PsbDecompile")
                if psb_tool:
                    res = run_tool([psb_tool, str(scn)], cwd=scn.parent)
                    out_json = scn.with_name(f"{scn.name}.json")
                    if res.returncode == 0 and out_json.is_file():
                        try:
                            data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(data, dict):
                                parsed_any = True
                                self._parse_psb_dict(data, rel, extra, units, skipped)
                                continue
                        except (OSError, json.JSONDecodeError):
                            pass
                warnings.append(f"{rel}: {err}")

        if not parsed_any and warnings:
            raise ExtractionError(warnings[0])

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

    def _parse_psb_dict(
        self,
        data: dict[str, Any],
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
    ) -> None:
        scenes = data.get("scenes")
        if not isinstance(scenes, list):
            scenes = [data]

        for scene in scenes:
            if not isinstance(scene, dict):
                continue
            self._parse_scene(scene, rel, extra, units, skipped)

    def _parse_scene(
        self,
        scene: dict[str, Any],
        rel: str,
        extra: bool,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
    ) -> None:
        texts = scene.get("texts")
        if isinstance(texts, list):
            for entry in texts:
                if not isinstance(entry, list) or len(entry) < 2:
                    continue
                internal_spk = _extract_speaker_str(entry[0])
                disp_spk = _extract_speaker_str(entry[1]) if len(entry) >= 2 else None
                text_slot = entry[2] if len(entry) >= 3 else entry[1]
                spk_override, ja_text = _extract_ja_line(text_slot)
                speaker = spk_override or disp_spk or internal_spk

                if speaker and has_japanese(speaker):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="speaker",
                            text=speaker,
                            speaker=speaker,
                            is_extra=extra,
                        )
                    )
                if ja_text and has_japanese(ja_text):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue" if speaker else "narration",
                            text=ja_text,
                            speaker=speaker,
                            is_extra=extra,
                        )
                    )
                elif ja_text:
                    skipped.append(
                        SkippedUnit(source_file=rel, text=ja_text, reason="psb_non_jp")
                    )

        selects = scene.get("selects")
        if isinstance(selects, list):
            for sel in selects:
                if isinstance(sel, dict):
                    _, txt = _extract_ja_line(
                        sel.get("language") or sel.get("text") or sel.get("title")
                    )
                    if txt and has_japanese(txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=txt, is_extra=extra
                            )
                        )
                elif isinstance(sel, list) and sel:
                    _, txt = _extract_ja_line(sel[0])
                    if txt and has_japanese(txt):
                        units.append(
                            ScriptUnit(
                                source_file=rel, kind="choice", text=txt, is_extra=extra
                            )
                        )


def _parse_scn_batch(
    batch: list[tuple[Path, str, bool]],
) -> list[tuple[bool, list[ScriptUnit], list[SkippedUnit], str | None]]:
    """Parse a batch of Kirikiri PSB ``.scn`` files in a worker process."""
    plugin = KirikiriPsbPlugin()
    results: list[tuple[bool, list[ScriptUnit], list[SkippedUnit], str | None]] = []
    for scn, rel, extra in batch:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        try:
            data = parse_psb_bytes(scn.read_bytes(), text_only=True)
            plugin._parse_psb_dict(data, rel, extra, units, skipped)
            results.append((True, units, skipped, None))
        except ExtractionError as exc:
            results.append((False, units, skipped, str(exc)))
    return results


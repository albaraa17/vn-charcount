"""Unity plugin supporting Naninovel (.nani), Utage CSV/TSV, and TextAsset scripts."""

from __future__ import annotations

import csv
import importlib.util
import json
from pathlib import Path
import re
from typing import Any

from vncc.counter import classify_text_kind, has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import (
    DetectResult,
    ExtractionError,
    ParseResult,
    ScriptUnit,
    SkippedUnit,
    ToolStatus,
)
from vncc.utils.encoding import decode_bytes, read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_NANI_RUBY_RE = re.compile(r"<ruby\s*=\s*\"?[^>\"']+\"?>([^<]+)</ruby>", re.IGNORECASE)
_UNITY_RICH_TAG_RE = re.compile(r"</?(?:color|b|i|size|material|ruby|quad|align|line-height)[^>]*>", re.IGNORECASE)
_NANI_INLINE_BRACKET_RE = re.compile(r"\[[^\[\]\r\n]+\]")
_NANI_CHOICE_RE = re.compile(r'^@choice\s+(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))', re.IGNORECASE)
_NANI_SPEAKER_RE = re.compile(r"^([^\s:：\[\]@;#][^:：]{0,30})[:：]\s*(.+)$")
_KANA_RE = re.compile(r"[\u3041-\u3096\u30A1-\u30FA\u30FC\uFF66-\uFF9F]")
_UNITY_RBS_RUBY_RE = re.compile(r"%rbs([^%{}]+)\{[^}]*\}%rbe")
_UNITY_PCT_CODE_RE = re.compile(r"%co\d+|%coe", re.IGNORECASE)
_HASH_MESNAME_RE = re.compile(r"^#MesName\(([^)]*)\)$", re.IGNORECASE)
_HASH_CMD_RE = re.compile(r"^#[A-Za-z_][A-Za-z0-9_]*\(.*\)$")

_UTAGE_SKIP_COMMANDS = frozenset(
    {
        "param",
        "bg",
        "bgm",
        "se",
        "ambience",
        "voice",
        "sprite",
        "characteroff",
        "layer",
        "tween",
        "fadein",
        "fadeout",
        "wait",
        "jump",
        "sendmessage",
        "endscenario",
        "comment",
    }
)


def _strip_unity_tags(text: str) -> str:
    cleaned = _NANI_RUBY_RE.sub(r"\1", text)
    cleaned = _UNITY_RICH_TAG_RE.sub("", cleaned)
    cleaned = _NANI_INLINE_BRACKET_RE.sub("", cleaned)
    return cleaned.strip()


def _is_utage_csv(path: Path) -> bool:
    if path.suffix.lower() not in (".csv", ".tsv"):
        return False
    try:
        head = read_text_file(path)[:2048]
    except OSError:
        return False
    first_lines = "\n".join(head.splitlines()[:6]).lower()
    return ("command" in first_lines) and (
        "text" in first_lines or "japanese" in first_lines or "arg1" in first_lines
    )


class UnityPlugin(EnginePlugin):
    engine_id = "unity"
    display_name = "Unity (Naninovel / Utage / TextAssets)"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        has_player = ctx.has_name("UnityPlayer.dll")
        data_dirs = [d for d in ctx.top_dirs if d.endswith("_data")]
        if not has_player and not data_dirs:
            return None

        warnings: list[str] = []
        if ctx.has_name("GameAssembly.dll"):
            warnings.append(
                "IL2CPP build (GameAssembly.dll) detected; TextAssets (Naninovel/Utage) extract normally, "
                "while custom MonoBehaviour tables may require Il2CppDumper + --from-extracted."
            )

        if has_player and data_dirs:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.96,
                reason="Found UnityPlayer.dll and *_Data directory",
                warnings=warnings,
            )

        return DetectResult(
            engine_id=self.engine_id,
            display_name=self.display_name,
            confidence=0.88,
            reason="Found Unity runtime directory (*_Data / UnityPlayer.dll)",
            warnings=warnings,
        )

    def can_parse_extracted(self, script_dir: Path) -> bool:
        if any(script_dir.rglob("*.nani")):
            return True
        for p in list(script_dir.rglob("*.csv"))[:15] + list(script_dir.rglob("*.tsv"))[:15]:
            if _is_utage_csv(p):
                return True
        return False

    def check_tools(self) -> list[ToolStatus]:
        spec = importlib.util.find_spec("UnityPy")
        return [
            ToolStatus(
                name="UnityPy",
                available=spec is not None,
                path=spec.origin if spec and spec.origin else None,
                note="Required for extracting TextAssets from Unity *_Data bundles (pip install UnityPy).",
            )
        ]

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        try:
            import UnityPy  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ExtractionError(
                "UnityPy is required to extract Unity asset bundles (install via `pip install UnityPy`), "
                "or unpack scenario TextAssets externally and run with --from-extracted."
            ) from exc

        ctx = ScanContext(game_dir)
        targets: list[Path] = []
        for rel in ctx.rel_files:
            low = rel.lower()
            if (
                low.endswith((".assets", ".bundle", ".unity3d", ".resource"))
                or Path(low).name.startswith(("globalgamemanagers", "level", "sharedassets"))
            ):
                if not low.endswith((".ress", ".resource")):
                    targets.append(ctx.root / rel)

        if not targets:
            raise ExtractionError(f"No Unity asset files found in {game_dir}.")

        extracted = 0
        written_kana_scores: dict[Path, int] = {}
        for asset_path in targets:
            try:
                env = UnityPy.load(str(asset_path))
            except Exception:
                continue
            for obj in env.objects:
                if obj.type.name != "TextAsset":
                    continue
                try:
                    data = obj.read()
                    name = str(getattr(data, "m_Name", "") or f"text_{obj.path_id}")
                    raw_script = getattr(data, "m_Script", b"")
                    if isinstance(raw_script, str):
                        payload = raw_script.encode("utf-8")
                        full_text = raw_script
                    else:
                        payload = bytes(raw_script)
                        full_text = decode_bytes(payload)
                except Exception:
                    continue

                low_name = name.lower()
                is_known_ext = low_name.endswith((".nani", ".csv", ".tsv", ".json"))
                kana_count = len(_KANA_RE.findall(full_text))
                if not is_known_ext and kana_count == 0:
                    continue
                if "." not in Path(name).name:
                    name = f"{name}.txt"

                safe_name = re.sub(r'[<>:"/\\|?*]', "_", name)
                out_path = work_dir / safe_name
                if out_path in written_kana_scores and kana_count <= written_kana_scores[out_path]:
                    continue
                is_new = out_path not in written_kana_scores
                written_kana_scores[out_path] = kana_count
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(payload)
                if is_new:
                    extracted += 1

        if extracted == 0:
            raise ExtractionError(
                "No Japanese TextAsset scripts found inside Unity assets. "
                "If dialogue is stored in custom MonoBehaviours/IL2CPP assemblies, dump scripts manually and pass --from-extracted."
            )
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        nani_files = sorted(script_dir.rglob("*.nani"))
        csv_files = sorted(
            p for p in list(script_dir.rglob("*.csv")) + list(script_dir.rglob("*.tsv"))
            if _is_utage_csv(p)
        )
        json_files = sorted(script_dir.rglob("*.json"))
        txt_files = sorted(script_dir.rglob("*.txt"))

        for p in nani_files:
            rel = p.relative_to(script_dir).as_posix()
            self._parse_nani(p, rel, units, skipped, warnings)

        for p in csv_files:
            rel = p.relative_to(script_dir).as_posix()
            self._parse_utage_csv(p, rel, units, skipped, warnings)

        if not nani_files and not csv_files:
            for p in json_files:
                rel = p.relative_to(script_dir).as_posix()
                self._parse_json_fallback(p, rel, units, warnings)
            for p in txt_files:
                rel = p.relative_to(script_dir).as_posix()
                self._parse_txt_fallback(p, rel, units, warnings)

        if not (nani_files or csv_files or json_files or txt_files):
            warnings.append(f"No supported Unity scenario files found in {script_dir}")

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

    def _parse_nani(
        self,
        path: Path,
        rel: str,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
        warnings: list[str],
    ) -> None:
        extra = is_extra_script(rel)
        try:
            content = read_text_file(path)
        except OSError as exc:
            warnings.append(f"Failed reading {rel}: {exc}")
            return

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith((";", "#")):
                continue

            m_choice = _NANI_CHOICE_RE.match(line)
            if m_choice:
                choice_txt = _strip_unity_tags(
                    m_choice.group(1) or m_choice.group(2) or m_choice.group(3) or ""
                )
                if choice_txt and has_japanese(choice_txt):
                    units.append(
                        ScriptUnit(source_file=rel, kind="choice", text=choice_txt, is_extra=extra)
                    )
                continue

            if line.startswith("@"):
                if has_japanese(line):
                    skipped.append(SkippedUnit(source_file=rel, text=line, reason="nani_cmd"))
                continue

            m_spk = _NANI_SPEAKER_RE.match(line)
            if m_spk:
                spk = _strip_unity_tags(m_spk.group(1))
                dlg = _strip_unity_tags(m_spk.group(2))
                if spk:
                    units.append(
                        ScriptUnit(
                            source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
                        )
                    )
                if dlg and has_japanese(dlg):
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind="dialogue",
                            text=dlg,
                            speaker=spk or None,
                            is_extra=extra,
                        )
                    )
                continue

            cleaned = _strip_unity_tags(line)
            if cleaned and has_japanese(cleaned):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(cleaned),
                        text=cleaned,
                        is_extra=extra,
                    )
                )

    def _parse_utage_csv(
        self,
        path: Path,
        rel: str,
        units: list[ScriptUnit],
        skipped: list[SkippedUnit],
        warnings: list[str],
    ) -> None:
        extra = is_extra_script(rel)
        delimiter = "\t" if path.suffix.lower() == ".tsv" else ","
        try:
            content = read_text_file(path)
            rows = list(csv.reader(content.splitlines(), delimiter=delimiter))
        except (OSError, csv.Error) as exc:
            warnings.append(f"Failed reading Utage sheet {rel}: {exc}")
            return

        header_idx: int | None = None
        col_map: dict[str, int] = {}
        for idx, row in enumerate(rows[:10]):
            low_cells = [c.strip().lower() for c in row]
            if "command" in low_cells and (
                "text" in low_cells or "japanese" in low_cells
            ):
                header_idx = idx
                for c_idx, col_name in enumerate(low_cells):
                    col_map[col_name] = c_idx
                break

        if header_idx is None:
            return

        cmd_col = col_map["command"]
        spk_col = col_map.get("arg1")
        text_col = col_map.get("japanese", col_map.get("text"))
        if text_col is None:
            return

        for row in rows[header_idx + 1 :]:
            if not row or cmd_col >= len(row):
                continue
            cmd = row[cmd_col].strip()
            if cmd.startswith(("//", "*")):
                continue
            raw_text = row[text_col].strip() if text_col < len(row) else ""
            cleaned = _strip_unity_tags(raw_text)
            if not cleaned:
                continue

            low_cmd = cmd.lower()
            if low_cmd == "selection":
                if has_japanese(cleaned):
                    units.append(
                        ScriptUnit(source_file=rel, kind="choice", text=cleaned, is_extra=extra)
                    )
                continue

            if low_cmd in _UTAGE_SKIP_COMMANDS:
                if has_japanese(cleaned):
                    skipped.append(
                        SkippedUnit(source_file=rel, text=cleaned, reason=f"utage_{low_cmd}")
                    )
                continue

            speaker = (
                row[spk_col].strip()
                if spk_col is not None and spk_col < len(row) and row[spk_col].strip()
                else None
            )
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
            if has_japanese(cleaned):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(cleaned, speaker=speaker),
                        text=cleaned,
                        speaker=speaker,
                        is_extra=extra,
                    )
                )

    def _parse_json_fallback(
        self,
        path: Path,
        rel: str,
        units: list[ScriptUnit],
        warnings: list[str],
    ) -> None:
        extra = is_extra_script(rel)
        try:
            data = json.loads(read_text_file(path))
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"Failed reading JSON {rel}: {exc}")
            return

        def _walk(obj: Any) -> None:
            if isinstance(obj, list):
                for item in obj:
                    _walk(item)
            elif isinstance(obj, dict):
                spk = None
                for sk in ("speaker", "name", "chara"):
                    v = obj.get(sk)
                    if isinstance(v, str) and v.strip():
                        spk = v.strip()
                        break
                for tk in ("japanese", "ja", "text", "dialogue", "message", "serif"):
                    v = obj.get(tk)
                    if isinstance(v, str):
                        cleaned = _strip_unity_tags(v)
                        if cleaned and has_japanese(cleaned):
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind=classify_text_kind(cleaned, speaker=spk),
                                    text=cleaned,
                                    speaker=spk,
                                    is_extra=extra,
                                )
                            )
                for k, v in obj.items():
                    if k not in ("en", "english", "cn", "zh", "ko"):
                        _walk(v)

        _walk(data)

    def _parse_txt_fallback(
        self,
        path: Path,
        rel: str,
        units: list[ScriptUnit],
        warnings: list[str],
    ) -> None:
        extra = is_extra_script(rel)
        try:
            content = read_text_file(path)
        except OSError as exc:
            warnings.append(f"Failed reading {rel}: {exc}")
            return

        current_speaker: str | None = None
        for raw_line in content.splitlines():
            s = raw_line.strip()
            if not s or s.startswith("//"):
                continue

            m_mesname = _HASH_MESNAME_RE.match(s)
            if m_mesname:
                spk = m_mesname.group(1).strip()
                if spk:
                    current_speaker = spk
                    if has_japanese(spk):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="speaker",
                                text=spk,
                                speaker=spk,
                                is_extra=extra,
                            )
                        )
                else:
                    current_speaker = None
                continue

            if s.lower() == "#mesend()":
                current_speaker = None
                continue

            if _HASH_CMD_RE.match(s):
                continue

            if s.count(",") >= 3:
                fields = [f.strip() for f in s.split(",")]
                if sum(1 for f in fields if not f or f.isascii()) >= 2:
                    continue

            cleaned = _UNITY_RBS_RUBY_RE.sub(r"\1", s)
            cleaned = _UNITY_PCT_CODE_RE.sub("", cleaned)
            cleaned = _strip_unity_tags(cleaned)
            if cleaned and has_japanese(cleaned):
                units.append(
                    ScriptUnit(
                        source_file=rel,
                        kind=classify_text_kind(cleaned, speaker=current_speaker),
                        text=cleaned,
                        speaker=current_speaker,
                        is_extra=extra,
                    )
                )

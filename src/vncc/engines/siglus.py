"""SiglusEngine (VisualArts) plugin wrapping `siglus-ssu` and parsing .dat.csv / .ss."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import csv
import os
from pathlib import Path
import re
import shutil
import tempfile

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
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext
from vncc.utils.subprocess import find_tool, run_tool

_SURROGATE_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")
_SIGLUS_RUBY_CURLY_RE = re.compile(r"[｛{]([^／/｝}\r\n]+?)[／/]([^｝}\r\n]+?)[｝}]")
_SIGLUS_RUBY_HASH_RE = re.compile(r"#ruby\(([^,)\r\n]+),[^)\r\n]*\)")
_SS_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SS_SPEAKER_LINE_RE = re.compile(r"^【([^】\r\n]+)】(.*)$")
_SS_CENTER_TEXT_RE = re.compile(r"@テキスト中央表示\s*\(\s*\"([^\"]*)\"")
_SS_SEL_RE = re.compile(r"\bsel(?:btn)?\s*\((.*)\)", re.IGNORECASE)
_QUOTED_STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _unescape_csv_text(text: str | None) -> str:
    if not text:
        return ""
    if "\\" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "n":
            out.append("\n")
            i += 2
        elif nxt == "r":
            out.append("\r")
            i += 2
        elif nxt == "t":
            out.append("\t")
            i += 2
        elif nxt == "\\":
            out.append("\\")
            i += 2
        elif nxt == "u" and i + 5 < n:
            hex_part = text[i + 2 : i + 6]
            if re.fullmatch(r"[0-9A-Fa-f]{4}", hex_part):
                cp = int(hex_part, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    i += 6
                    continue
            out.append("\\")
            out.append(nxt)
            i += 2
        else:
            out.append("\\")
            out.append(nxt)
            i += 2
    return "".join(out)


def _strip_siglus_markup(text: str) -> str:
    cleaned = _SIGLUS_RUBY_CURLY_RE.sub(r"\1", text)
    cleaned = _SIGLUS_RUBY_HASH_RE.sub(r"\1", cleaned)
    return cleaned


def _scene_dat_files(folder: Path) -> list[Path]:
    return sorted(
        p
        for p in folder.rglob("*.dat")
        if p.is_file() and p.name.lower() not in {"gameexe.dat", "暗号.dat"}
    )


def _run_siglus_textmap_parallel(
    ssu: str,
    work_dir: Path,
    dat_files: list[Path],
    winning_angou: Path | None,
) -> None:
    """Shard .dat files across worker processes to parallelize `siglus-ssu -m`."""
    workers = min(os.cpu_count() or 4, 8, len(dat_files))
    angou_files = [
        p for p in work_dir.rglob("*") if p.is_file() and p.name == "暗号.dat"
    ]

    # Largest-first greedy assignment balances CSV extraction time across shards.
    ordered = sorted(dat_files, key=lambda p: (-p.stat().st_size, str(p)))
    shard_dirs: list[Path] = []
    shard_loads = [0] * workers
    shard_assignments: list[list[tuple[Path, Path]]] = [[] for _ in range(workers)]

    for i in range(workers):
        sd = work_dir / f"_vncc_shard_{i}"
        sd.mkdir(parents=True, exist_ok=True)
        for ang in angou_files:
            shutil.copy2(ang, sd / ang.name)
        shard_dirs.append(sd)

    try:
        for orig_dat in ordered:
            target_idx = min(range(workers), key=shard_loads.__getitem__)
            rel = orig_dat.relative_to(work_dir)
            shard_dat = shard_dirs[target_idx] / rel
            shard_dat.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(orig_dat), str(shard_dat))
            shard_assignments[target_idx].append((orig_dat, shard_dat))
            shard_loads[target_idx] += shard_dat.stat().st_size

        def _run_shard(sd: Path) -> tuple[int, str]:
            cmd_tm = [ssu, "-m", str(sd)]
            if winning_angou is not None:
                cmd_tm.extend(["--angou", str(winning_angou)])
            res = run_tool(cmd_tm)
            return res.returncode, (res.stderr or res.stdout or "").strip()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_shard, shard_dirs))

        for sd in shard_dirs:
            for csv_file in sd.rglob("*.dat.csv"):
                dst = work_dir / csv_file.relative_to(sd)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(csv_file), str(dst))

        for pairs in shard_assignments:
            for orig_dat, shard_dat in pairs:
                if shard_dat.exists() and not orig_dat.exists():
                    orig_dat.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(shard_dat), str(orig_dat))

        for rc, err in results:
            if rc != 0 and not any(work_dir.rglob("*.dat.csv")):
                raise ExtractionError(
                    f"siglus-ssu -m failed on extracted .dat files: {err}"
                )
    finally:
        for sd in shard_dirs:
            shutil.rmtree(sd, ignore_errors=True)


class SiglusPlugin(EnginePlugin):
    engine_id = "siglus"
    display_name = "SiglusEngine"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        scene_pcks = ctx.find_by_name("Scene.pck") or ctx.glob_rel("*scene*.pck")
        has_gameexe = ctx.has_name("Gameexe.dat")
        has_angou = ctx.has_name("暗号.dat")
        siglus_exes = ctx.glob_rel("*siglusengine*.exe")
        has_scene_gbk = ctx.has_name("Scene.gbk")
        has_siglus_assets = bool(
            ctx.find_by_ext(".g00") or ctx.find_by_ext(".gan") or ctx.find_by_ext(".dbs")
        )

        if not scene_pcks and not (has_gameexe and (siglus_exes or has_siglus_assets or has_scene_gbk)):
            return None

        warnings: list[str] = []
        if not has_angou:
            packers = ctx.find_pe_markers(
                [b"UPX", b"Themida", b"VMProtect", b"AlphaROM"]
            )
            if packers:
                names = ", ".join(sorted(p.decode("ascii", errors="ignore") for p in packers))
                warnings.append(
                    f"Executable packer markers ({names}) detected without 暗号.dat; "
                    "automatic key extraction may fail (unpack manually and use --from-extracted)."
                )

        if scene_pcks:
            if has_gameexe or has_angou or siglus_exes:
                return DetectResult(
                    engine_id=self.engine_id,
                    display_name=self.display_name,
                    confidence=0.98,
                    reason="Found Scene.pck with Gameexe.dat / SiglusEngine executable",
                    warnings=warnings,
                )
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.85,
                reason=f"Found {scene_pcks[0].name}",
                warnings=warnings,
            )

        if has_scene_gbk:
            warnings.append("Found Scene.gbk (patched/non-standard Siglus scene package) instead of Scene.pck.")
        else:
            warnings.append("SiglusEngine files detected (Gameexe.dat / .g00 / .dbs), but no Scene.pck was found.")
        return DetectResult(
            engine_id=self.engine_id,
            display_name=self.display_name,
            confidence=0.92,
            reason="Found Gameexe.dat with SiglusEngine runtime/assets",
            warnings=warnings,
        )

    def can_parse_extracted(self, script_dir: Path) -> bool:
        if any(script_dir.rglob("*.dat.csv")):
            return True
        if any(script_dir.rglob("*.ss")):
            return True
        if _scene_dat_files(script_dir):
            return True
        return False

    def check_tools(self) -> list[ToolStatus]:
        path = find_tool("siglus-ssu")
        return [
            ToolStatus(
                name="siglus-ssu",
                available=path is not None,
                path=path,
                note="Required for extracting Scene.pck / generating .dat.csv textmaps (pip install siglus-ssu).",
            )
        ]

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ssu = find_tool("siglus-ssu")
        if not ssu:
            raise ExtractionError(
                "`siglus-ssu` CLI was not found on PATH. Install with `pip install siglus-ssu` "
                "or extract scripts manually and pass --from-extracted."
            )

        ctx = ScanContext(game_dir)
        pcks = (
            ctx.find_by_name("Scene.pck")
            or ctx.glob_rel("*scene*.pck")
            or ctx.find_by_name("Scene.gbk")
        )
        if not pcks:
            raise ExtractionError(
                f"No Scene.pck found in {game_dir}. If scene scripts are in an external patch/format, extract manually and pass --from-extracted."
            )
        scene_pck = pcks[0]

        angou_candidates: list[Path | None] = [None]
        angou_candidates.extend(ctx.find_by_name("暗号.dat"))
        # Prefer SiglusEngine.exe / SiglusEngine.exe.org before helper executables.
        for p in sorted(ctx.glob_rel("*siglusengine*.exe*"), key=lambda x: x.name.lower()):
            if p not in angou_candidates:
                angou_candidates.append(p)
        for rel_exe in ctx.exe_files:
            if rel_exe.lower().endswith(".exe"):
                p = ctx.root / rel_exe
                if p not in angou_candidates:
                    angou_candidates.append(p)

        winning_angou: Path | None = None
        last_err = ""
        extracted_ok = False
        for cand in angou_candidates:
            # Clear work_dir between failed key attempts.
            for item in list(work_dir.iterdir()):
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)

            cmd = [ssu, "-x", str(scene_pck), str(work_dir)]
            if cand is not None:
                cmd.extend(["--angou", str(cand)])
            res = run_tool(cmd)
            if res.returncode == 0 and (
                _scene_dat_files(work_dir) or any(work_dir.rglob("*.ss"))
            ):
                winning_angou = cand
                extracted_ok = True
                break
            last_err = (res.stderr or res.stdout or "").strip()

        if not extracted_ok:
            extra_note = (
                " Note: .gbk typically indicates a Chinese translation patch archive."
                if scene_pck.suffix.lower() == ".gbk"
                else ""
            )
            raise ExtractionError(
                f"siglus-ssu failed to extract {scene_pck.name}: {last_err or 'unknown error'}.{extra_note} "
                "If this title uses a custom/packed key, extract manually and run with --from-extracted."
            )

        # Generate .dat.csv textmaps if scene .dat files were extracted without CSVs.
        dat_files = _scene_dat_files(work_dir)
        if dat_files and not any(work_dir.rglob("*.dat.csv")):
            if len(dat_files) >= 12:
                _run_siglus_textmap_parallel(ssu, work_dir, dat_files, winning_angou)
            else:
                cmd_tm = [ssu, "-m", str(work_dir)]
                if winning_angou is not None:
                    cmd_tm.extend(["--angou", str(winning_angou)])
                tm_res = run_tool(cmd_tm)
                if tm_res.returncode != 0 and not any(work_dir.rglob("*.dat.csv")):
                    err = (tm_res.stderr or tm_res.stdout or "").strip()
                    raise ExtractionError(
                        f"siglus-ssu -m failed on extracted .dat files: {err}"
                    )

        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        csv_files = sorted(script_dir.rglob("*.dat.csv"))
        if csv_files:
            return self._parse_dat_csv_files(script_dir, csv_files)

        ss_files = sorted(script_dir.rglob("*.ss"))
        if ss_files:
            return self._parse_ss_files(script_dir, ss_files)

        dat_files = _scene_dat_files(script_dir)
        if dat_files:
            ssu = find_tool("siglus-ssu")
            if not ssu:
                raise ExtractionError(
                    "Found Siglus .dat files, but `siglus-ssu` is not on PATH to decode them to .dat.csv."
                )
            with tempfile.TemporaryDirectory(prefix="vncc_siglus_dat_") as tmp:
                tmp_path = Path(tmp)
                for df in dat_files:
                    shutil.copy2(df, tmp_path / df.name)
                res = run_tool([ssu, "-m", str(tmp_path)])
                gen_csvs = sorted(tmp_path.rglob("*.dat.csv"))
                if res.returncode != 0 or not gen_csvs:
                    raise ExtractionError(
                        f"siglus-ssu -m failed on .dat directory: {(res.stderr or res.stdout).strip()}"
                    )
                return self._parse_dat_csv_files(tmp_path, gen_csvs)

        return ParseResult(warnings=[f"No Siglus .dat.csv, .ss, or .dat files found in {script_dir}"])

    def _parse_dat_csv_files(
        self, base_dir: Path, csv_files: list[Path]
    ) -> ParseResult:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []
        warnings: list[str] = []

        for csv_path in csv_files:
            rel = csv_path.relative_to(base_dir).as_posix()
            extra = is_extra_script(rel)
            try:
                with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                    reader = csv.DictReader(fh)
                    pending_speaker: str | None = None
                    for row in reader:
                        raw_text = _unescape_csv_text(row.get("original"))
                        text = _strip_siglus_markup(raw_text).strip()
                        if not text:
                            continue
                        try:
                            kind_num = int(row.get("kind") or "3")
                        except ValueError:
                            kind_num = 3

                        if kind_num == 1:
                            kind = classify_text_kind(text, speaker=pending_speaker)
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind=kind,
                                    text=text,
                                    speaker=pending_speaker,
                                    is_extra=extra,
                                )
                            )
                            pending_speaker = None
                        elif kind_num == 2:
                            pending_speaker = text
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind="speaker",
                                    text=text,
                                    speaker=text,
                                    is_extra=extra,
                                )
                            )
                        else:
                            pending_speaker = None
                            if has_japanese(text):
                                skipped.append(
                                    SkippedUnit(
                                        source_file=rel,
                                        text=text,
                                        reason="siglus_other",
                                    )
                                )
            except (OSError, csv.Error) as exc:
                warnings.append(f"Failed reading {rel}: {exc}")

        return ParseResult(units=units, skipped=skipped, warnings=warnings)

    def _parse_ss_files(self, base_dir: Path, ss_files: list[Path]) -> ParseResult:
        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for ss_path in ss_files:
            rel = ss_path.relative_to(base_dir).as_posix()
            extra = is_extra_script(rel)
            raw = read_text_file(ss_path)
            raw = _SS_BLOCK_COMMENT_RE.sub("", raw)
            current_speaker: str | None = None

            for raw_line in raw.splitlines():
                line = raw_line.split("//", 1)[0].strip()
                if not line:
                    current_speaker = None
                    continue
                if line.startswith(("#", "$")):
                    current_speaker = None
                    continue

                center_m = _SS_CENTER_TEXT_RE.search(line)
                if center_m:
                    current_speaker = None
                    txt = _strip_siglus_markup(center_m.group(1)).strip()
                    if txt:
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="narration",
                                text=txt,
                                is_extra=extra,
                            )
                        )
                    continue

                sel_m = _SS_SEL_RE.search(line)
                if sel_m:
                    current_speaker = None
                    for q in _QUOTED_STR_RE.findall(sel_m.group(1)):
                        choice_txt = _strip_siglus_markup(q).strip()
                        if choice_txt and has_japanese(choice_txt):
                            units.append(
                                ScriptUnit(
                                    source_file=rel,
                                    kind="choice",
                                    text=choice_txt,
                                    is_extra=extra,
                                )
                            )
                    continue

                if line.startswith("@"):
                    current_speaker = None
                    for q in _QUOTED_STR_RE.findall(line):
                        if has_japanese(q):
                            skipped.append(
                                SkippedUnit(source_file=rel, text=q, reason="siglus_cmd")
                            )
                    continue

                spk_m = _SS_SPEAKER_LINE_RE.match(line)
                if spk_m:
                    spk = spk_m.group(1).strip()
                    rest = _strip_siglus_markup(spk_m.group(2)).strip()
                    current_speaker = spk or None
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
                    if rest:
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="dialogue",
                                text=rest,
                                speaker=current_speaker,
                                is_extra=extra,
                            )
                        )
                        if rest.endswith(("」", "』", "）", "”")):
                            current_speaker = None
                    continue

                cleaned = _strip_siglus_markup(line).strip()
                if cleaned and has_japanese(cleaned):
                    kind = classify_text_kind(cleaned, speaker=current_speaker)
                    units.append(
                        ScriptUnit(
                            source_file=rel,
                            kind=kind,
                            text=cleaned,
                            speaker=current_speaker,
                            is_extra=extra,
                        )
                    )
                    if cleaned.endswith(("」", "』", "）", "”")) or current_speaker is None:
                        current_speaker = None
                elif cleaned:
                    current_speaker = None

        return ParseResult(units=units, skipped=skipped)

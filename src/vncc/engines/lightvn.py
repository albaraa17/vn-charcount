"""Light.vn plugin (.mcdat native decryptor + CSV / script .txt parser)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import re
import shutil

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

DEFAULT_LIGHTVN_KEY = b"d6c5fKI3GgBWpZF3Tz6ia3kF0"

_LIGHTVN_SPEAKER_QUOTE_RE = re.compile(
    r"^([^\s「『（、。！？…—―・]{1,16})(「[^」]*」)$"
)
_LIGHTVN_RUBY_RE = re.compile(r"<ruby\s+[^>]*>([^<]*)</(?:ruby)?>", re.IGNORECASE)
_LIGHTVN_TAG_RE = re.compile(r"<[^>]+>")
_LIGHTVN_CONT_DOT_RE = re.compile(r"^\.(?=[\u3000「『（\u3040-\u9fff])")
_LIGHTVN_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LIGHTVN_CMD_PREFIXES = (
    "~",
    "bg ",
    "bgm ",
    "se ",
    "chara ",
    "wait ",
    "fade",
    "jump ",
    "call ",
    "label ",
    "var ",
    "if ",
)
_LIGHTVN_IDENT_CMD_RE = re.compile(
    r"^(?:\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|移動\d*|特殊効果|待機)(?:[\s　]|$)"
)
_JP_CSV_HEADERS = frozenset({"jpn", "jp", "ja", "japanese", "text_jp", "text_ja"})


def decrypt_mcdat_bytes(
    data: bytes,
    *,
    full: bool = False,
    key: bytes = DEFAULT_LIGHTVN_KEY,
) -> bytes:
    """Decrypt (or symmetrically encrypt) Light.vn .mcdat bytes using dual-end XOR."""
    out = bytearray(data)
    n = len(out)
    kl = len(key)
    if n == 0 or kl == 0:
        return bytes(out)
    lim = n if full else min(n, 100)
    for i in range(lim):
        out[i] ^= key[i % kl]
    for i in range(1, lim):
        out[n - i] ^= key[i % kl]
    return bytes(out)


def _clean_lightvn_text(text: str) -> str:
    """Strip inline Light.vn markup tags and leading continuation dots."""
    s = _LIGHTVN_RUBY_RE.sub(r"\1", text)
    s = _LIGHTVN_TAG_RE.sub("", s)
    s = s.strip()
    s = _LIGHTVN_CONT_DOT_RE.sub("", s)
    return s.strip()


def _is_ignored_lightvn_rel(rel: str) -> bool:
    low = rel.replace("\\", "/").lower().lstrip("/")
    return (
        low.startswith(("shaders/", "plugins/"))
        or "/shaders/" in low
        or "/plugins/" in low
    )


def _resolve_mcdat_source(game_dir: Path, manifest_dir: Path, phys_rel: str) -> Path | None:
    rel_clean = phys_rel.replace("\\", "/").lstrip("/")
    cand = game_dir / Path(rel_clean)
    if cand.is_file():
        return cand
    fallback = manifest_dir / Path(rel_clean).name
    if fallback.is_file():
        return fallback
    return None


def unpack_lightvn_mcdat(
    game_dir: Path,
    work_dir: Path,
    *,
    key: bytes = DEFAULT_LIGHTVN_KEY,
    ctx: ScanContext | None = None,
) -> list[Path]:
    """Decrypt Light.vn 0.mcdat manifest and extract script/CSV files to work_dir."""
    scan = ctx or ScanContext(game_dir)
    manifests = scan.find_by_name("0.mcdat")
    if not manifests:
        raise ExtractionError(
            "Light.vn 0.mcdat manifest not found; unpack Data/Scripts externally and pass --from-extracted."
        )

    manifest_path = manifests[0]
    raw_manifest = decrypt_mcdat_bytes(manifest_path.read_bytes(), full=True, key=key)
    try:
        manifest_text = raw_manifest.decode("utf-8-sig")
        manifest = json.loads(manifest_text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtractionError(
            "Could not decrypt Light.vn 0.mcdat manifest with standard key; "
            "unpack Data/Scripts externally and pass --from-extracted."
        ) from exc

    if not isinstance(manifest, dict):
        raise ExtractionError(
            "Unexpected Light.vn 0.mcdat manifest structure; "
            "unpack Data/Scripts externally and pass --from-extracted."
        )

    work_dir.mkdir(parents=True, exist_ok=True)
    work_resolved = work_dir.resolve()
    written: list[Path] = []

    for virt_path, phys_rel in manifest.items():
        if not isinstance(virt_path, str) or not isinstance(phys_rel, str):
            continue
        norm = virt_path.replace("\\", "/").lstrip("/")
        low = norm.lower()
        is_csv = low.endswith(".csv")
        is_script_txt = (
            low.endswith(".txt")
            and low.startswith(("scripts/", "data/scripts/"))
            and not _is_ignored_lightvn_rel(low)
        )
        if not (is_csv or is_script_txt):
            continue

        src = _resolve_mcdat_source(scan.root, manifest_path.parent, phys_rel)
        if src is None:
            continue

        rel_parts = [part for part in norm.split("/") if part and part not in (".", "..")]
        if not rel_parts:
            continue
        dst = work_dir.joinpath(*rel_parts)
        if not dst.resolve().is_relative_to(work_resolved):
            continue

        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(decrypt_mcdat_bytes(src.read_bytes(), full=False, key=key))
        written.append(dst)

    if not written:
        raise ExtractionError(
            "Light.vn 0.mcdat manifest yielded no readable script or CSV files; "
            "unpack externally and pass --from-extracted."
        )
    return written


def _find_jp_csv_column(header: list[str]) -> int | None:
    for idx, col in enumerate(header):
        if col.strip().lower() in _JP_CSV_HEADERS:
            return idx
    return None


def _is_lightvn_story_csv(path: Path) -> bool:
    try:
        content = read_text_file(path)[:2048]
    except OSError:
        return False
    reader = csv.reader(io.StringIO(content))
    for row in reader:
        if any(cell.strip() for cell in row):
            return _find_jp_csv_column(row) is not None
    return False


def _emit_lightvn_text(
    text: str,
    rel: str,
    extra: bool,
    units: list[ScriptUnit],
) -> None:
    """Classify a normalized Light.vn text line as speaker+dialogue, dialogue, or narration."""
    m_sq = _LIGHTVN_SPEAKER_QUOTE_RE.match(text)
    if m_sq:
        spk = m_sq.group(1).strip()
        dlg = m_sq.group(2).strip()
        units.append(
            ScriptUnit(
                source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
            )
        )
        if has_japanese(dlg):
            units.append(
                ScriptUnit(
                    source_file=rel,
                    kind="dialogue",
                    text=dlg,
                    speaker=spk,
                    is_extra=extra,
                )
            )
        return

    kind = "dialogue" if text.startswith(("「", "『")) else "narration"
    units.append(
        ScriptUnit(source_file=rel, kind=kind, text=text, is_extra=extra)  # type: ignore[arg-type]
    )


def _parse_lightvn_csvs(
    csv_files: list[Path], script_dir: Path
) -> tuple[list[ScriptUnit], list[SkippedUnit]]:
    units: list[ScriptUnit] = []
    skipped: list[SkippedUnit] = []

    for p in csv_files:
        rel = p.relative_to(script_dir).as_posix()
        if _is_ignored_lightvn_rel(rel):
            continue
        extra = is_extra_script(rel)
        content = read_text_file(p)
        reader = csv.reader(io.StringIO(content))

        jp_col: int | None = None
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            jp_col = _find_jp_csv_column(row)
            break
        if jp_col is None:
            continue

        for row in reader:
            if jp_col >= len(row):
                continue
            cleaned = _clean_lightvn_text(row[jp_col])
            if not cleaned or not has_japanese(cleaned):
                continue
            _emit_lightvn_text(cleaned, rel, extra, units)

    return units, skipped


class LightVnPlugin(EnginePlugin):
    engine_id = "lightvn"
    display_name = "Light.vn"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        mcdats = ctx.find_by_ext(".mcdat")
        has_light_exe = ctx.has_name("LightTests.exe") or bool(
            ctx.find_pe_markers([b"Light.vn", b"LightVN"])
        )
        if mcdats and has_light_exe:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.94,
                reason="Found Light.vn runtime and .mcdat archives",
            )
        if ctx.glob_rel("data/scripts/*.txt") and has_light_exe:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.92,
                reason="Found Light.vn runtime with loose Data/Scripts/*.txt",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.csv"))[:15]:
            if _is_lightvn_story_csv(p):
                return True
        for p in sorted(script_dir.rglob("*.txt"))[:15]:
            try:
                lines = read_text_file(p).splitlines()[:40]
            except OSError:
                continue
            has_cmd = any(l.lstrip().startswith(("~", "chara ", "bg ")) for l in lines)
            if has_cmd and any(has_japanese(l) for l in lines):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        scripts = (
            ctx.glob_rel("data/scripts/*.txt")
            or ctx.glob_rel("data/scripts/**/*.txt")
            or ctx.glob_rel("data/scripts/*.csv")
            or ctx.glob_rel("data/scripts/**/*.csv")
        )
        if scripts:
            for p in scripts:
                dst = work_dir / p.relative_to(ctx.root)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
            return work_dir

        if ctx.has_name("0.mcdat"):
            unpack_lightvn_mcdat(game_dir, work_dir, ctx=ctx)
            return work_dir

        raise ExtractionError(
            "Light.vn .mcdat archives could not be unpacked; unpack Data/Scripts externally and pass --from-extracted."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        csv_files = sorted(script_dir.rglob("*.csv"))
        if csv_files:
            csv_units, csv_skipped = _parse_lightvn_csvs(csv_files, script_dir)
            if csv_units:
                return ParseResult(units=csv_units, skipped=csv_skipped)

        txt_files = sorted(script_dir.rglob("*.txt"))
        if not txt_files:
            return ParseResult(warnings=[f"No Light.vn scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            if _is_ignored_lightvn_rel(rel):
                continue
            extra = is_extra_script(rel)
            content = _LIGHTVN_BLOCK_COMMENT_RE.sub("", read_text_file(p))
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "//", "#")):
                    continue
                low_line = line.lower()
                if low_line.startswith(_LIGHTVN_CMD_PREFIXES) or _LIGHTVN_IDENT_CMD_RE.match(line):
                    if low_line.startswith(("~choice", "~select")) and has_japanese(line):
                        for opt in re.findall(r'"([^"]+)"', line):
                            if has_japanese(opt):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel, kind="choice", text=opt, is_extra=extra
                                    )
                                )
                    elif has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="lightvn_cmd")
                        )
                    continue

                cleaned = _clean_lightvn_text(line)
                if cleaned and has_japanese(cleaned):
                    _emit_lightvn_text(cleaned, rel, extra, units)

        return ParseResult(units=units, skipped=skipped)

"""End-to-end orchestration: detect -> extract -> parse -> count."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile

from vncc.counter import CountProfile, count_parse_result
from vncc.detector import detect_engines, detect_extracted_engines
from vncc.engines import EnginePlugin, get_engine
from vncc.extractors.external import VALID_UNPACKERS, UnpackerMode, extract_with_external
from vncc.models import CountReport, ExtractionError


def _clear_work_dir(work_dir: Path) -> None:
    for item in list(work_dir.iterdir()):
        if item.is_dir():
            shutil.rmtree(item, ignore_errors=True)
        else:
            item.unlink(missing_ok=True)


def _extract_scripts(
    plugin: EnginePlugin,
    target: Path,
    work_dir: Path,
    unpacker: UnpackerMode,
    warnings: list[str],
) -> Path:
    if unpacker in ("garbro", "arc_unpacker"):
        ext = extract_with_external(target, work_dir, plugin.engine_id, mode=unpacker)
        if ext is None:
            raise ExtractionError(
                f"External unpacker '{unpacker}' is unavailable or extracted no scripts from {target}. "
                "Run `vncc doctor` to verify paths (VNCC_GARBRO_CONSOLE / VNCC_ARC_UNPACKER)."
            )
        script_dir, backend = ext
        warnings.append(f"Unpacked via external backend '{backend}'.")
        return script_dir

    try:
        return plugin.extract(target, work_dir)
    except ExtractionError as orig_err:
        if unpacker == "native":
            raise
        _clear_work_dir(work_dir)
        ext = extract_with_external(target, work_dir, plugin.engine_id, mode="auto")
        if ext is not None:
            script_dir, backend = ext
            warnings.append(
                f"Native extraction failed ({orig_err}); unpacked via external backend '{backend}'."
            )
            return script_dir
        raise ExtractionError(
            f"{orig_err} (Tip: configure GARbro.Console / arc_unpacker via VNCC_GARBRO_CONSOLE or "
            "VNCC_ARC_UNPACKER; run `vncc doctor` to check.)"
        ) from orig_err


def run_count(
    path: Path,
    *,
    engine_id: str | None = None,
    from_extracted: bool = False,
    profile: CountProfile = "default",
    include_extra: bool = False,
    include_alnum: bool = True,
    sample_size: int = 0,
    keep_extracted: Path | None = None,
    unpacker: UnpackerMode = "auto",
) -> CountReport:
    """Run engine detection (if needed), extraction (if needed), parsing, and counting."""
    if unpacker not in VALID_UNPACKERS:
        raise ValueError(f"Unsupported unpacker {unpacker!r}; expected one of {VALID_UNPACKERS}")

    target = path.resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {target}")

    detect_warnings: list[str] = []

    if from_extracted:
        if engine_id is not None:
            plugin = get_engine(engine_id)
        else:
            candidates = detect_extracted_engines(target)
            if not candidates:
                raise RuntimeError(
                    f"Could not recognize extracted scripts in {target}. "
                    "Pass --engine <engine_id> explicitly."
                )
            plugin = candidates[0]
            if len(candidates) > 1:
                names = ", ".join(p.engine_id for p in candidates)
                detect_warnings.append(
                    f"Multiple extracted formats matched ({names}); selected {plugin.engine_id}."
                )
        parse_result = plugin.parse(target)
    else:
        if engine_id is not None:
            plugin = get_engine(engine_id)
            for det in detect_engines(target):
                if det.engine_id == plugin.engine_id:
                    detect_warnings.extend(det.warnings)
                    break
        else:
            detections = detect_engines(target)
            if not detections:
                raise RuntimeError(
                    f"Could not detect VN engine in {target}. "
                    "Pass --engine <engine_id> or unpack manually and use --from-extracted."
                )
            top = detections[0]
            plugin = get_engine(top.engine_id)
            detect_warnings.extend(top.warnings)

        if keep_extracted is not None:
            work_dir = keep_extracted.resolve()
            work_dir.mkdir(parents=True, exist_ok=True)
            script_dir = _extract_scripts(plugin, target, work_dir, unpacker, detect_warnings)
            parse_result = plugin.parse(script_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="vncc_") as tmp_dir:
                work_dir = Path(tmp_dir)
                script_dir = _extract_scripts(plugin, target, work_dir, unpacker, detect_warnings)
                parse_result = plugin.parse(script_dir)

    if detect_warnings:
        combined = list(dict.fromkeys(detect_warnings + parse_result.warnings))
        parse_result.warnings = combined

    return count_parse_result(
        parse_result,
        engine_id=plugin.engine_id,
        engine_name=plugin.display_name,
        input_path=str(target),
        profile=profile,
        include_extra=include_extra,
        include_alnum=include_alnum,
        sample_size=sample_size,
    )

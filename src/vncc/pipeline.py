"""End-to-end orchestration: detect -> extract -> parse -> count."""

from __future__ import annotations

from pathlib import Path
import tempfile

from vncc.counter import CountProfile, count_parse_result
from vncc.detector import detect_engines, detect_extracted_engines
from vncc.engines import get_engine
from vncc.models import CountReport


def run_count(
    path: Path,
    *,
    engine_id: str | None = None,
    from_extracted: bool = False,
    profile: CountProfile = "default",
    include_extra: bool = False,
    include_alnum: bool = False,
    sample_size: int = 0,
    keep_extracted: Path | None = None,
) -> CountReport:
    """Run engine detection (if needed), extraction (if needed), parsing, and counting."""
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
            # Still run detection optionally to surface encryption/DRM warnings.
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
            script_dir = plugin.extract(target, work_dir)
            parse_result = plugin.parse(script_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="vncc_") as tmp_dir:
                work_dir = Path(tmp_dir)
                script_dir = plugin.extract(target, work_dir)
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

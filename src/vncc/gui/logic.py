"""Pure-Python GUI state models, path helpers, and export formatters (zero Qt imports)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import csv
import json
from pathlib import Path
from typing import Literal

from vncc.counter import CountProfile
from vncc.extractors.external import UnpackerMode
from vncc.models import CountReport

JobStatus = Literal["Queued", "Counting...", "Done", "Error", "Cancelled"]

CSV_HEADERS = [
    "Folder",
    "Path",
    "Status",
    "Engine ID",
    "Engine Name",
    "Profile",
    "Total Chars",
    "Main Chars",
    "Extra Chars",
    "Dialogue Chars",
    "Narration Chars",
    "Choice Chars",
    "Speaker Chars",
    "Unique Kanji",
    "Lines",
    "Skipped JP",
    "Elapsed (s)",
    "Warnings",
    "Error",
]


@dataclass(slots=True)
class CountOptions:
    """Count settings shared across GUI controls and background workers."""

    engine_id: str | None = None
    from_extracted: bool = False
    profile: CountProfile = "default"
    include_extra: bool = False
    include_alnum: bool = True
    unpacker: UnpackerMode = "auto"
    sample_size: int = 10


@dataclass(slots=True)
class JobRecord:
    """Tracked VN folder job displayed in the GUI results table."""

    job_id: int
    path: Path
    status: JobStatus = "Queued"
    report: CountReport | None = None
    error: str = ""
    elapsed_seconds: float | None = None


def discover_child_vn_folders(parent_dir: Path) -> list[Path]:
    """Return sorted immediate child directories under ``parent_dir``, skipping dot-folders."""
    if not parent_dir.is_dir():
        return []
    children = [
        p.resolve()
        for p in parent_dir.iterdir()
        if p.is_dir() and not p.name.startswith(".")
    ]
    return sorted(children, key=lambda p: p.name.casefold())


def normalize_dropped_paths(raw_paths: Sequence[str | Path]) -> list[Path]:
    """Normalize dropped files/folders to unique existing directories preserving order."""
    unique: list[Path] = []
    seen: set[Path] = set()
    for raw in raw_paths:
        try:
            candidate = Path(raw).resolve()
        except OSError:
            continue
        if candidate.is_file():
            candidate = candidate.parent
        if not candidate.is_dir() or candidate in seen:
            continue
        seen.add(candidate)
        unique.append(candidate)
    return unique


def export_reports_csv(records: Sequence[JobRecord], out_path: Path) -> None:
    """Write tracked job records and count metrics to UTF-8-with-BOM CSV."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADERS)
        for rec in records:
            folder = rec.path.name or str(rec.path)
            elapsed = f"{rec.elapsed_seconds:.2f}" if rec.elapsed_seconds is not None else ""
            rep = rec.report
            if rep is None:
                writer.writerow(
                    [
                        folder,
                        str(rec.path),
                        rec.status,
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        "",
                        elapsed,
                        "",
                        rec.error,
                    ]
                )
            else:
                writer.writerow(
                    [
                        folder,
                        str(rec.path),
                        rec.status,
                        rep.engine_id,
                        rep.engine_name,
                        rep.profile,
                        rep.total_chars,
                        rep.main_chars,
                        rep.extra_chars,
                        rep.dialogue_chars,
                        rep.narration_chars,
                        rep.choice_chars,
                        rep.speaker_chars,
                        rep.unique_kanji,
                        rep.line_count,
                        rep.skipped_jp_count,
                        elapsed,
                        " | ".join(rep.warnings),
                        rec.error,
                    ]
                )


def export_reports_json(records: Sequence[JobRecord], out_path: Path) -> None:
    """Write tracked job records and full CountReport dicts to indented UTF-8 JSON."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = [
        {
            "folder": rec.path.name or str(rec.path),
            "path": str(rec.path),
            "status": rec.status,
            "elapsed_seconds": (
                round(rec.elapsed_seconds, 3) if rec.elapsed_seconds is not None else None
            ),
            "error": rec.error,
            "report": rec.report.to_dict() if rec.report is not None else None,
        }
        for rec in records
    ]
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def format_summary_text(record: JobRecord) -> str:
    """Format a human-readable multi-line summary for display and clipboard copy."""
    folder = record.path.name or str(record.path)
    lines = [
        f"Folder:   {folder}",
        f"Path:     {record.path}",
        f"Status:   {record.status}",
    ]
    if record.elapsed_seconds is not None:
        lines.append(f"Elapsed:  {record.elapsed_seconds:.2f}s")

    rep = record.report
    if rep is not None:
        lines.extend(
            [
                f"Engine:   {rep.engine_name} ({rep.engine_id})",
                f"Profile:  {rep.profile}",
                "",
                f"Total Counted Characters: {rep.total_chars:,}",
                f"Main Story Characters:    {rep.main_chars:,}",
                f"Extra/System Characters:  {rep.extra_chars:,}",
                f"  Dialogue:               {rep.dialogue_chars:,}",
                f"  Narration:              {rep.narration_chars:,}",
                f"  Choices:                {rep.choice_chars:,}",
            ]
        )
        if rep.speaker_chars:
            lines.append(f"  Speakers:               {rep.speaker_chars:,}")
        lines.extend(
            [
                f"Unique Kanji:             {rep.unique_kanji:,}",
                f"Counted Lines:            {rep.line_count:,}",
                f"Skipped JP Snippets:      {rep.skipped_jp_count:,}",
                f"Parsed Files:             {len(rep.file_counts):,}",
            ]
        )
        if rep.warnings:
            lines.append("")
            lines.append(f"Warnings ({len(rep.warnings)}):")
            for w in rep.warnings:
                lines.append(f"  - {w}")

    if record.error:
        lines.append("")
        lines.append(f"Error: {record.error}")

    return "\n".join(lines)

"""Command-line interface for vn-charcount (vncc)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from typing import Optional

from rich.console import Console
from rich.table import Table
import typer

from vncc import __version__
from vncc.counter import VALID_PROFILES
from vncc.detector import detect_engines
from vncc.engines import list_engines
from vncc.extractors import VALID_UNPACKERS, get_external_unpacker_statuses
from vncc.models import ExtractionError
from vncc.pipeline import run_count


def _ensure_utf8_stdio() -> None:
    """Ensure Windows console streams can safely print Japanese characters."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


app = typer.Typer(
    name="vncc",
    help="Modular, engine-aware Japanese character counter for Visual Novels.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Show vn-charcount version."""
    _ensure_utf8_stdio()
    typer.echo(f"vn-charcount {__version__}")


@app.command()
def engines() -> None:
    """List all registered VN engine plugins."""
    _ensure_utf8_stdio()
    console = Console()
    table = Table(title="Registered VN Engines")
    table.add_column("Engine ID", style="cyan", no_wrap=True)
    table.add_column("Display Name", style="white")

    for plugin in list_engines():
        table.add_row(plugin.engine_id, plugin.display_name)
    console.print(table)


@app.command()
def detect(
    path: Path = typer.Argument(..., help="Path to the Visual Novel directory."),
) -> None:
    """Fingerprint a VN directory and list matching engines."""
    _ensure_utf8_stdio()
    console = Console()
    try:
        matches = detect_engines(path)
    except FileNotFoundError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    if not matches:
        console.print(f"[yellow]No supported VN engine detected in:[/yellow] {path}")
        raise typer.Exit(code=1)

    table = Table(title=f"Engine Detection: {path}")
    table.add_column("Engine ID", style="cyan", no_wrap=True)
    table.add_column("Name", style="white")
    table.add_column("Confidence", justify="right", style="green")
    table.add_column("Reason")

    for m in matches:
        table.add_row(m.engine_id, m.display_name, f"{m.confidence:.2f}", m.reason)
    console.print(table)

    for m in matches:
        for w in m.warnings:
            console.print(f"[yellow]Warning ({m.engine_id}):[/yellow] {w}")


@app.command()
def doctor() -> None:
    """Check availability of external unpackers and optional Python libraries."""
    _ensure_utf8_stdio()
    console = Console()
    table = Table(title="vncc Dependency Check")
    table.add_column("Component", style="cyan")
    table.add_column("Status")
    table.add_column("Location / Note")

    for pkg in ("pefile", "UnityPy", "siglus_ssu", "PySide6"):
        spec = importlib.util.find_spec(pkg)
        status = "[green]installed[/green]" if spec else "[yellow]not installed (optional)[/yellow]"
        location = spec.origin if spec and spec.origin else ""
        table.add_row(f"python:{pkg}", status, location)

    seen_tools: set[str] = set()
    for plugin in list_engines():
        for ts in plugin.check_tools():
            if ts.name in seen_tools:
                continue
            seen_tools.add(ts.name)
            status = "[green]available[/green]" if ts.available else "[yellow]missing (optional)[/yellow]"
            loc = ts.path or ts.note
            table.add_row(f"{plugin.engine_id}:{ts.name}", status, loc)

    for ts in get_external_unpacker_statuses():
        if ts.name in seen_tools:
            continue
        status = "[green]available[/green]" if ts.available else "[dim]not found[/dim]"
        loc = ts.path or ts.note
        table.add_row(f"external:{ts.name}", status, loc)

    console.print(table)


@app.command()
def count(
    path: Path = typer.Argument(..., help="VN folder or extracted scripts folder."),
    engine: Optional[str] = typer.Option(
        None, "--engine", "-e", help="Override engine detection with explicit engine ID."
    ),
    from_extracted: bool = typer.Option(
        False,
        "--from-extracted",
        help="Treat PATH as an already-unpacked script folder and skip extraction.",
    ),
    profile: str = typer.Option(
        "default",
        "--profile",
        "-p",
        help="Counting rule preset: default, with-speakers, or raw.",
    ),
    include_extra: bool = typer.Option(
        False,
        "--include-extra",
        help="Include scripts flagged as extra/omake/debug/system in total_chars.",
    ),
    include_alnum: bool = typer.Option(
        True,
        "--include-alnum/--no-include-alnum",
        help="Include ASCII/fullwidth letters and digits (default: on, matches Jiten/JPDB/texthookers).",
    ),
    by_file: bool = typer.Option(
        False,
        "--by-file",
        help="Print per-file character breakdown.",
    ),
    by_group: bool = typer.Option(
        False,
        "--by-group",
        help="Print heuristic per-route / per-section character breakdown.",
    ),
    top_files: int = typer.Option(
        25,
        "--top-files",
        help="Max files shown with --by-file (0 = show all).",
    ),
    debug_sample: int = typer.Option(
        0,
        "--debug-sample",
        help="Show N sampled counted lines and skipped Japanese lines.",
    ),
    json_out: Optional[Path] = typer.Option(
        None,
        "--json",
        help="Write full JSON CountReport to this file path.",
    ),
    keep_extracted: Optional[Path] = typer.Option(
        None,
        "--keep-extracted",
        help="Extract archives into this directory instead of a temporary directory.",
    ),
    unpacker: str = typer.Option(
        "auto",
        "--unpacker",
        help="Extraction backend: auto, native, garbro, or arc_unpacker.",
    ),
) -> None:
    """Count Japanese characters in a Visual Novel or extracted script directory."""
    _ensure_utf8_stdio()
    console = Console()

    if profile not in VALID_PROFILES:
        console.print(
            f"[red]Error:[/red] Invalid profile {profile!r}. Choose from: {', '.join(VALID_PROFILES)}"
        )
        raise typer.Exit(code=2)

    if unpacker not in VALID_UNPACKERS:
        console.print(
            f"[red]Error:[/red] Invalid unpacker {unpacker!r}. Choose from: {', '.join(VALID_UNPACKERS)}"
        )
        raise typer.Exit(code=2)

    try:
        report = run_count(
            path,
            engine_id=engine,
            from_extracted=from_extracted,
            profile=profile,  # type: ignore[arg-type]
            include_extra=include_extra,
            include_alnum=include_alnum,
            sample_size=debug_sample,
            keep_extracted=keep_extracted,
            unpacker=unpacker,  # type: ignore[arg-type]
        )
    except (FileNotFoundError, KeyError, ValueError, ExtractionError, RuntimeError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    summary = Table(title=f"VN Character Count ({report.engine_name})")
    summary.add_column("Metric", style="cyan")
    summary.add_column("Value", justify="right", style="bold white")
    summary.add_row("Engine", f"{report.engine_name} ({report.engine_id})")
    summary.add_row("Profile", report.profile)
    summary.add_row("Total Counted Characters", f"{report.total_chars:,}")
    summary.add_row("Main Story Characters", f"{report.main_chars:,}")
    summary.add_row("Extra/System Characters", f"{report.extra_chars:,}")
    summary.add_row("  Dialogue", f"{report.dialogue_chars:,}")
    summary.add_row("  Narration", f"{report.narration_chars:,}")
    summary.add_row("  Choices", f"{report.choice_chars:,}")
    if report.speaker_chars:
        summary.add_row("  Speakers", f"{report.speaker_chars:,}")
    summary.add_row("Unique Kanji", f"{report.unique_kanji:,}")
    summary.add_row("Counted Lines", f"{report.line_count:,}")
    summary.add_row("Skipped JP Snippets", f"{report.skipped_jp_count:,}")
    console.print(summary)

    for w in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {w}")

    if by_group:
        if report.group_counts:
            gtable = Table(title="Estimated Route / Section Breakdown")
            gtable.add_column("Group", style="cyan")
            gtable.add_column("Files", justify="right")
            gtable.add_column("Chars", justify="right")
            gtable.add_column("Share", justify="right")
            gtable.add_column("Dialogue", justify="right")
            gtable.add_column("Narration", justify="right")
            gtable.add_column("Lines", justify="right")
            gtable.add_column("Top Speakers", style="white")
            for gc in report.group_counts:
                gtable.add_row(
                    gc.group_name,
                    f"{gc.files:,}",
                    f"{gc.chars:,}",
                    f"{gc.share_pct:.1f}%",
                    f"{gc.dialogue_chars:,}",
                    f"{gc.narration_chars:,}",
                    f"{gc.lines:,}",
                    ", ".join(gc.top_speakers),
                )
            console.print(gtable)
        else:
            console.print("[dim]No route/section grouping detected for this title.[/dim]")

    if by_file and report.file_counts:
        ftable = Table(title="Per-File Breakdown")
        ftable.add_column("File", style="cyan")
        ftable.add_column("Chars", justify="right")
        ftable.add_column("Lines", justify="right")
        ftable.add_column("Extra", justify="center")
        shown = report.file_counts if top_files <= 0 else report.file_counts[:top_files]
        for fc in shown:
            ftable.add_row(
                fc.source_file,
                f"{fc.chars:,}",
                f"{fc.lines:,}",
                "yes" if fc.is_extra else "",
            )
        console.print(ftable)
        if top_files > 0 and len(report.file_counts) > top_files:
            console.print(
                f"[dim]Showing top {top_files} of {len(report.file_counts)} files. "
                "Use --top-files 0 to show all.[/dim]"
            )

    if debug_sample > 0:
        if report.sample_counted:
            console.print("\n[bold green]Sample Counted Lines:[/bold green]")
            for item in report.sample_counted:
                spk = f"[{item['speaker']}] " if "speaker" in item else ""
                console.print(f"  ({item['file']} | {item['kind']}) {spk}{item['text']}")
        if report.sample_skipped:
            console.print("\n[bold yellow]Sample Skipped Japanese Lines:[/bold yellow]")
            for item in report.sample_skipped:
                console.print(f"  ({item['file']} | {item['reason']}) {item['text']}")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        console.print(f"[green]Wrote JSON report:[/green] {json_out}")


@app.command()
def gui(
    paths: Optional[list[Path]] = typer.Argument(
        None,
        help="Optional VN folder(s) to open and count immediately.",
    ),
) -> None:
    """Launch the PySide6 desktop GUI."""
    _ensure_utf8_stdio()
    console = Console()
    if importlib.util.find_spec("PySide6") is None:
        console.print(
            '[red]Error:[/red] PySide6 is not installed. Run `pip install -e ".[gui]"` to enable the GUI.'
        )
        raise typer.Exit(code=1)

    from vncc.gui import main as gui_main

    raise typer.Exit(code=gui_main(paths or []))

"""Optional PySide6 desktop GUI package for vn-charcount (lazy-loaded on launch)."""

from __future__ import annotations

from collections.abc import Sequence
import multiprocessing
import os
from pathlib import Path
import sys
import time


def main(paths: Sequence[Path] | None = None) -> int:
    """Launch the PySide6 desktop GUI application."""
    multiprocessing.freeze_support()

    from PySide6.QtCore import QTimer
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

    from vncc.gui.logic import export_reports_json
    from vncc.gui.window import DARK_STYLESHEET, MainWindow

    if paths is None:
        cli_paths = [Path(arg) for arg in sys.argv[1:] if not arg.startswith("-")]
    else:
        cli_paths = list(paths)

    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])

    app.setApplicationName("vn-charcount")
    app.setOrganizationName("vncc")
    app.setFont(QFont("Yu Gothic UI", 10))
    app.setStyleSheet(DARK_STYLESHEET)

    window = MainWindow(initial_paths=cli_paths or None)
    window.show()

    smoke_out = os.environ.get("VNCC_GUI_SMOKE_OUT", "").strip()
    smoke_timer = None
    if smoke_out:
        smoke_path = Path(smoke_out)
        deadline = time.monotonic() + 45.0
        smoke_timer = QTimer(window)
        smoke_timer.setInterval(50)

        def _poll_smoke() -> None:
            records = window._ordered_records()
            done = bool(records) and window._worker is None and all(
                rec.status in ("Done", "Error", "Cancelled") for rec in records
            )
            if done or time.monotonic() >= deadline:
                smoke_timer.stop()
                export_reports_json(records, smoke_path)
                window.close()
                app.quit()

        smoke_timer.timeout.connect(_poll_smoke)
        smoke_timer.start()

    return int(app.exec())

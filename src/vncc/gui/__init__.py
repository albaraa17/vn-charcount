"""Optional PySide6 desktop GUI package for vn-charcount (lazy-loaded on launch)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import sys


def main(paths: Sequence[Path] | None = None) -> int:
    """Launch the PySide6 desktop GUI application."""
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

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
    return int(app.exec())

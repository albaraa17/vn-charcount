"""Phase 11 tests: GUI logic, exports, CLI hooks, and offscreen PySide6 MainWindow."""

from __future__ import annotations

import csv
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from typer.testing import CliRunner

from vncc.cli import app
from vncc.gui.logic import (
    JobRecord,
    discover_child_vn_folders,
    export_reports_csv,
    export_reports_json,
    format_summary_text,
    normalize_dropped_paths,
)
from vncc.models import CountReport, FileCount


def _make_renpy_game(root: Path, files: dict[str, str]) -> Path:
    """Create a minimal unpacked Ren'Py VN folder with .rpy scripts."""
    (root / "renpy").mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / "game" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


class Phase11GuiTests(unittest.TestCase):
    def test_gui_logic_discovery_normalization_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vn_b = root / "ものべのテスト"
            vn_a = root / "AlphaVN"
            dot_dir = root / ".hidden"
            vn_b.mkdir()
            vn_a.mkdir()
            dot_dir.mkdir()
            sample_file = vn_a / "notes.txt"
            sample_file.write_text("hi", encoding="utf-8")

            discovered = discover_child_vn_folders(root)
            self.assertEqual(discovered, [vn_a.resolve(), vn_b.resolve()])
            self.assertEqual(discover_child_vn_folders(root / "missing"), [])

            dropped = normalize_dropped_paths(
                [vn_b, sample_file, vn_a, root / "nonexistent", vn_b]
            )
            self.assertEqual(dropped, [vn_b.resolve(), vn_a.resolve()])

            rep = CountReport(
                engine_id="renpy",
                engine_name="Ren'Py",
                input_path=str(vn_b),
                profile="default",
                total_chars=1234,
                main_chars=1200,
                extra_chars=34,
                dialogue_chars=900,
                narration_chars=300,
                choice_chars=0,
                speaker_chars=50,
                unique_kanji=210,
                line_count=120,
                file_counts=[
                    FileCount(
                        source_file="script.rpy",
                        chars=1200,
                        dialogue_chars=900,
                        narration_chars=300,
                        choice_chars=0,
                        speaker_chars=50,
                        lines=120,
                        is_extra=False,
                    )
                ],
                warnings=["Sample warning"],
                skipped_jp_count=3,
            )
            records = [
                JobRecord(job_id=1, path=vn_b, status="Done", report=rep, elapsed_seconds=1.25),
                JobRecord(job_id=2, path=vn_a, status="Error", error="Missing archive", elapsed_seconds=0.10),
            ]

            csv_path = root / "out" / "counts.csv"
            export_reports_csv(records, csv_path)
            raw_bytes = csv_path.read_bytes()
            self.assertTrue(raw_bytes.startswith(b"\xef\xbb\xbf"))
            with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[0][0], "Folder")
            self.assertEqual(rows[1][0], "ものべのテスト")
            self.assertEqual(rows[1][6], "1234")
            self.assertEqual(rows[1][17], "Sample warning")
            self.assertEqual(rows[2][2], "Error")
            self.assertEqual(rows[2][18], "Missing archive")

            json_path = root / "out" / "counts.json"
            export_reports_json(records, json_path)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 2)
            self.assertEqual(data[0]["folder"], "ものべのテスト")
            self.assertEqual(data[0]["report"]["total_chars"], 1234)
            self.assertIsNone(data[1]["report"])

            summary = format_summary_text(records[0])
            self.assertIn("1,234", summary)
            self.assertIn("Sample warning", summary)
            self.assertIn("Missing archive", format_summary_text(records[1]))

    def test_cli_gui_help_missing_dep_and_doctor(self) -> None:
        runner = CliRunner()

        res_help = runner.invoke(app, ["gui", "--help"])
        self.assertEqual(res_help.exit_code, 0, msg=res_help.output)
        self.assertIn("Launch the PySide6 desktop GUI.", res_help.output)

        res_doc = runner.invoke(app, ["doctor"])
        self.assertEqual(res_doc.exit_code, 0, msg=res_doc.output)
        self.assertIn("PySide6", res_doc.output)
        self.assertIn("installed", res_doc.output)

        orig_find_spec = importlib.util.find_spec

        def _hide_pyside6(name: str, *args, **kwargs):  # type: ignore[no-untyped-def]
            if name == "PySide6":
                return None
            return orig_find_spec(name, *args, **kwargs)

        with mock.patch("vncc.cli.importlib.util.find_spec", side_effect=_hide_pyside6):
            res_missing = runner.invoke(app, ["gui"])
        self.assertEqual(res_missing.exit_code, 1)
        self.assertIn("pip install", res_missing.output)

    def test_main_window_offscreen_count_sort_and_details(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication

        from vncc.gui.window import COL_FOLDER, COL_STATUS, COL_TOTAL, MainWindow

        app_qt = QApplication.instance()
        if app_qt is None:
            app_qt = QApplication([])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vn_small = _make_renpy_game(
                root / "SmallVN",
                {
                    "ch01.rpy": (
                        'define s = Character("紗雪")\n'
                        'label start:\n'
                        '    s "「おはよう！」"\n'
                    )
                },
            )
            vn_large = _make_renpy_game(
                root / "LargeVN",
                {
                    "ch01.rpy": (
                        'define s = Character("紗雪")\n'
                        'label start:\n'
                        '    s "「今日はとてもいい天気ですね！」"\n'
                        '    "静かな朝の風が吹いていた。"\n'
                    ),
                    "ch02.rpy": '    "二章のテスト文章です。"\n',
                },
            )

            win = MainWindow()
            try:
                added = win.add_folders([vn_small, vn_large], auto_start=False)
                self.assertEqual(added, 2)
                self.assertEqual(win.results_table.rowCount(), 2)

                # Sort before starting to verify job_id lookup tracks rows across sort order.
                win.results_table.sortItems(COL_FOLDER, Qt.SortOrder.AscendingOrder)
                win.start_counting()

                deadline = time.monotonic() + 15.0
                while win._worker is not None and time.monotonic() < deadline:
                    app_qt.processEvents()
                    time.sleep(0.01)
                app_qt.processEvents()

                self.assertIsNone(win._worker)

                # Expected counts: SmallVN = おはよう (4); LargeVN = 今日はとてもいい天気ですね (13) + 静かな朝の風が吹いていた (12) + 二章のテスト文章です (10) = 35.
                small_id = next(jid for jid, r in win._records.items() if r.path == vn_small.resolve())
                large_id = next(jid for jid, r in win._records.items() if r.path == vn_large.resolve())

                small_row = win._find_row_by_job_id(small_id)
                large_row = win._find_row_by_job_id(large_id)
                self.assertIsNotNone(small_row)
                self.assertIsNotNone(large_row)
                self.assertEqual(win.results_table.item(small_row, COL_STATUS).text(), "Done")
                self.assertEqual(win.results_table.item(small_row, COL_TOTAL).text(), "4")
                self.assertEqual(win.results_table.item(large_row, COL_STATUS).text(), "Done")
                self.assertEqual(win.results_table.item(large_row, COL_TOTAL).text(), "35")

                # Numeric sort puts 35 before 4 when descending.
                win.results_table.sortItems(COL_TOTAL, Qt.SortOrder.DescendingOrder)
                self.assertEqual(win._find_row_by_job_id(large_id), 0)
                self.assertEqual(win._find_row_by_job_id(small_id), 1)

                # Selecting row 0 populates Summary, Files (with filter), and Samples tabs.
                win.results_table.selectRow(0)
                app_qt.processEvents()
                self.assertIn("35", win.summary_edit.toPlainText())
                self.assertEqual(win.files_table.rowCount(), 2)
                win.file_filter_edit.setText("ch02")
                self.assertEqual(win.files_table.rowCount(), 1)
                self.assertIn("二章", win.sample_counted_edit.toPlainText())
            finally:
                win.close()
                app_qt.processEvents()

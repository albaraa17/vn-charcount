"""Phase 14 tests: heuristic route/section grouping, --by-group CLI, and GUI subtotals."""

from __future__ import annotations

from collections import Counter
import os
from pathlib import Path
import tempfile
import time
import unittest

from typer.testing import CliRunner

from vncc.cli import app
from vncc.models import FileCount
from vncc.utils.grouping import group_file_counts, normalize_speaker_name


def _fc(name: str, chars: int, lines: int = 10, is_extra: bool = False) -> FileCount:
    return FileCount(
        source_file=name,
        chars=chars,
        dialogue_chars=chars // 2,
        narration_chars=chars - (chars // 2),
        choice_chars=0,
        speaker_chars=0,
        lines=lines,
        is_extra=is_extra,
    )


class Phase14GroupingTests(unittest.TestCase):
    def test_group_file_counts_strategies_and_speaker_normalization(self) -> None:
        self.assertEqual(normalize_speaker_name("【桜小路ルナ＠通常】"), "桜小路ルナ")
        self.assertEqual(normalize_speaker_name("ヒロイン@happy"), "ヒロイン")
        self.assertEqual(normalize_speaker_name("？？？"), "")

        # Single file returns []
        self.assertEqual(group_file_counts([_fc("only.ks", 500)]), [])

        # Strategy 1: delimiter_prefix (Monobeno style) + speaker counts
        mono = [
            _fc("ありす_01_a.txt.scn", 300),
            _fc("ありす_02_b.txt.scn", 200),
            _fc("すみtrue_01.txt.scn", 250),
            _fc("すみtrue_02.txt.scn", 150),
            _fc("scn/共通_sh_01.txt.scn", 100),
            _fc("scn/共通_sh_02.txt.scn", 50, is_extra=True),
        ]
        spks = {
            "ありす_01_a.txt.scn": Counter({"ありす": 20, "透": 5}),
            "すみtrue_01.txt.scn": Counter({"すみ": 18}),
            "scn/共通_sh_01.txt.scn": Counter({"夏葉": 10}),
        }
        res_mono = group_file_counts(mono, spks, include_extra=False)
        self.assertEqual([(g.group_name, g.chars, g.files) for g in res_mono], [
            ("ありす", 500, 2),
            ("すみtrue", 400, 2),
            ("scn/共通", 100, 1),
        ])
        self.assertEqual(res_mono[0].top_speakers, ["ありす", "透"])
        self.assertAlmostEqual(sum(g.share_pct for g in res_mono), 100.0, places=0)

        # Strategy 2: second_token_alpha (Hentai Prison style)
        hp = [
            _fc("script/d01_c01_1.ast", 400),
            _fc("script/d01_c02_1.ast", 300),
            _fc("script/d04_nk07_2.ast", 200),
            _fc("script/d04_nk08_1.ast", 100),
        ]
        res_hp = group_file_counts(hp)
        self.assertEqual([(g.group_name, g.chars) for g in res_hp], [("c*", 700), ("nk*", 300)])

        # Strategy 3a: alpha_prefix single folder (IKURA Kazoku Keikaku style)
        ikura = [
            _fc("SNR00.ISF", 300),
            _fc("SNR01.ISF", 200),
            _fc("SNRA1.ISF", 150),
            _fc("SNRA2.ISF", 100),
            _fc("SNRR1.ISF", 120),
            _fc("SNRR2.ISF", 80),
        ]
        res_ikura = group_file_counts(ikura)
        self.assertEqual([(g.group_name, g.chars) for g in res_ikura], [
            ("SNR*", 500),
            ("SNRA*", 250),
            ("SNRR*", 200),
        ])

        # Strategy 3b: multi-folder + alpha_prefix (Qlie Tsuriotsu style)
        tsuri = [
            _fc("arc_06_data6/scenario/本編/c00_01a.s", 400),
            _fc("arc_06_data6/scenario/本編/c00_02a.s", 200),
            _fc("arc_06_data6/scenario/本編/l00_01a.s", 300),
            _fc("arc_06_data6/scenario/本編/l00_02a.s", 100),
            _fc("arc_06_data6/scenario/アフター/haas01.s", 180),
            _fc("arc_06_data6/scenario/アフター/haas02.s", 120),
        ]
        res_tsuri = group_file_counts(tsuri)
        self.assertEqual([(g.group_name, g.chars) for g in res_tsuri], [
            ("本編/c*", 600),
            ("本編/l*", 400),
            ("アフター/haas*", 300),
        ])

        # Strategy 4: prefix_plus_digit (BGI Eustia style)
        eustia = [
            _fc("aiy00010", 250),
            _fc("aiy00020", 150),
            _fc("aiy10010", 180),
            _fc("aiy10020", 120),
            _fc("aiy20010", 200),
            _fc("aiy20020", 100),
        ]
        res_eustia = group_file_counts(eustia)
        self.assertEqual([(g.group_name, g.chars) for g in res_eustia], [
            ("aiy0*", 400),
            ("aiy1*", 300),
            ("aiy2*", 300),
        ])

        # Strategy 5: folder_only (numeric stems inside route folders)
        folders = [
            _fc("route_a/001.ks", 300),
            _fc("route_a/002.ks", 200),
            _fc("route_b/001.ks", 250),
            _fc("route_b/002.ks", 150),
        ]
        res_folders = group_file_counts(folders)
        self.assertEqual([(g.group_name, g.chars) for g in res_folders], [
            ("route_a", 500),
            ("route_b", 400),
        ])

    def test_cli_by_group_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "renpy").mkdir()
            (root / "game").mkdir()
            (root / "game" / "route_a_01.rpy").write_text(
                'define l = Character("ルナ")\nlabel start:\n    l "「おはよう」"\n',
                encoding="utf-8",
            )
            (root / "game" / "route_a_02.rpy").write_text(
                'label a2:\n    l "「いい天気だね」"\n',
                encoding="utf-8",
            )
            (root / "game" / "route_b_01.rpy").write_text(
                'define m = Character("瑞穂")\nlabel b1:\n    m "「こんにちは」"\n',
                encoding="utf-8",
            )
            (root / "game" / "route_b_02.rpy").write_text(
                'label b2:\n    m "「紅茶をどうぞ」"\n',
                encoding="utf-8",
            )

            res = CliRunner().invoke(app, ["count", str(root), "--by-group"])
            self.assertEqual(res.exit_code, 0, msg=res.output)
            self.assertIn("Estimated Route / Section Breakdown", res.output)
            self.assertIn("route_a", res.output)
            self.assertIn("route_b", res.output)

    def test_gui_groups_tab_and_live_files_subtotal(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from vncc.gui.window import MainWindow

        app_qt = QApplication.instance()
        if app_qt is None:
            app_qt = QApplication([])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "renpy").mkdir()
            (root / "game").mkdir()
            (root / "game" / "alpha_01.rpy").write_text(
                'define a = Character("愛リス")\nlabel a1:\n    a "「あいうえお」"\n',
                encoding="utf-8",
            )
            (root / "game" / "alpha_02.rpy").write_text(
                'label a2:\n    a "「かきく」"\n',
                encoding="utf-8",
            )
            (root / "game" / "beta_01.rpy").write_text(
                'define b = Character("咲希")\nlabel b1:\n    b "「さしすせ」"\n',
                encoding="utf-8",
            )
            (root / "game" / "beta_02.rpy").write_text(
                'label b2:\n    b "「たち」"\n',
                encoding="utf-8",
            )

            win = MainWindow()
            try:
                win.add_folders([root], auto_start=False)
                win.start_counting()
                deadline = time.monotonic() + 15.0
                while win._worker is not None and time.monotonic() < deadline:
                    app_qt.processEvents()
                    time.sleep(0.01)
                app_qt.processEvents()

                self.assertIsNone(win._worker)
                win.results_table.selectRow(0)
                app_qt.processEvents()

                # Groups tab populated cleanly with alpha & beta
                self.assertEqual(win.groups_table.rowCount(), 2)
                self.assertEqual(win.groups_table.item(0, 0).text(), "alpha")
                self.assertEqual(win.groups_table.item(0, 2).text(), "8")
                self.assertEqual(win.groups_table.item(1, 0).text(), "beta")
                self.assertEqual(win.groups_table.item(1, 2).text(), "6")

                # Unfiltered subtotal: 4 of 4 files, 14 chars
                self.assertIn("Showing 4 of 4 files", win.files_subtotal_label.text())
                self.assertIn("14 chars", win.files_subtotal_label.text())

                # Filtered subtotal updates live when typing "beta"
                win.file_filter_edit.setText("beta")
                app_qt.processEvents()
                self.assertEqual(win.files_table.rowCount(), 2)
                self.assertIn("Showing 2 of 4 files", win.files_subtotal_label.text())
                self.assertIn("6 chars", win.files_subtotal_label.text())
            finally:
                win.close()
                app_qt.processEvents()

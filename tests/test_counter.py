"""Unit tests for canonical Japanese counting, encodings, and extra heuristics."""

from __future__ import annotations

import unittest

from vncc.counter import (
    count_chars_in_text,
    count_parse_result,
    has_japanese,
    is_jp_char,
    is_kana,
    is_kanji,
    strip_common_ruby,
)
from vncc.models import ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import decode_bytes
from vncc.utils.extra import is_extra_script


class CounterTests(unittest.TestCase):
    def test_char_classification(self) -> None:
        for ch in ("漢", "字", "々", "〆", "〇"):
            self.assertTrue(is_kanji(ch), ch)
            self.assertTrue(is_jp_char(ch), ch)
        for ch in ("あ", "ん", "ゝ", "ゞ", "ア", "ン", "ー", "ヽ", "ヾ", "ｱ", "ﾝ"):
            self.assertTrue(is_kana(ch), ch)
            self.assertTrue(is_jp_char(ch), ch)
        for ch in ("「", "」", "。", "、", "！", "？", "…", " ", "\u3000", "A", "1"):
            self.assertFalse(is_jp_char(ch), ch)

    def test_strip_common_ruby(self) -> None:
        self.assertEqual(strip_common_ruby("｜強敵《とも》と戦う"), "強敵と戦う")
        self.assertEqual(strip_common_ruby("|紅蓮《ぐれん》の炎"), "紅蓮の炎")
        self.assertEqual(strip_common_ruby("[運命/さだめ]の出会い"), "運命の出会い")
        # Non-kana inside [a/b] should not be stripped as furigana.
        self.assertEqual(strip_common_ruby("[menu/option]"), "[menu/option]")

    def test_count_profiles(self) -> None:
        sample = "「こんにちは、世界！」"
        self.assertEqual(count_chars_in_text(sample, profile="default"), 7)
        self.assertEqual(count_chars_in_text("HP100回復", profile="default"), 7)
        self.assertEqual(
            count_chars_in_text("HP100回復", profile="default", include_alnum=False), 2
        )
        self.assertEqual(count_chars_in_text(sample, profile="raw"), 11)

    def test_count_parse_result_breakdown(self) -> None:
        pr = ParseResult(
            units=[
                ScriptUnit("01_ch1.txt", "speaker", "主人公"),
                ScriptUnit("01_ch1.txt", "dialogue", "「おはよう、｜明日《あした》！」", speaker="主人公"),
                ScriptUnit("01_ch1.txt", "narration", "朝日が昇る。"),
                ScriptUnit("01_ch1.txt", "choice", "学校に行く"),
                ScriptUnit("01_ch1.txt", "dialogue", "Hello!", language="en"),
                ScriptUnit("omake.txt", "dialogue", "おまけです", is_extra=True),
            ],
            skipped=[
                SkippedUnit("01_ch1.txt", "白", "macro_arg"),
                SkippedUnit("01_ch1.txt", "BGM01", "command_arg"),
            ],
        )
        rep = count_parse_result(
            pr,
            engine_id="dummy",
            engine_name="Dummy",
            input_path=".",
            profile="default",
            sample_size=5,
        )
        # "おはよう明日" (6) + "朝日が昇る" (5) + "学校に行く" (5) = 16
        self.assertEqual(rep.total_chars, 16)
        self.assertEqual(rep.main_chars, 16)
        self.assertEqual(rep.extra_chars, 5)
        self.assertEqual(rep.dialogue_chars, 6)
        self.assertEqual(rep.narration_chars, 5)
        self.assertEqual(rep.choice_chars, 5)
        self.assertEqual(rep.speaker_chars, 0)
        self.assertEqual(rep.unique_kanji, 7)  # 明, 日, 朝, 昇, 学, 校, 行
        self.assertEqual(rep.skipped_jp_count, 1)
        self.assertEqual(len(rep.sample_skipped), 1)
        self.assertEqual(len(rep.sample_counted), 3)

        rep_spk = count_parse_result(
            pr,
            engine_id="dummy",
            engine_name="Dummy",
            input_path=".",
            profile="with-speakers",
            include_extra=True,
        )
        # Main (16 + 3 speaker = 19) + Extra (5) = 24
        self.assertEqual(rep_spk.total_chars, 24)
        self.assertEqual(rep_spk.speaker_chars, 3)

    def test_has_japanese(self) -> None:
        self.assertTrue(has_japanese("テスト"))
        self.assertFalse(has_japanese("12345 ABC !?"))

    def test_decode_bytes(self) -> None:
        cp932_text = "①テスト～Ⅰ"
        self.assertEqual(decode_bytes(cp932_text.encode("cp932")), cp932_text)
        text = "①テスト〜Ⅰ"
        self.assertEqual(decode_bytes(text.encode("utf-8")), text)
        self.assertEqual(decode_bytes(b"\xff\xfe" + text.encode("utf-16-le")), text)
        script_utf16 = "label: ①テスト〜Ⅰ\r\n"
        self.assertEqual(decode_bytes(script_utf16.encode("utf-16-le")), script_utf16)

    def test_extra_script_heuristic(self) -> None:
        self.assertTrue(is_extra_script("debug_01.ks"))
        self.assertTrue(is_extra_script("system/init.ks"))
        self.assertTrue(is_extra_script("omake.ast"))
        self.assertTrue(is_extra_script("00_macro.ks"))
        self.assertTrue(is_extra_script("staffroll.dat.csv"))
        # Must NOT false-positive on normal chapter names containing substrings.
        self.assertFalse(is_extra_script("system_shock.ks"))
        self.assertFalse(is_extra_script("chapter01_system_shock.ks"))
        self.assertFalse(is_extra_script("contest_day1.ast"))
        self.assertFalse(is_extra_script("scene_001.ss"))


if __name__ == "__main__":
    unittest.main()

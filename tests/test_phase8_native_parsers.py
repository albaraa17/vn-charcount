"""Phase 8 tests: native LucaSystem SCRIPT.PAK/bytecode and Light.vn .mcdat/CSV parsers."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import tempfile
import unittest

from vncc.detector import detect_engines
from vncc.engines.lightvn import decrypt_mcdat_bytes
from vncc.models import ExtractionError
from vncc.pipeline import run_count


def _luca_inst(op: int, flg: int, body: bytes) -> bytes:
    raw = struct.pack("<HBB", 4 + len(body), op, flg) + body
    if len(raw) & 1:
        raw += b"\x00"
    return raw


def _luca_len_str(text: str) -> bytes:
    return struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\x00\x00"


def _build_luca_pak(entries: list[tuple[str, bytes]], block_size: int = 4) -> bytes:
    count = len(entries)
    table_off = 0x28
    name_off = table_off + count * 8
    name_blob = b"".join(name.encode("cp932") + b"\x00" for name, _ in entries)
    raw_data_off = name_off + len(name_blob)
    pad_hdr = (-raw_data_off) % block_size
    data_off = raw_data_off + pad_hdr

    cursor = data_off
    table = bytearray()
    payloads = bytearray()
    for _name, blob in entries:
        off_sec = cursor // block_size
        table.extend(struct.pack("<II", off_sec, len(blob)))
        payloads.extend(blob)
        pad = (-len(blob)) % block_size
        if pad:
            payloads.extend(b"\x00" * pad)
        cursor += len(blob) + pad

    header = struct.pack("<IIIIIIIIII", data_off, count, 1, block_size, 0, 0, 0, 0, 0x600, name_off)
    return header + bytes(table) + name_blob + (b"\x00" * pad_hdr) + bytes(payloads)


class Phase8NativeParsersTests(unittest.TestCase):
    def test_lucasystem_script_pak_and_bytecode(self) -> None:
        # Story script with op=0x24 MESSAGE, op=0x28 SELECT, op=0x2b narration
        story = bytearray()
        story.extend(
            _luca_inst(
                0x24,
                3,
                b"\x3f\x00\x02\x00\x87\x0f"
                + _luca_len_str("@秋五@「$[嬌声$/きょうせい$]が響く」"),
            )
        )
        story.extend(
            _luca_inst(
                0x24,
                3,
                b"\x40\x00\x03\x00\x00\x00" + _luca_len_str("手紙$I2{MAX-41}"),
            )
        )
        story.extend(
            _luca_inst(
                0x24,
                3,
                b"\x41\x00\x04\x00\x88\x02" + _luca_len_str("@凛@$S(72)「そ・れ」"),
            )
        )
        story.extend(
            _luca_inst(
                0x28,
                1,
                b"\xfe\x00am\x00\x00\x00\x00\x00\x40" + _luca_len_str("引き受ける$d断る"),
            )
        )
        story.extend(
            _luca_inst(
                0x2B,
                3,
                b"\x88\x00\x00\x00\x00\xee\x26" + _luca_len_str("海の音。") + b"\x19",
            )
        )

        # System variable table starting with '_' must be ignored
        sys_var = _luca_inst(
            0x24,
            1,
            b"\x00\x00\x00\x00\x00\x00" + _luca_len_str("プロローグをスキップしますか"),
        )

        pak_bytes = _build_luca_pak(
            [
                ("0206-01-00", bytes(story)),
                ("_varstr", sys_var),
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cartagra.exe").write_bytes(b"MZ" + b"\x00" * 64 + b"LucaSystem\x00PROTOTYPE\x00")
            (root / "files").mkdir()
            (root / "files" / "SCRIPT.PAK").write_bytes(pak_bytes)

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "lucasystem")

            rep_def = run_count(root)
            self.assertEqual(rep_def.engine_id, "lucasystem")
            # Dialogue: 嬌声が響く (5) + それ (2) = 7 (since ・ is punctuation)
            # Wait: そ・れ -> 2 kana chars
            # Narration: 手紙 (2) + 海の音 (3) = 5
            # Choice: 引き受ける (5) + 断る (2) = 7
            # Total default = 19, speaker_chars = 0
            self.assertEqual(rep_def.dialogue_chars, 7)
            self.assertEqual(rep_def.narration_chars, 5)
            self.assertEqual(rep_def.choice_chars, 7)
            self.assertEqual(rep_def.speaker_chars, 0)
            self.assertEqual(rep_def.total_chars, 19)

            rep_spk = run_count(root, profile="with-speakers")
            # Adds 秋五 (2) + 凛 (1) = 3 speaker chars -> 22
            self.assertEqual(rep_spk.speaker_chars, 3)
            self.assertEqual(rep_spk.total_chars, 22)

    def test_lightvn_mcdat_roundtrip_all_sizes(self) -> None:
        manifest_plain = b'{"scripts/a.csv":"Data/_/1.mcdat","scripts/b.txt":"Data/_/2.mcdat"}'
        self.assertEqual(
            decrypt_mcdat_bytes(decrypt_mcdat_bytes(manifest_plain, full=True), full=True),
            manifest_plain,
        )
        large_plain = (b"A" * 110) + b"MIDDLE_UNTOUCHED" + (b"Z" * 110)
        large_enc = decrypt_mcdat_bytes(large_plain, full=False)
        self.assertIn(b"MIDDLE_UNTOUCHED", large_enc)
        self.assertEqual(decrypt_mcdat_bytes(large_enc, full=False), large_plain)

        small_104 = (
            b"\nbookmark first\n\nscript /Plugins/SGS_Stage/macros.txt\n\n"
            b'globalvar cam = "cam"\nsaveGlobalVars\n\nscript_fin\n'
        )
        self.assertEqual(len(small_104), 104)
        self.assertEqual(
            decrypt_mcdat_bytes(decrypt_mcdat_bytes(small_104, full=False), full=False),
            small_104,
        )

    def test_lightvn_native_mcdat_csv_story_and_txt_fallback(self) -> None:
        manifest = {
            "scripts/scenario_tables/ch01.csv": "Data/_/1.mcdat",
            "scripts/scenario01.txt": "Data/_/2.mcdat",
            "shaders/blur.txt": "Data/_/3.mcdat",
            "bgm/track.ogg": "Data/_/4.mcdat",
        }
        csv_text = (
            "jpn,chn,eng\n"
            "　<ruby かがや>色赫</>ける、,cn1,en1\n"
            ".　許さない。,cn2,en2\n"
            "「おはよう！」,cn3,en3\n"
            "/* comment padded line 01234567890123456789012345678901234567890123456789 */\n"
        )
        cmd_txt = (
            "script system/initial.txt MainEnv\n"
            'setSFX 0 "どっくん"\n'
            "移動2 bg1 680 0 500 a3\n"
            "特殊効果 cg3 black_and_white.txt 1000\n"
            "待機　動画終了\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "Data" / "_"
            data_dir.mkdir(parents=True)
            (root / "LightTests.exe").write_bytes(b"MZ\x00Light.vn\x00")
            (data_dir / "0.mcdat").write_bytes(
                decrypt_mcdat_bytes(json.dumps(manifest).encode("utf-8"), full=True)
            )
            (data_dir / "1.mcdat").write_bytes(
                decrypt_mcdat_bytes(csv_text.encode("utf-8"), full=False)
            )
            (data_dir / "2.mcdat").write_bytes(
                decrypt_mcdat_bytes(cmd_txt.encode("utf-8"), full=False)
            )
            (data_dir / "3.mcdat").write_bytes(b"SHADER_IGNORED")
            (data_dir / "4.mcdat").write_bytes(b"AUDIO_IGNORED")

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "lightvn")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "lightvn")
            # Narration: 色赫ける (4) + 許さない (4) = 8; Dialogue: おはよう (4)
            # Notice comment/ASCII padded row and command-only scenario01.txt are excluded.
            self.assertEqual(rep.narration_chars, 8)
            self.assertEqual(rep.dialogue_chars, 4)
            self.assertEqual(rep.total_chars, 12)

            # Corrupt 0.mcdat must raise ExtractionError
            bad_dir = root / "bad_lightvn"
            (bad_dir / "Data" / "_").mkdir(parents=True)
            (bad_dir / "LightTests.exe").write_bytes(b"MZ")
            (bad_dir / "Data" / "_" / "0.mcdat").write_bytes(b"NOT_VALID_MANIFEST")
            with self.assertRaises(ExtractionError):
                run_count(bad_dir)

            # Pure .txt fallback (no CSVs in manifest) still counts dialogue/narration cleanly
            txt_game = root / "txt_only_lightvn"
            (txt_game / "Data" / "_").mkdir(parents=True)
            (txt_game / "LightTests.exe").write_bytes(b"MZ")
            txt_manifest = {"scripts/ch01.txt": "Data/_/1.mcdat"}
            txt_script = (
                "script system/init.txt\n"
                "/* ブロックコメント無視 */\n"
                "移動2 bg 0 0\n"
                "「花音！」\n"
                "静かな森。\n"
            )
            (txt_game / "Data" / "_" / "0.mcdat").write_bytes(
                decrypt_mcdat_bytes(json.dumps(txt_manifest).encode("utf-8"), full=True)
            )
            (txt_game / "Data" / "_" / "1.mcdat").write_bytes(
                decrypt_mcdat_bytes(txt_script.encode("utf-8"), full=False)
            )
            rep_txt = run_count(txt_game)
            self.assertEqual(rep_txt.engine_id, "lightvn")
            # 花音 (2) + 静かな森 (4) = 6
            self.assertEqual(rep_txt.total_chars, 6)
            self.assertEqual(rep_txt.skipped_jp_count, 1)  # 移動2 bg 0 0


if __name__ == "__main__":
    unittest.main()

"""Phase 3 tests: Ren'Py, CatSystem2, NScripter, LucaSystem, and Qlie."""

from __future__ import annotations

from pathlib import Path
import pickle
import struct
import tempfile
import unittest
import zlib

from typer.testing import CliRunner

from vncc.cli import app
from vncc.detector import detect_engines
from vncc.pipeline import run_count


def _build_rpa3(files: dict[str, bytes], key: int = 0xDEADBEEF) -> bytes:
    body = bytearray()
    header_placeholder = b"RPA-3.0 " + (b"0" * 16) + f" {key:08x}\n".encode("ascii")
    body.extend(header_placeholder)

    index: dict[str, list[tuple[int, int, bytes]]] = {}
    for rel, content in files.items():
        offset = len(body)
        body.extend(content)
        index[rel] = [(offset ^ key, len(content) ^ key, b"")]

    index_offset = len(body)
    comp_index = zlib.compress(pickle.dumps(index, protocol=4))
    body.extend(comp_index)

    real_header = f"RPA-3.0 {index_offset:016x} {key:08x}\n".encode("ascii")
    assert len(real_header) == len(header_placeholder)
    body[: len(real_header)] = real_header
    return bytes(body)


def _build_cst(entries: list[tuple[int, str]]) -> bytes:
    pool = bytearray()
    for rec_type, txt in entries:
        pool.append(0x01)
        pool.append(rec_type)
        pool.extend(txt.encode("cp932"))
        pool.append(0x00)
    inner_header = struct.pack("<IIII", len(pool), len(entries), 0, 0)
    body = inner_header + bytes(pool)
    comp = zlib.compress(body)
    outer = struct.pack("<8sII", b"CatScene", len(comp), len(body))
    return outer + comp


def _build_kif_int(files: dict[str, bytes]) -> bytes:
    header = struct.pack("<4sI", b"KIF\x00", len(files))
    data_start = 8 + len(files) * 72
    table = bytearray()
    blobs = bytearray()
    cur_off = data_start
    for name, payload in files.items():
        table.extend(name.encode("cp932")[:64].ljust(64, b"\x00"))
        table.extend(struct.pack("<II", cur_off, len(payload)))
        blobs.extend(payload)
        cur_off += len(payload)
    return header + bytes(table) + bytes(blobs)


class Phase3EngineTests(unittest.TestCase):
    def test_renpy_rpa3_and_rpy(self) -> None:
        rpy_main = (
            'define s = Character("紗雪")\n'
            "label start:\n"
            '    s "「{rb}明日{/rb}{rt}あした{/rt}も頑張ろうね！」"\n'
            '    "静かな夜。[player_name]"\n'
            "    menu:\n"
            '        "返事をする":\n'
            "            jump next\n"
        )
        rpy_tl = 'translate english start:\n    s "Let\'s do our best tomorrow!"\n'
        rpy_tl_jp = 'translate english start_extra:\n    s "これは翻訳ファイルなのでスキップ"\n'

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "renpy").mkdir()
            (root / "game").mkdir()
            rpa = _build_rpa3(
                {
                    "script.rpy": rpy_main.encode("utf-8"),
                    "tl/english/script.rpy": rpy_tl.encode("utf-8"),
                    "game/tl/english/extra.rpy": rpy_tl_jp.encode("utf-8"),
                }
            )
            (root / "game" / "archive.rpa").write_bytes(rpa)

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "renpy")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "renpy")
            # 明日も頑張ろうね (8) + 静かな夜 (4) + 返事をする (5) = 17
            self.assertEqual(rep.total_chars, 17)
            self.assertEqual(rep.dialogue_chars, 8)
            self.assertEqual(rep.narration_chars, 4)
            self.assertEqual(rep.choice_chars, 5)

    def test_catsystem2_int_and_cst(self) -> None:
        cst = _build_cst(
            [
                (0x21, "悠真"),
                (0x20, "「おはよう\\@！」"),
                (0x30, "select 教室へ行く 屋上へ行く"),
                (0x30, "cg 青空"),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scene.int").write_bytes(_build_kif_int({"ch01.cst": cst}))

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "catsystem2")

            rep = run_count(root, sample_size=10)
            self.assertEqual(rep.engine_id, "catsystem2")
            # おはよう (4) + 教室へ行く (5) + 屋上へ行く (5) = 14
            self.assertEqual(rep.total_chars, 14)
            self.assertEqual(rep.choice_chars, 10)
            self.assertEqual(rep.skipped_jp_count, 1)  # "cg 青空"

    def test_nscripter_xor84_nscript_dat(self) -> None:
        script = (
            "; comment\n"
            "*start\n"
            "bg black, 1\n"
            "【美咲】「(漢字/かんじ)の練習！」@\n"
            "静かな部屋。\\\n"
            'select "進む", *lbl1, "戻る", *lbl2\n'
        )
        encoded = bytes(b ^ 0x84 for b in script.encode("cp932"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nscript.dat").write_bytes(encoded)

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "nscripter")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "nscripter")
            # 漢字の練習 (5) + 静かな部屋 (5) + 進む (2) + 戻る (2) = 14
            self.assertEqual(rep.total_chars, 14)
            self.assertEqual(rep.choice_chars, 4)

    def test_lucasystem_extracted_txt(self) -> None:
        txt = (
            "; LucaSystem dump\n"
            "MESSAGE 【紗雪】「$[明日/あした]会おうね$n」\n"
            "SELECT 行く | 行かない\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "001.txt").write_text(txt, encoding="utf-8")

            rep = run_count(root, from_extracted=True)
            self.assertEqual(rep.engine_id, "lucasystem")
            # 明日会おうね (6) + 行く (2) + 行かない (4) = 12
            self.assertEqual(rep.total_chars, 12)
            self.assertEqual(rep.choice_chars, 6)

    def test_qlie_s_script(self) -> None:
        s_script = (
            "// Qlie script\n"
            "@label_01\n"
            '^bg("青空")\n'
            "【春香】「[rb,蒼穹,そうきゅう]の空！」[n]\n"
            '^select("はい", "いいえ")\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ch01.s").write_text(s_script, encoding="cp932")

            rep = run_count(root, from_extracted=True, sample_size=10)
            self.assertEqual(rep.engine_id, "qlie")
            # 蒼穹の空 (4) + はい (2) + いいえ (3) = 9
            self.assertEqual(rep.total_chars, 9)
            self.assertEqual(rep.choice_chars, 5)
            self.assertEqual(rep.skipped_jp_count, 1)  # ^bg("青空")

    def test_qlie_backslash_commands_comma_select_and_speaker_reset(self) -> None:
        s_script = (
            '\\sub,@@!Movie,"映像.mpg"\n'
            '\\jmp,@@TOP,"Scenario\\本編\\C00_01A.s"\n'
            "％v_yuu0001\n"
            "【大蔵遊星】\n"
            "「動かないでください」[n]\n"
            "\u3000突如。[n]\n"
            "^select,ユルシュールと採寸,瑞穂と採寸\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ch02.s").write_text(s_script, encoding="cp932")

            rep = run_count(root, from_extracted=True, sample_size=10)
            self.assertEqual(rep.engine_id, "qlie")
            # 動かないでください (9) + 突如 (2) + ユルシュールと採寸 (9) + 瑞穂と採寸 (5) = 25
            self.assertEqual(rep.total_chars, 25)
            self.assertEqual(rep.dialogue_chars, 9)
            self.assertEqual(rep.narration_chars, 2)
            self.assertEqual(rep.choice_chars, 14)
            self.assertEqual(rep.skipped_jp_count, 2)  # \sub and \jmp

    def test_cli_live_count_all_14_engines_listed(self) -> None:
        runner = CliRunner()
        res_eng = runner.invoke(app, ["engines"])
        self.assertEqual(res_eng.exit_code, 0)
        for eng_id in (
            "siglus",
            "artemis",
            "tyrano",
            "kirikiri_psb",
            "kirikiri_kag",
            "unity",
            "bgi",
            "willplus",
            "yuris",
            "renpy",
            "catsystem2",
            "nscripter",
            "lucasystem",
            "qlie",
        ):
            self.assertIn(eng_id, res_eng.output)


if __name__ == "__main__":
    unittest.main()

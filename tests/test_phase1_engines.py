"""Phase 1 tests: Siglus, Artemis (PF8+.ast), TyranoScript (ASAR+.ks), Kirikiri (XP3+KAG/PSB)."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from typer.testing import CliRunner

from vncc.cli import app
from vncc.detector import detect_engines
from vncc.models import ExtractionError
from vncc.pipeline import run_count


def _build_pf8_archive(files: dict[str, bytes]) -> bytes:
    """Build a valid Artemis PF8 archive with SHA-1 XOR encryption."""
    # First compute index layout to determine payload offsets.
    # Header = b"pf8" + uint32(index_size); data starts at 7 + index_size.
    count = len(files)
    meta_records: list[tuple[bytes, bytes]] = [
        (name.encode("utf-8"), payload) for name, payload in files.items()
    ]
    index_body_size = 4 + sum(4 + len(n) + 12 for n, _ in meta_records)
    data_start = 7 + index_body_size

    buf = bytearray()
    buf.extend(struct.pack("<I", count))
    cur_offset = data_start
    encrypted_payloads: list[bytes] = []
    for raw_name, payload in meta_records:
        buf.extend(struct.pack("<I", len(raw_name)))
        buf.extend(raw_name)
        buf.extend(struct.pack("<III", 0, cur_offset, len(payload)))
        cur_offset += len(payload)

    index_bytes = bytes(buf)
    key = hashlib.sha1(index_bytes).digest()
    for _, payload in meta_records:
        enc = bytearray(payload)
        for i in range(len(enc)):
            enc[i] ^= key[i % 20]
        encrypted_payloads.append(bytes(enc))

    return b"pf8" + struct.pack("<I", len(index_bytes)) + index_bytes + b"".join(encrypted_payloads)


def _build_asar(files: dict[str, bytes]) -> bytes:
    """Build a minimal Electron ASAR archive matching Chromium Pickle framing."""
    tree: dict[str, dict] = {"files": {}}
    offset = 0
    blobs: list[bytes] = []

    for rel, content in files.items():
        parts = rel.split("/")
        cur = tree["files"]
        for d in parts[:-1]:
            node = cur.setdefault(d, {"files": {}})
            cur = node["files"]
        cur[parts[-1]] = {"offset": str(offset), "size": len(content)}
        blobs.append(content)
        offset += len(content)

    json_bytes = json.dumps(tree, ensure_ascii=False).encode("utf-8")
    pad = (-len(json_bytes)) % 4
    padded_json = json_bytes + (b"\x00" * pad)
    header_payload_size = 4 + len(padded_json)
    header_buf = struct.pack("<II", header_payload_size, len(json_bytes)) + padded_json
    size_buf = struct.pack("<II", 4, len(header_buf))
    return size_buf + header_buf + b"".join(blobs)


def _build_xp3(files: dict[str, bytes], *, encrypted_flag: bool = False) -> bytes:
    """Build a standard Kirikiri XP3 archive."""
    magic = b"XP3\r\n \n\x1a\x8b\x67\x01"
    header_len = 19  # 11 magic + 8 index_offset
    pos = header_len
    payload_blobs: list[bytes] = []
    index_chunks = bytearray()

    for name, raw in files.items():
        comp = zlib.compress(raw)
        start = pos
        payload_blobs.append(comp)
        pos += len(comp)

        name_utf16 = name.encode("utf-16-le")
        flags = 0x80000000 if encrypted_flag else 0
        info_data = struct.pack("<IQQH", flags, len(raw), len(comp), len(name)) + name_utf16
        segm_data = struct.pack("<IQQQ", 1, start, len(raw), len(comp))
        file_body = (
            b"info"
            + struct.pack("<Q", len(info_data))
            + info_data
            + b"segm"
            + struct.pack("<Q", len(segm_data))
            + segm_data
        )
        index_chunks.extend(b"File")
        index_chunks.extend(struct.pack("<Q", len(file_body)))
        index_chunks.extend(file_body)

    comp_index = zlib.compress(bytes(index_chunks))
    index_offset = pos
    index_block = struct.pack("<BQQ", 1, len(comp_index), len(index_chunks)) + comp_index
    header = magic + struct.pack("<Q", index_offset)
    return header + b"".join(payload_blobs) + index_block


class Phase1EngineTests(unittest.TestCase):
    def test_siglus_dat_csv_and_ss(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Test .dat.csv parsing
            csv_dir = root / "csv_extracted"
            csv_dir.mkdir()
            with (csv_dir / "01_prologue.dat.csv").open(
                "w", encoding="utf-8-sig", newline=""
            ) as fh:
                w = csv.writer(fh)
                w.writerow(["index", "kind", "original", "replacement"])
                w.writerow([0, 2, "美咲", "美咲"])
                w.writerow([1, 1, "「おはよう、｛明日／あした｝！」", "「おはよう、｛明日／あした｝！」"])
                w.writerow([2, 3, "白", "白"])
                w.writerow([3, 1, "風が強い\\n", "風が強い\\n"])

            rep = run_count(csv_dir, engine_id="siglus", from_extracted=True, sample_size=10)
            # おはよう明日 (6) + 風が強い (4) = 10
            self.assertEqual(rep.total_chars, 10)
            self.assertEqual(rep.speaker_chars, 0)
            self.assertEqual(rep.skipped_jp_count, 1)  # "白"

            # Test .ss parsing
            ss_dir = root / "ss_extracted"
            ss_dir.mkdir()
            (ss_dir / "ch01.ss").write_text(
                (
                    "// comment\n"
                    "#z00\n"
                    '/* ignored テスト */\n'
                    "@bg(\"黒\")\n"
                    '@テキスト中央表示("静かな夜。")\n'
                    "【美咲】「元気？」\n"
                    'sel("進む", "戻る")\n'
                ),
                encoding="utf-8",
            )
            rep_ss = run_count(ss_dir, from_extracted=True, sample_size=10)
            self.assertEqual(rep_ss.engine_id, "siglus")
            # 静かな夜 (4) + 元気 (2) + 進む (2) + 戻る (2) = 10
            self.assertEqual(rep_ss.total_chars, 10)
            self.assertEqual(rep_ss.choice_chars, 4)
            self.assertEqual(rep_ss.skipped_jp_count, 1)  # "黒"

    def test_artemis_pfs_and_ast(self) -> None:
        ast_script = """
astver = 2.0
ast = {
    block_00000 = {
        {"bg", file="bg01"},
        text = {
            ja = {
                {
                    name = { name = "紗雪", ja = "紗雪" },
                    { "「おはよう、", {"ruby", text="かんじ"}, "漢字", {"/ruby"}, "」", {"rt2"} },
                },
            },
            en = {
                {
                    name = { name = "Sayuki" },
                    { "Good morning!" },
                },
            },
            cn = {
                {
                    { "早上好" },
                },
            },
        },
    },
    block_00001 = {
        select = {
            ja = {
                { "右に行く", label = "r" },
                { "左に行く", label = "l" },
            },
        },
    },
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pfs_bytes = _build_pf8_archive(
                {
                    "script/ch01.ast": ast_script.encode("utf-8"),
                    "system/logo.png": b"\x89PNG...",
                }
            )
            (root / "root.pfs").write_bytes(pfs_bytes)

            det = detect_engines(root)
            self.assertTrue(det)
            self.assertEqual(det[0].engine_id, "artemis")

            rep = run_count(root, sample_size=10)
            self.assertEqual(rep.engine_id, "artemis")
            # おはよう漢字 (6) + 右に行く (4) + 左に行く (4) = 14
            self.assertEqual(rep.total_chars, 14)
            self.assertEqual(rep.choice_chars, 8)
            self.assertEqual(rep.dialogue_chars, 6)
            # ruby ("かんじ") + cn ("早上好") skipped
            self.assertGreaterEqual(rep.skipped_jp_count, 1)

    def test_tyrano_asar_and_ks(self) -> None:
        ks = (
            "; comment\n"
            "*start\n"
            "[tb_show_message_window]\n"
            "[iscript]\n"
            "var ignored = '日本語コメント';\n"
            "[endscript]\n"
            "#桜\n"
            "「今日は[ruby text=\"は\"]晴れていますね」\n"
            "#\n"
            "静かな時間。[wait time=500]\n"
            "[glink text=\"公園に行く\" target=\"*park\"]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res_dir = root / "resources"
            res_dir.mkdir()
            asar_bytes = _build_asar(
                {
                    "tyrano/tyrano.js": b"// tyrano",
                    "data/scenario/scene1.ks": ks.encode("utf-8"),
                }
            )
            (res_dir / "app.asar").write_bytes(asar_bytes)

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "tyrano")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "tyrano")
            # 今日は晴れていますね (10) + 静かな時間 (5) + 公園に行く (5) = 20
            self.assertEqual(rep.total_chars, 20)
            self.assertEqual(rep.dialogue_chars, 10)
            self.assertEqual(rep.narration_chars, 5)
            self.assertEqual(rep.choice_chars, 5)

    def test_kirikiri_kag_xp3_and_encrypted_error(self) -> None:
        ks = (
            "*start\n"
            "; コメント\n"
            "[cn name=\"春香\"]\n"
            "「ただいま！」[l][r]\n"
            "[link target=\"*a\"]返事をする[endlink]\n"
            "@bg storage=\"黒\"\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.xp3").write_bytes(
                _build_xp3({"scenario/ch01.ks": ks.encode("cp932")})
            )
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "kirikiri_kag")

            rep = run_count(root, sample_size=10)
            self.assertEqual(rep.engine_id, "kirikiri_kag")
            # ただいま (4) + 返事をする (5) = 9
            self.assertEqual(rep.total_chars, 9)
            self.assertEqual(rep.choice_chars, 5)
            self.assertEqual(rep.skipped_jp_count, 1)  # @bg storage="黒"

            # Encrypted XP3 should raise actionable ExtractionError
            enc_dir = root / "encrypted_game"
            enc_dir.mkdir()
            (enc_dir / "data.xp3").write_bytes(
                _build_xp3({"scenario/ch01.ks": ks.encode("cp932")}, encrypted_flag=True)
            )
            with self.assertRaises(ExtractionError):
                run_count(enc_dir, engine_id="kirikiri_kag")

    def test_kirikiri_psb_scn_json(self) -> None:
        scn_json = {
            "scenes": [
                {
                    "texts": [
                        ["ヒロイン", "澪", [["澪", "「%p1;こんにちは！」"], ["Mio", "Hello!"]]],
                        [None, None, ["青い空が広がる。"]],
                    ],
                    "selects": [
                        {"text": "話しかける"},
                    ],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "01.scn.json").write_text(
                json.dumps(scn_json, ensure_ascii=False), encoding="utf-8"
            )
            rep = run_count(root, from_extracted=True)
            self.assertEqual(rep.engine_id, "kirikiri_psb")
            # こんにちは (5) + 青い空が広がる (7) + 話しかける (5) = 17
            self.assertEqual(rep.total_chars, 17)
            self.assertEqual(rep.dialogue_chars, 5)
            self.assertEqual(rep.narration_chars, 7)
            self.assertEqual(rep.choice_chars, 5)

    def test_cli_engines_and_doctor(self) -> None:
        runner = CliRunner()
        res_eng = runner.invoke(app, ["engines"])
        self.assertEqual(res_eng.exit_code, 0)
        for eng_id in ("siglus", "artemis", "tyrano", "kirikiri_psb", "kirikiri_kag"):
            self.assertIn(eng_id, res_eng.output)
        res_doc = runner.invoke(app, ["doctor"])
        self.assertEqual(res_doc.exit_code, 0)


if __name__ == "__main__":
    unittest.main()

"""Phase 7 tests: external unpacker adapter (GARbro / arc_unpacker) and CLI --unpacker."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from typer.testing import CliRunner

from vncc.cli import app
from vncc.extractors.external import select_candidate_archives
from vncc.models import ExtractionError
from vncc.pipeline import run_count


def _build_garbled_xp3(name: str) -> bytes:
    magic = b"XP3\r\n \n\x1a\x8b\x67\x01"
    pos = 19
    garbled = bytes((i * 73 + 19) & 0xFF for i in range(256))
    comp = zlib.compress(garbled)
    info = struct.pack("<IQQH", 0x80000000, len(garbled), len(comp), len(name)) + name.encode(
        "utf-16-le"
    )
    segm = struct.pack("<IQQQ", 1, pos, len(garbled), len(comp))
    body = b"info" + struct.pack("<Q", len(info)) + info + b"segm" + struct.pack("<Q", len(segm)) + segm
    idx_chunks = b"File" + struct.pack("<Q", len(body)) + body
    comp_idx = zlib.compress(idx_chunks)
    idx_off = pos + len(comp)
    idx_blk = struct.pack("<BQQ", 1, len(comp_idx), len(idx_chunks)) + comp_idx
    return magic + struct.pack("<Q", idx_off) + comp + idx_blk


class Phase7FallbackTests(unittest.TestCase):
    def test_select_candidate_archives_filters_media_and_non_ja(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("voice.xp3", "bgm.xp3", "evimage.xp3", "data.xp3", "patch.xp3"):
                (root / name).write_bytes(b"XP3")
            selected = select_candidate_archives(root, "kirikiri_kag")
            names = [p.name for p in selected]
            self.assertEqual(names, ["data.xp3", "patch.xp3"])

            k_dir = root / "kogado"
            k_dir.mkdir()
            for name in ("EvBG.pak", "Script_En.pak", "Script_Ja.pak", "Script_Cn.pak"):
                (k_dir / name).write_bytes(b"HyPack")
            k_sel = select_candidate_archives(k_dir, "kogado")
            self.assertEqual([p.name for p in k_sel], ["Script_Ja.pak"])

    def test_external_garbro_fallback_on_encrypted_xp3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "enc_game"
            game_dir.mkdir()
            (game_dir / "data.xp3").write_bytes(_build_garbled_xp3("scenario/ch01.ks"))

            mock_cli = root / "mock_garbro.py"
            mock_cli.write_text(
                (
                    "import sys\n"
                    "from pathlib import Path\n"
                    "out_idx = sys.argv.index('-o') + 1\n"
                    "out_dir = Path(sys.argv[out_idx])\n"
                    "out_dir.mkdir(parents=True, exist_ok=True)\n"
                    "(out_dir / 'ch01.ks').write_text('*start\\n「外部解凍！」\\n', encoding='utf-8')\n"
                ),
                encoding="utf-8",
            )

            old_env = os.environ.get("VNCC_GARBRO_CONSOLE")
            os.environ["VNCC_GARBRO_CONSOLE"] = str(mock_cli)
            try:
                # Native mode must NOT invoke external fallback
                with self.assertRaises(ExtractionError):
                    run_count(game_dir, engine_id="kirikiri_kag", unpacker="native")

                # Auto mode falls back to mock_garbro.py and counts the unpacked .ks
                rep = run_count(game_dir, engine_id="kirikiri_kag", unpacker="auto")
                self.assertEqual(rep.total_chars, 4)  # 外部解凍
                self.assertTrue(any("garbro" in w.lower() for w in rep.warnings))

                # Explicit garbro mode works directly
                rep2 = run_count(game_dir, engine_id="kirikiri_kag", unpacker="garbro")
                self.assertEqual(rep2.total_chars, 4)
            finally:
                if old_env is None:
                    os.environ.pop("VNCC_GARBRO_CONSOLE", None)
                else:
                    os.environ["VNCC_GARBRO_CONSOLE"] = old_env

    def test_cli_doctor_and_count_unpacker_option(self) -> None:
        runner = CliRunner()
        res_doc = runner.invoke(app, ["doctor"])
        self.assertEqual(res_doc.exit_code, 0)
        self.assertIn("GARbro.Console", res_doc.output)
        self.assertIn("arc_unpacker", res_doc.output)

        res_help = runner.invoke(app, ["count", "--help"])
        self.assertEqual(res_help.exit_code, 0)
        self.assertIn("--unpacker", res_help.output)


if __name__ == "__main__":
    unittest.main()

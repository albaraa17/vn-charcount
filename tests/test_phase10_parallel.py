"""Phase 10 tests: multi-process ordered batch helper and parallel engine parity."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from vncc.engines.artemis import ArtemisPlugin
from vncc.engines.bgi import BgiPlugin, _decompress_bgi_dsc_batch
from vncc.utils.parallel import parallel_map_ordered


def _identity_batch(batch: list[tuple[int, int]]) -> list[tuple[int, int, int]]:
    """Top-level picklable worker for testing ``ProcessPoolExecutor`` ordering."""
    pid = os.getpid()
    return [(idx, val * 2, pid) for idx, val in batch]


def _build_bgi_script(speaker: str, dialogue: str, choice: str, pad_bytes: int = 0) -> bytes:
    """Build a valid ``BurikoCompiledScriptVer1.00`` payload with optional padding."""
    magic = b"BurikoCompiledScriptVer1.00\x00"
    header_extra = struct.pack("<I", 4)

    s_spk = speaker.encode("cp932") + b"\x00"
    s_dlg = dialogue.encode("cp932") + b"\x00"
    s_chc = choice.encode("cp932") + b"\x00"
    filler = (b"A" * pad_bytes + b"\x00") if pad_bytes > 0 else b""
    pool = s_spk + s_dlg + s_chc + filler

    bc_len = 32
    off_spk = bc_len
    off_dlg = bc_len + len(s_spk)
    off_chc = bc_len + len(s_spk) + len(s_dlg)
    bytecode = (
        struct.pack("<II", 0x03, off_spk)
        + struct.pack("<II", 0x03, off_dlg)
        + struct.pack("<I", 0x140)
        + struct.pack("<II", 0x03, off_chc)
        + struct.pack("<I", 0x142)
    )
    return magic + header_extra + bytecode + pool


class Phase10ParallelTests(unittest.TestCase):
    def test_parallel_map_ordered_threshold_and_multiprocess_order(self) -> None:
        self.assertEqual(parallel_map_ordered(_identity_batch, []), [])

        items = [(i, i + 10) for i in range(10)]
        weights = [500, 1, 300, 2, 400, 3, 200, 4, 100, 5]

        # Below min_items -> runs in-process sequentially.
        seq_res = parallel_map_ordered(
            _identity_batch,
            items[:4],
            weights=weights[:4],
            min_items=8,
            min_total_weight=0,
        )
        self.assertEqual([(idx, val) for idx, val, _ in seq_res], [(i, (i + 10) * 2) for i in range(4)])
        self.assertEqual({pid for _, _, pid in seq_res}, {os.getpid()})

        # Above thresholds -> uses real ProcessPoolExecutor and preserves exact original order.
        mp_res = parallel_map_ordered(
            _identity_batch,
            items,
            weights=weights,
            min_items=2,
            min_total_weight=0,
            max_workers=4,
        )
        self.assertEqual([(idx, val) for idx, val, _ in mp_res], [(i, (i + 10) * 2) for i in range(10)])

        # Restricted environment fallback -> falls back cleanly to in-process execution.
        with mock.patch(
            "vncc.utils.parallel.ProcessPoolExecutor",
            side_effect=PermissionError("spawn blocked"),
        ):
            fb_res = parallel_map_ordered(
                _identity_batch,
                items,
                weights=weights,
                min_items=2,
                min_total_weight=0,
                max_workers=4,
            )
        self.assertEqual([(idx, val) for idx, val, _ in fb_res], [(i, (i + 10) * 2) for i in range(10)])
        self.assertEqual({pid for _, _, pid in fb_res}, {os.getpid()})

        # Non-file __main__ (<stdin>) -> skips ProcessPoolExecutor cleanly.
        fake_main = SimpleNamespace(__spec__=None, __file__="<stdin>")
        with (
            mock.patch.dict(sys.modules, {"__main__": fake_main}),
            mock.patch(
                "vncc.utils.parallel.ProcessPoolExecutor",
                side_effect=AssertionError("should not spawn from <stdin>"),
            ),
        ):
            stdin_res = parallel_map_ordered(
                _identity_batch,
                items,
                weights=weights,
                min_items=2,
                min_total_weight=0,
                max_workers=4,
            )
        self.assertEqual([(idx, val) for idx, val, _ in stdin_res], [(i, (i + 10) * 2) for i in range(10)])
        self.assertEqual({pid for _, _, pid in stdin_res}, {os.getpid()})

    def test_artemis_parse_parallel_parity(self) -> None:
        plugin = ArtemisPlugin()
        pad_comment = "-- " + ("padding_" * 7000) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(10):
                name = "omake/bonus.ast" if idx == 9 else f"scene_{idx:02d}.ast"
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                content = (
                    f"{pad_comment}"
                    "ast = {\n"
                    "  block_00000 = {\n"
                    "    text = {\n"
                    "      ja = {\n"
                    "        {\n"
                    f'          name = {{ name = "キャラ{idx}", ja = "キャラ{idx}" }},\n'
                    f'          {{ "これはテスト台詞その{idx}です。" }},\n'
                    "        },\n"
                    "      },\n"
                    "      en = {\n"
                    "        {\n"
                    f'          {{ "Skipped Japanese fallback {idx}日本語" }},\n'
                    "        },\n"
                    "      },\n"
                    "    },\n"
                    "  },\n"
                    "  block_00001 = {\n"
                    "    select = {\n"
                    "      ja = {\n"
                    f'        {{ "選択肢{idx}A", label = "a" }},\n'
                    f'        {{ "選択肢{idx}B", label = "b" }},\n'
                    "      },\n"
                    "    },\n"
                    "  },\n"
                    "}\n"
                )
                path.write_text(content, encoding="utf-8")

            total_bytes = sum(p.stat().st_size for p in root.rglob("*.ast"))
            self.assertGreaterEqual(total_bytes, 512 * 1024)

            parallel_result = plugin.parse(root)
            with mock.patch("vncc.utils.parallel.os.cpu_count", return_value=1):
                sequential_result = plugin.parse(root)

        self.assertEqual(parallel_result, sequential_result)
        self.assertGreater(len(parallel_result.units), 0)
        self.assertEqual(len(parallel_result.skipped), 10)
        self.assertTrue(any(u.is_extra for u in parallel_result.units))
        self.assertTrue(any(not u.is_extra for u in parallel_result.units))

    def test_bgi_parse_parallel_parity_and_dsc_batch_invalid(self) -> None:
        plugin = BgiPlugin()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx in range(10):
                rel = "omake/ex_09.bgi" if idx == 9 else f"scn_{idx:02d}.bgi"
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                blob = _build_bgi_script(
                    speaker=f"話者{idx}",
                    dialogue=f"「これはＢＧＩ並列テスト{idx}です。」",
                    choice=f"選択肢{idx}",
                    pad_bytes=28 * 1024,
                )
                path.write_bytes(blob)

            total_bytes = sum(p.stat().st_size for p in root.rglob("*.bgi"))
            self.assertGreaterEqual(total_bytes, 256 * 1024)

            parallel_result = plugin.parse(root)
            with mock.patch("vncc.utils.parallel.os.cpu_count", return_value=1):
                sequential_result = plugin.parse(root)

        self.assertEqual(parallel_result, sequential_result)
        # 10 scripts * (speaker + dialogue + choice) = 30 units
        self.assertEqual(len(parallel_result.units), 30)
        self.assertTrue(
            any(u.is_extra and u.source_file == "omake/ex_09.bgi" for u in parallel_result.units)
        )
        self.assertTrue(
            any((not u.is_extra) and u.source_file == "scn_00.bgi" for u in parallel_result.units)
        )

        # Verify worker gracefully yields None on truncated/invalid DSC blobs.
        self.assertEqual(_decompress_bgi_dsc_batch([b"bad", b"DSC FORMAT 1.00\x00short"]), [None, None])

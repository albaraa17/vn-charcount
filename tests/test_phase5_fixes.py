"""Phase 5 tests: Kirikiri dummy path/PSB-vs-KAG, Artemis v1/overlays, BGI DSC, Siglus detection."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from vncc.detector import detect_engines
from vncc.engines.bgi import _bgi_update_key, _decompress_bgi_dsc
from vncc.pipeline import run_count


def _build_xp3(files: dict[str, bytes]) -> bytes:
    magic = b"XP3\r\n \n\x1a\x8b\x67\x01"
    pos = 19
    payloads: list[bytes] = []
    idx_chunks = bytearray()
    for name, raw in files.items():
        comp = zlib.compress(raw)
        start = pos
        payloads.append(comp)
        pos += len(comp)
        info = struct.pack("<IQQH", 0x80000000, len(raw), len(comp), len(name)) + name.encode(
            "utf-16-le"
        )
        segm = struct.pack("<IQQQ", 1, start, len(raw), len(comp))
        body = (
            b"info"
            + struct.pack("<Q", len(info))
            + info
            + b"segm"
            + struct.pack("<Q", len(segm))
            + segm
        )
        idx_chunks.extend(b"File" + struct.pack("<Q", len(body)) + body)

    comp_idx = zlib.compress(bytes(idx_chunks))
    idx_off = pos
    idx_blk = struct.pack("<BQQ", 1, len(comp_idx), len(idx_chunks)) + comp_idx
    return magic + struct.pack("<Q", idx_off) + b"".join(payloads) + idx_blk


def _build_pf8(files: dict[str, bytes]) -> bytes:
    recs = [(k.encode("utf-8"), v) for k, v in files.items()]
    idx_size = 4 + sum(4 + len(n) + 12 for n, _ in recs)
    cur = 7 + idx_size
    buf = bytearray(struct.pack("<I", len(recs)))
    for n, p in recs:
        buf.extend(struct.pack("<I", len(n)) + n + struct.pack("<III", 0, cur, len(p)))
        cur += len(p)
    idx = bytes(buf)
    key = hashlib.sha1(idx).digest()
    out_p = bytearray()
    for _, p in recs:
        enc = bytearray(p)
        for i in range(len(enc)):
            enc[i] ^= key[i % 20]
        out_p.extend(enc)
    return b"pf8" + struct.pack("<I", len(idx)) + idx + bytes(out_p)


def _compress_bgi_dsc_literal(payload: bytes, seed: int = 0x12345678) -> bytes:
    """Compress payload into valid DSC FORMAT 1.00 using uniform 8-bit Huffman codes."""
    hdr = struct.pack("<16sIIII", b"DSC FORMAT 1.00\x00", seed, len(payload), len(payload), 0)
    key = seed
    table = bytearray(512)
    for sym in range(512):
        val, key = _bgi_update_key(key)
        bl = 8 if sym < 256 else 0
        table[sym] = (bl + (val & 0xFF)) & 0xFF
    return hdr + bytes(table) + payload


class Phase5FixesTests(unittest.TestCase):
    def test_kirikiri_skips_long_dummy_and_prefers_kag_when_no_scn(self) -> None:
        long_dummy = "$$$ " + ("著作者警告" * 45) + ".txt"
        ks = "*start\n「おはよう！」\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "motionplayer.dll").write_bytes(b"MZ")
            (root / "data.xp3").write_bytes(
                _build_xp3({long_dummy: b"warning", "scenario/01.ks": ks.encode("cp932")})
            )
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "kirikiri_kag")
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "kirikiri_kag")
            self.assertEqual(rep.total_chars, 4)

    def test_artemis_v1_top_text_and_overlay_pfs(self) -> None:
        ast_v1 = """
ast = {
    { {"text"}, lang="01_001" },
    text = {
        [1] = {
            name = { name="ルカ", ja="ルカ" },
            ja = { { "「おはよう！」" } },
            en = { { "Good morning!" } },
        },
        [2] = {
            ja = { { "静かな朝。" } },
        },
    },
}
"""
        ast_overlay = """
astver = 2.0
ast = {
    block_00000 = {
        text = {
            ja = { { name={ja="初雪"}, "「別のルートだよ」" } },
        },
    },
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "game.pfs").write_bytes(_build_pf8({"script/01.ast": ast_v1.encode("utf-8")}))
            (root / "game.pfs.010").write_bytes(
                _build_pf8({"script/02.ast": ast_overlay.encode("utf-8")})
            )
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "artemis")
            # おはよう (4) + 静かな朝 (4) + 別のルートだよ (7) = 15
            self.assertEqual(rep.total_chars, 15)
            self.assertEqual(rep.dialogue_chars, 11)
            self.assertEqual(rep.narration_chars, 4)

    def test_bgi_dsc_roundtrip_and_arc_unpack(self) -> None:
        magic = b"BurikoCompiledScriptVer1.00\x00"
        hdr_extra = struct.pack("<I", 4)
        s_txt = "「光の翼！」".encode("cp932") + b"\x00"
        bc = struct.pack("<II", 0x03, 12) + struct.pack("<I", 0x140)
        script = magic + hdr_extra + bc + s_txt
        dsc = _compress_bgi_dsc_literal(script)
        self.assertEqual(_decompress_bgi_dsc(dsc), script)

        arc_hdr = b"PackFile    " + struct.pack("<I", 1)
        entry = b"aiy00010".ljust(16, b"\x00") + struct.pack("<II", 0, len(dsc)) + (b"\x00" * 8)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data01000.arc").write_bytes(arc_hdr + entry + dsc)
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "bgi")
            rep = run_count(root)
            self.assertEqual(rep.total_chars, 3)  # 光の翼

    def test_siglus_detect_without_scene_pck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Gameexe.dat").write_bytes(b"\x00" * 16)
            (root / "SiglusEngine.exe").write_bytes(b"MZ")
            (root / "Scene.gbk").write_bytes(b"\x5c\x00\x00\x00\x5c\x00\x00\x00")
            det = detect_engines(root)
            self.assertTrue(det)
            self.assertEqual(det[0].engine_id, "siglus")
            self.assertTrue(det[0].warnings)


if __name__ == "__main__":
    unittest.main()

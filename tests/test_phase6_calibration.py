"""Phase 6.5 calibration tests: Leaf dedup, BGI string validation, Softpal/extra filters."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from vncc.pipeline import run_count
from vncc.utils.extra import is_extra_script


def _compress_leaf_literal(raw: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(raw), 8):
        out.append(0xFF)
        out.extend(raw[i : i + 8])
    return struct.pack("<II", 8 + len(out), len(raw)) + bytes(out)


def _build_kcap(files: dict[str, bytes]) -> bytes:
    table = bytearray()
    blobs = bytearray()
    cur_off = 16 + len(files) * 44
    for name, raw in files.items():
        comp = _compress_leaf_literal(raw)
        table.extend(struct.pack("<I24sIIII", 1, name.encode("cp932")[:24].ljust(24, b"\x00"), 0, 0, cur_off, len(comp)))
        blobs.extend(comp)
        cur_off += len(comp)
    return struct.pack("<4sIII", b"KCAP", 0, 0, len(files)) + bytes(table) + bytes(blobs)


def _build_softpal_pac(files: dict[str, bytes]) -> bytes:
    hdr = b"PAC \x00\x00\x00\x00" + struct.pack("<I", len(files))
    pad = b"\x00" * (0x804 - len(hdr))
    table = bytearray()
    blobs = bytearray()
    cur_off = 0x804 + len(files) * 40
    for name, payload in files.items():
        table.extend(name.encode("cp932")[:32].ljust(32, b"\x00"))
        table.extend(struct.pack("<II", len(payload), cur_off))
        blobs.extend(payload)
        cur_off += len(payload)
    return hdr + pad + bytes(table) + bytes(blobs)


def _build_softpal_text_dat(entries: list[str]) -> bytes:
    body = bytearray()
    for i, s in enumerate(entries):
        body.extend(struct.pack("<I", i) + s.encode("cp932") + b"\x00")
    return b"_TEXT_LIST__" + struct.pack("<I", len(entries)) + bytes(body)


class Phase6CalibrationTests(unittest.TestCase):
    def test_leaf_deduplicates_nested_ic_script_pak(self) -> None:
        s1 = "「おはよう！」\n".encode("cp932")
        s2 = "「こんばんは！」\n".encode("cp932")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "IC").mkdir()
            (root / "script.pak").write_bytes(_build_kcap({"1001.txt": s1, "2001.txt": s2}))
            # IC/script.pak duplicates 1001.txt and must not double-count it
            (root / "IC" / "script.pak").write_bytes(_build_kcap({"1001.txt": s1}))

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "leaf")
            # おはよう (4) + こんばんは (5) = 9 (not 13)
            self.assertEqual(rep.total_chars, 9)

    def test_bgi_rejects_false_push_int_and_halfwidth_garbage(self) -> None:
        magic = b"BurikoCompiledScriptVer1.00\x00"
        hdr_extra = struct.pack("<I", 4)
        # Put a false integer 3 (0x03) followed by offset 20 pointing to halfwidth-only bytes,
        # then a real push_str -> real dialogue string at the end.
        false_str = b"\x00\xc4\xb1\x00"  # halfwidth ﾄｱ preceded by NUL
        real_str = "「本当の話！」".encode("cp932") + b"\x00"
        # Bytecode layout (at code_start=32):
        # 0: op 0x0003 (false int 3), 4: val 20 (points to false_str at 20), 8: op 0x0001 (nop),
        # 12: op 0x0003, 16: val 28 (points to real_str at 28), 20..24: false_str,
        # 24: op 0x0140 (msg_show), 28: real_str
        # Wait: keep real_str after op 0x0140!
        # Let's place false_str at offset 24? Better:
        # 0: 0x03, 4: 16 (points inside bytecode at 16, where data[15]==0, data[16:19]==b'\xb1\xc4\x00')
        # Actually put 0x00000003, 16, 0x00000003, 28, 0x0140 -> Wait, 0x0140 at 20:
        # 0: 0x03, 4: 12, 8: 0x00000000, 12: b'\xb1\xc4\x00\x00' (halfwidth katakana),
        # 16: 0x03, 20: 28, 24: 0x0140, 28: real_str
        bc = (
            struct.pack("<III", 0x03, 12, 0x00000000)
            + b"\xb1\xc4\x00\x00"
            + struct.pack("<III", 0x03, 28, 0x0140)
        )
        assert len(bc) == 28
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "aiy00010"
            p.write_bytes(magic + hdr_extra + bc + real_str)
            rep = run_count(root, engine_id="bgi", from_extracted=True)
            self.assertEqual(rep.total_chars, 4)  # 本当の話 only

    def test_softpal_filters_debug_and_voice_ui_strings(self) -> None:
        dat = _build_softpal_text_dat(
            [
                "オリジナル",
                "**MovieGifSetEx(): %f は、テーブルに登録されていません",
                "BgvPlay filename に _F 修飾子がありません",
                "槐 ボイス有効",
                "800以下",
                "「元気にしてた？」",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.pac").write_bytes(_build_softpal_pac({"TEXT.DAT": dat}))
            rep = run_count(root, sample_size=10)
            # 元気にしてた (6) only
            self.assertEqual(rep.total_chars, 6)
            self.assertEqual(rep.skipped_jp_count, 5)

    def test_extra_script_jp_draft_and_atogaki(self) -> None:
        self.assertTrue(is_extra_script("narci_himeko/himeko_atogaki.mjo"))
        self.assertTrue(is_extra_script("narci_onetwo/[タグ付き]安田台本.mjo"))
        self.assertFalse(is_extra_script("narci_onetwo/nar_a.mjo"))

    def test_extra_script_sample_files(self) -> None:
        self.assertTrue(is_extra_script("scripts/csv/sample.csv"))
        self.assertTrue(is_extra_script("scripts/csv/sample0.csv"))
        self.assertTrue(is_extra_script("scripts/csv/sample1.csv"))
        self.assertFalse(is_extra_script("scripts/csv/main.csv"))


if __name__ == "__main__":
    unittest.main()

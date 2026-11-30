"""Phase 6 tests: Majiro, Leaf, Softpal, Type-Moon, Kogado, and Light.vn."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from typer.testing import CliRunner

from vncc.cli import app
from vncc.detector import detect_engines
from vncc.engines.majiro import _MAJIRO_XOR_KEY
from vncc.models import ExtractionError
from vncc.pipeline import run_count


def _build_majiro_arc_v3(files: dict[str, bytes]) -> bytes:
    magic = b"MajiroArcV3.000\x00"
    names_blob = b"".join(name.encode("cp932") + b"\x00" for name in files)
    names_off = 28 + len(files) * 16
    data_off = names_off + len(names_blob)
    table = bytearray()
    blobs = bytearray()
    cur_off = data_off
    for i, (_name, payload) in enumerate(files.items()):
        table.extend(struct.pack("<QII", i + 1, cur_off, len(payload)))
        blobs.extend(payload)
        cur_off += len(payload)
    hdr = magic + struct.pack("<III", len(files), names_off, data_off)
    return hdr + bytes(table) + names_blob + bytes(blobs)


def _build_majiro_mjo_xor(speaker: str, dialogue: str, narration: str) -> bytes:
    bc = bytearray()
    # 0x0801 ldstr speaker
    spk_b = speaker.encode("cp932") + b"\x00"
    bc.extend(struct.pack("<HH", 0x0801, len(spk_b)) + spk_b)
    # 0x0840 text dialogue + 0x0841 proc
    dlg_b = dialogue.encode("cp932") + b"\x00"
    bc.extend(struct.pack("<HH", 0x0840, len(dlg_b)) + dlg_b + struct.pack("<H", 0x0841))
    # 0x0840 text narration + 0x0841 proc
    nar_b = narration.encode("cp932") + b"\x00"
    bc.extend(struct.pack("<HH", 0x0840, len(nar_b)) + nar_b + struct.pack("<H", 0x0841))

    enc_bc = bytearray(bc)
    for i in range(len(enc_bc)):
        enc_bc[i] ^= _MAJIRO_XOR_KEY[i & 1023]

    return (
        b"MajiroObjX1.000\x00"
        + struct.pack("<III", 0, 2, 0)
        + struct.pack("<I", len(enc_bc))
        + bytes(enc_bc)
    )


def _compress_leaf_lzss_literal(raw: bytes) -> bytes:
    """Encode raw bytes using valid Leaf LZSS literal-only packets (flag=0xFF per 8 bytes)."""
    out = bytearray()
    for i in range(0, len(raw), 8):
        chunk = raw[i : i + 8]
        out.append(0xFF)
        out.extend(chunk)
    return struct.pack("<II", 8 + len(out), len(raw)) + bytes(out)


def _build_kcap_pak(files: dict[str, bytes]) -> bytes:
    table = bytearray()
    blobs = bytearray()
    cur_off = 16 + len(files) * 44
    for name, raw in files.items():
        comp = _compress_leaf_lzss_literal(raw)
        name_f = name.encode("cp932")[:24].ljust(24, b"\x00")
        table.extend(struct.pack("<I24sIIII", 1, name_f, 0, 0, cur_off, len(comp)))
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


def _build_mrgd00(lines: list[str]) -> bytes:
    idx_blob = bytearray()
    txt_blob = bytearray()
    for ln in lines:
        idx_blob.extend(struct.pack(">I", len(txt_blob)))
        txt_blob.extend(ln.encode("utf-8") + b"\x00")
    base = 8 + 2 * 8
    e0_off = 0
    e1_off = len(idx_blob)
    so0, ro0 = divmod(e0_off, 2048)
    so1, ro1 = divmod(e1_off, 2048)
    hdr = b"mrgd00" + struct.pack("<H", 2)
    dir_entries = struct.pack("<HHHH", so0, ro0, 0, len(idx_blob)) + struct.pack(
        "<HHHH", so1, ro1, 0, len(txt_blob)
    )
    assert len(hdr) + len(dir_entries) == base
    return hdr + dir_entries + bytes(idx_blob) + bytes(txt_blob)


def _build_hypack(files: dict[str, tuple[bytes, int]]) -> bytes:
    blobs = bytearray()
    idx_buf = bytearray()
    for fname, (payload, flags) in files.items():
        stem, _, ext = fname.partition(".")
        off = len(blobs)
        blobs.extend(payload)
        idx_buf.extend(stem.encode("cp932")[:21].ljust(21, b"\x00"))
        idx_buf.extend(ext.encode("ascii")[:3].ljust(3, b"\x00"))
        idx_buf.extend(struct.pack("<IIIH", off, len(payload), len(payload), flags))
        idx_buf.extend(b"\x00" * 10)
    idx_off = len(blobs)
    hdr = struct.pack("<8sII", b"HyPack\x00\x03", idx_off, len(files))
    return hdr + bytes(blobs) + bytes(idx_buf)


class Phase6EngineTests(unittest.TestCase):
    def test_majiro_arc_v3_and_mjo_xor(self) -> None:
        mjo = _build_majiro_mjo_xor("姫子", "「おかえり！」", "静かな夕暮れ。")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scenario.arc").write_bytes(_build_majiro_arc_v3({"ep01.mjo": mjo}))
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "majiro")
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "majiro")
            # おかえり (4) + 静かな夕暮れ (6) = 10
            self.assertEqual(rep.total_chars, 10)
            self.assertEqual(rep.dialogue_chars, 4)
            self.assertEqual(rep.narration_chars, 6)

    def test_leaf_kcap_and_lzss(self) -> None:
        script = ',武也,「おはよう！」,<R空港|ここ>に着いた。\n'.encode("cp932")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "script.pak").write_bytes(_build_kcap_pak({"1001.txt": script}))
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "leaf")
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "leaf")
            # おはよう (4) + 空港に着いた (6) = 10
            self.assertEqual(rep.total_chars, 10)
            self.assertEqual(rep.dialogue_chars, 4)
            self.assertEqual(rep.narration_chars, 6)

    def test_softpal_pac_and_text_dat(self) -> None:
        dat = _build_softpal_text_dat(
            ["MS ゴシック", "あ", "清楓", "「ただいま」", "風が吹く。<br>冷たい。"]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.pac").write_bytes(_build_softpal_pac({"TEXT.DAT": dat}))
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "softpal")
            rep = run_count(root, sample_size=10)
            self.assertEqual(rep.engine_id, "softpal")
            # ただいま (4) + 風が吹く冷たい (7) = 11
            self.assertEqual(rep.total_chars, 11)
            self.assertEqual(rep.skipped_jp_count, 2)  # MS ゴシック + あ

    def test_typemoon_mrgd00(self) -> None:
        mrg = _build_mrgd00(["@r<月の光|るな>が照らす。", "「おはよう」@k"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assets").mkdir()
            (root / "assets" / "script_text.mrg").write_bytes(mrg)
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "typemoon")
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "typemoon")
            # 月の光が照らす (7) + おはよう (4) = 11
            self.assertEqual(rep.total_chars, 11)

    def test_kogado_hypack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kgo_raw = b"\x00\x00" + "「雨の音」".encode("cp932") + b"\x00bg01.png\x00"
            (root / "Script_Ja.pak").write_bytes(_build_hypack({"scr01.kgo": (kgo_raw, 0x100)}))
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "kogado")
            rep = run_count(root)
            self.assertEqual(rep.engine_id, "kogado")
            self.assertEqual(rep.total_chars, 3)  # 雨の音

            # Compressed flags=0x102 should raise actionable ExtractionError
            comp_dir = root / "comp_only"
            comp_dir.mkdir()
            (comp_dir / "Script_Ja.pak").write_bytes(_build_hypack({"scr01.kgo": (b"xxx", 0x102)}))
            with self.assertRaises(ExtractionError):
                run_count(comp_dir)

    def test_lightvn_detect_and_extracted_parse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Data" / "_").mkdir(parents=True)
            (root / "LightTests.exe").write_bytes(b"MZ")
            (root / "Data" / "_" / "0.mcdat").write_bytes(b"ENC")
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "lightvn")
            with self.assertRaises(ExtractionError):
                run_count(root)

            ext_dir = root / "ext"
            ext_dir.mkdir()
            (ext_dir / "01.txt").write_text(
                "~bg01\nchara 花音\n花音「こんにちは！」\n静かな朝。\n",
                encoding="utf-8",
            )
            rep = run_count(ext_dir, from_extracted=True)
            self.assertEqual(rep.engine_id, "lightvn")
            # こんにちは (5) + 静かな朝 (4) = 9
            self.assertEqual(rep.total_chars, 9)

    def test_cli_lists_all_20_engines(self) -> None:
        runner = CliRunner()
        res = runner.invoke(app, ["engines"])
        self.assertEqual(res.exit_code, 0)
        for eng_id in ("majiro", "leaf", "softpal", "typemoon", "kogado", "lightvn"):
            self.assertIn(eng_id, res.output)


if __name__ == "__main__":
    unittest.main()

"""Phase 2 tests: Unity, BGI/Ethornell, WillPlus/AdvHD, and YU-RIS."""

from __future__ import annotations

import csv
from pathlib import Path
import struct
import tempfile
import unittest

from vncc.detector import detect_engines
from vncc.pipeline import run_count


def _build_bgi_script(speaker: str, dialogue: str, choice: str) -> bytes:
    """Construct a valid BurikoCompiledScriptVer1.00 binary with 0x03/0x140/0x142 opcodes."""
    magic = b"BurikoCompiledScriptVer1.00\x00"  # 28 bytes
    header_extra = struct.pack("<I", 4)  # code starts at 28 + 4 = 32
    code_start = 32

    s_spk = speaker.encode("cp932") + b"\x00"
    s_dlg = dialogue.encode("cp932") + b"\x00"
    s_chc = choice.encode("cp932") + b"\x00"
    pool = s_spk + s_dlg + s_chc

    # Bytecode sequence:
    # push(s_spk), push(s_dlg), msg_show(0x140), push(s_chc), choice(0x142)
    # 5 pushes * 8? Actually 3 pushes (24 bytes) + 2 ops (8 bytes) = 32 bytes bytecode.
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
    assert len(bytecode) == bc_len
    assert code_start == 32
    return magic + header_extra + bytecode + pool


def _build_bgi_arc20(files: dict[str, bytes]) -> bytes:
    magic = b"BURIKO ARC20"
    header = magic + struct.pack("<I", len(files))
    table = bytearray()
    blobs = bytearray()
    cur_off = 0
    for name, payload in files.items():
        name_b = name.encode("cp932")
        name_field = name_b[:96].ljust(96, b"\x00")
        table.extend(name_field)
        table.extend(struct.pack("<II", cur_off, len(payload)))
        table.extend(b"\x00" * 24)
        blobs.extend(payload)
        cur_off += len(payload)
    return header + bytes(table) + bytes(blobs)


def _rol2_bytes(data: bytes) -> bytes:
    """Inverse of ROR-2 (simulates AdvHD's on-disk WS2 obfuscation)."""
    return bytes((((b << 2) & 0xFF) | (b >> 6)) for b in data)


def _build_advhd_rio_arc(ws2_files: dict[str, bytes]) -> bytes:
    type_count = 1
    ext_bytes = "ws2".encode("utf-16-le").ljust(8, b"\x00")
    index_offset = 4 + 16
    type_desc = ext_bytes + struct.pack("<II", len(ws2_files), index_offset)

    index_buf = bytearray()
    blobs = bytearray()
    cur_off = 0
    for stem, payload in ws2_files.items():
        index_buf.extend(struct.pack("<II", len(payload), cur_off))
        index_buf.extend(stem.encode("utf-16-le") + b"\x00\x00")
        blobs.extend(payload)
        cur_off += len(payload)

    return struct.pack("<I", type_count) + type_desc + bytes(index_buf) + bytes(blobs)


def _build_ystb(strings: list[str], xor_key: bytes = b"\x11\x22\x33\x44") -> bytes:
    def _xor4(buf: bytes) -> bytes:
        out = bytearray(buf)
        for i in range(len(out)):
            out[i] ^= xor_key[i & 3]
        return bytes(out)

    cmd_sec = _xor4(b"\x00" * 16)
    arg_sec = _xor4(b"\x00" * 16)
    line_sec = _xor4(b"\x00" * 32)
    res_plain = b"".join(s.encode("cp932") + b"\x00" for s in strings)
    res_sec = _xor4(res_plain)
    header = struct.pack(
        "<4sIIIIIII",
        b"YSTB",
        300,
        1,
        len(cmd_sec),
        len(arg_sec),
        len(res_sec),
        len(line_sec),
        0,
    )
    return header + cmd_sec + arg_sec + res_sec + line_sec


def _build_ypf(files: dict[str, bytes]) -> bytes:
    entries_buf = bytearray()
    blobs = bytearray()
    # Header is 32 bytes + index_size; compute index_size first.
    raw_names = [n.encode("cp932") for n in files]
    index_size = sum(4 + 1 + len(rn) + 14 + 4 for rn in raw_names)
    cur_off = 32 + index_size
    for rn, (_, payload) in zip(raw_names, files.items()):
        entries_buf.extend(struct.pack("<IB", 0, len(rn)))
        entries_buf.extend(rn)
        entries_buf.extend(struct.pack("<BBIII", 0, 0, len(payload), len(payload), cur_off))
        entries_buf.extend(struct.pack("<I", 0))
        blobs.extend(payload)
        cur_off += len(payload)

    header = struct.pack("<4sIII", b"YPF\x00", 300, len(files), index_size) + b"\x00" * 16
    return header + bytes(entries_buf) + bytes(blobs)


class Phase2EngineTests(unittest.TestCase):
    def test_unity_detect_naninovel_and_utage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "UnityGame"
            (game_dir / "MyGame_Data").mkdir(parents=True)
            (game_dir / "UnityPlayer.dll").write_bytes(b"MZ")
            det = detect_engines(game_dir)
            self.assertEqual(det[0].engine_id, "unity")

            nani_dir = root / "nani_extracted"
            nani_dir.mkdir()
            (nani_dir / "ch01.nani").write_text(
                (
                    "; comment\n"
                    "#start\n"
                    "@bgm Track01\n"
                    '紗雪: <ruby="あした">明日</ruby>も晴れかな。[wait 1.0]\n'
                    "静かな朝。\n"
                    '@choice "公園に行く"\n'
                ),
                encoding="utf-8",
            )
            rep_nani = run_count(nani_dir, from_extracted=True)
            self.assertEqual(rep_nani.engine_id, "unity")
            # 明日も晴れかな (7) + 静かな朝 (4) + 公園に行く (5) = 16
            self.assertEqual(rep_nani.total_chars, 16)
            self.assertEqual(rep_nani.choice_chars, 5)

            utage_dir = root / "utage_extracted"
            utage_dir.mkdir()
            with (utage_dir / "scenario.csv").open("w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["Command", "Arg1", "Text"])
                w.writerow(["Bg", "bg01", "背景表示"])
                w.writerow(["", "春香", "こんにちは！"])
                w.writerow(["Selection", "", "はい"])
            rep_utage = run_count(utage_dir, from_extracted=True, sample_size=10)
            self.assertEqual(rep_utage.engine_id, "unity")
            # こんにちは (5) + はい (2) = 7
            self.assertEqual(rep_utage.total_chars, 7)
            self.assertEqual(rep_utage.skipped_jp_count, 1)  # 背景表示

    def test_bgi_arc_and_bytecode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = _build_bgi_script("主人公", "「おはよう！」", "学校へ行く")
            (root / "data01000.arc").write_bytes(_build_bgi_arc20({"ch01": script}))

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "bgi")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "bgi")
            # おはよう (4) + 学校へ行く (5) = 9
            self.assertEqual(rep.total_chars, 9)
            self.assertEqual(rep.dialogue_chars, 4)
            self.assertEqual(rep.choice_chars, 5)

    def test_willplus_rio_arc_and_ws2(self) -> None:
        ws2_plain = (
            b"\x15%LC"
            + "蓮".encode("cp932")
            + b"\x00"
            + b"\x14\x01\x00\x00\x00\x00"
            + "「今日も元気だね%K%P」".encode("cp932")
            + b"\x00"
            + b"\x0f\x01"
            + "返事をする".encode("cp932")
            + b"\x00"
        )
        ws2_enc = _rol2_bytes(ws2_plain)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Rio.arc").write_bytes(_build_advhd_rio_arc({"01_01": ws2_enc}))

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "willplus")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "willplus")
            # 今日も元気だね (7) + 返事をする (5) = 12
            self.assertEqual(rep.total_chars, 12)
            self.assertEqual(rep.dialogue_chars, 7)
            self.assertEqual(rep.choice_chars, 5)

    def test_yuris_ypf_and_ystb(self) -> None:
        ybn = _build_ystb(["【紗雪】「こんにちは！」", "静かな午後。", '"黒"'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ysbin.ypf").write_bytes(_build_ypf({"yst00001.ybn": ybn}))

            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "yuris")

            rep = run_count(root, sample_size=10)
            self.assertEqual(rep.engine_id, "yuris")
            # こんにちは (5) + 静かな午後 (5) = 10
            self.assertEqual(rep.total_chars, 10)
            self.assertEqual(rep.skipped_jp_count, 1)  # "黒"


if __name__ == "__main__":
    unittest.main()

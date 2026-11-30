"""Phase 7.1 tests: candidate filtering, Kogado SR10 parser, and YU-RIS YSTB v479 / YSTL."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from vncc.engines.kogado import KogadoPlugin
from vncc.engines.yuris import YurisPlugin
from vncc.extractors.external import select_candidate_archives


def _build_sr10_kgo(strings: list[str]) -> bytes:
    code_stub = b"\x00" * 12
    str_off = 64 + len(code_stub)
    str_pool = bytearray()
    for s in strings:
        raw = s.encode("utf-8") + b"\x00"
        rec_len = 2 + len(raw)
        str_pool.extend(struct.pack("<H", rec_len))
        str_pool.extend(raw)

    hdr = bytearray(64)
    hdr[:4] = b"SR10"
    struct.pack_into("<III", hdr, 52, str_off, len(str_pool), len(strings))
    return bytes(hdr) + code_stub + bytes(str_pool)


def _xor4(buf: bytes, key: bytes) -> bytes:
    return bytes(buf[i] ^ key[i & 3] for i in range(len(buf)))


def _build_ystb_v479(
    entries: list[tuple[int, bytes]],
    *,
    key: bytes = b"\xd3\x6f\xac\x96",
    lines: list[int] | None = None,
) -> bytes:
    res = bytearray()
    args = bytearray()
    cmds = bytearray()
    for idx, (atype, payload) in enumerate(entries):
        roff = len(res)
        res.extend(payload)
        args.extend(struct.pack("<HHII", idx, atype, len(payload), roff))
        cmds.extend(struct.pack("<BBH", 0x5B, 1, 0))

    line_vals = lines if lines is not None else [10 + i for i in range(len(entries))]
    line_raw = struct.pack(f"<{len(line_vals)}I", *line_vals)

    cmd_enc = _xor4(bytes(cmds), key)
    arg_enc = _xor4(bytes(args), key)
    res_enc = _xor4(bytes(res), key)
    line_enc = _xor4(line_raw, key)
    header = struct.pack(
        "<4sIIIIIII",
        b"YSTB",
        479,
        len(entries),
        len(cmd_enc),
        len(arg_enc),
        len(res_enc),
        len(line_enc),
        0,
    )
    return header + cmd_enc + arg_enc + res_enc + line_enc


def _build_ystl(mapping: list[tuple[int, str]]) -> bytes:
    body = bytearray(struct.pack("<4sII", b"YSTL", 479, len(mapping)))
    for sid, vpath in mapping:
        raw_path = vpath.encode("cp932")
        body.extend(struct.pack("<II", sid, len(raw_path)))
        body.extend(raw_path)
        body.extend(b"\x00" * 20)
    return bytes(body)


class Phase7ParsersTests(unittest.TestCase):
    def test_select_candidate_archives_skips_media_subdirs_and_prefers_script_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Voice").mkdir()
            (root / "Song" / "SR01").mkdir(parents=True)
            for rel in (
                "Voice/ev001.pak",
                "Song/SR01/Key.pak",
                "EvBG.pak",
                "Game_Ja.pak",
                "Game_En.pak",
                "Script_En.pak",
                "Script_Ja.pak",
            ):
                p = root / rel
                p.write_bytes(b"HyPack\x00\x03")

            selected = select_candidate_archives(root, "kogado")
            self.assertEqual([p.name for p in selected], ["Script_Ja.pak"])

    def test_kogado_sr10_utf8_parser(self) -> None:
        blob = _build_sr10_kgo(
            [
                "\t\t\t\t夢を見ていた。",
                "\t【フォーニ】",
                "\t\t\t\t「おはよう」",
                "bg01_雨.png",
                "ascii_cmd_only",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scr0002.kgo").write_bytes(blob)

            res = KogadoPlugin().parse(root)
            self.assertEqual([u.kind for u in res.units], ["narration", "speaker", "dialogue"])
            self.assertEqual(
                [u.text for u in res.units],
                ["夢を見ていた。", "フォーニ", "「おはよう」"],
            )
            self.assertEqual(len(res.skipped), 1)
            self.assertEqual(res.skipped[0].text, "bg01_雨.png")

    def test_yuris_v479_key_inference_and_ystl_mapping(self) -> None:
        # Include ASCII config expressions + M\x12\x00... bytecode + atype=3 quoted string
        # alongside actual Japanese story dialogue/narration.
        key = bytes.fromhex("d36fac96")
        main_ybn = _build_ystb_v479(
            [
                (0, b'M\x12\x00"es.CONFIG.INIT"'),
                (0, b"H\x03\x00@\x01\x00"),
                (3, '"背景名"'.encode("cp932")),
                (0, "【彗】「おはよう！」".encode("cp932")),
                (0, "静かな放課後。".encode("cp932")),
            ],
            key=key,
        )
        extra_ybn = _build_ystb_v479(
            [(0, "システム定義です。".encode("cp932"))],
            key=key,
        )
        ystl = _build_ystl(
            [
                (150, r"game\script\userscript\01_main.txt"),
                (34, r"game\script\userdefine\config.txt"),
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "yst_list.ybn").write_bytes(ystl)
            (root / "yst00150.ybn").write_bytes(main_ybn)
            (root / "yst00034.ybn").write_bytes(extra_ybn)

            res = YurisPlugin().parse(root)
            main_units = [u for u in res.units if not u.is_extra]
            extra_units = [u for u in res.units if u.is_extra]

            self.assertEqual([(u.kind, u.text) for u in main_units], [
                ("speaker", "彗"),
                ("dialogue", "「おはよう！」"),
                ("narration", "静かな放課後。"),
            ])
            self.assertEqual(main_units[0].source_file, "game/script/userscript/01_main.txt")
            self.assertEqual([(u.kind, u.text) for u in extra_units], [
                ("narration", "システム定義です。"),
            ])
            self.assertEqual(extra_units[0].source_file, "game/script/userdefine/config.txt")


if __name__ == "__main__":
    unittest.main()

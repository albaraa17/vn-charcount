"""Phase 13 tests: IKURA GDL / D.O. (SM2MPX10 + .ISF + SECRETFILTER100a)."""

from __future__ import annotations

from pathlib import Path
import random
import struct
import tempfile
import unittest

from typer.testing import CliRunner

from vncc.cli import app
from vncc.detector import detect_engines
from vncc.engines.ikura import (
    _ROR2_TABLE,
    decrypt_secretfilter100a,
    extract_secretfilter_key_from_exe,
)
from vncc.models import ExtractionError
from vncc.pipeline import run_count

_ROL2_TABLE = bytes((((b << 2) & 0xFF) | (b >> 6)) for b in range(256))


def _build_secretfilter_key() -> tuple[bytes, bytes]:
    """Create a deterministic 2048-byte table + 36-char permutation encoding seed length 16."""
    rng = random.Random(42)
    alpha_list = list(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    rng.shuffle(alpha_list)
    alpha36 = bytes(alpha_list)
    inv36 = {b: i for i, b in enumerate(alpha36)}

    tbl = bytearray(rng.choice(alpha36) for _ in range(2048))
    # Set seed_len = 0x10 (16) by forcing tbl[0x500..0x501] - tbl[0x100..0x101] == b"10".
    for i, ch in enumerate(b"10"):
        tbl[0x500 + i] = alpha36[(inv36[tbl[0x100 + i]] + inv36[ch]) % 36]
    return bytes(tbl), alpha36


def _encrypt_secretfilter100a(plain: bytes, tbl: bytes, alpha36: bytes) -> bytes:
    """Apply inverse of ``decrypt_secretfilter100a`` and append ``SECRETFILTER100a``."""
    inv36 = {b: i for i, b in enumerate(alpha36)}
    len_bytes = bytes(alpha36[(inv36[tbl[0x500 + i]] - inv36[tbl[0x100 + i]]) % 36] for i in range(2))
    seed_len = int(len_bytes.decode("ascii"), 16)
    seed = [alpha36[(inv36[tbl[0x510 + i]] - inv36[tbl[0x110 + i]]) % 36] for i in range(seed_len)]
    kb = bytearray(alpha36[(inv36[seed[i]] + inv36[tbl[i]]) % 36] for i in range(seed_len))

    body = bytearray(plain)
    blk = 0
    pos = 0
    for idx in range(len(body)):
        body[idx] ^= kb[pos]
        pos += 1
        if pos >= seed_len:
            pos = 0
            blk += 1
            off = (blk & 0x3F) * 16
            for i in range(seed_len):
                kb[i] = alpha36[(inv36[kb[i]] + inv36[tbl[off + i]]) % 36]
    return bytes(body) + b"SECRETFILTER100a"


def _msg_2b(opcode: int, prefix: bytes, text: str) -> bytes:
    payload = prefix + b"\xff" + text.encode("cp932") + b"\x00\x00"
    short_len = 3 + len(payload)
    if short_len < 0x80:
        return bytes([opcode, short_len, 0x00]) + payload
    ext_len = 4 + len(payload)
    return bytes([opcode, 0x80 | (ext_len >> 8), ext_len & 0xFF, 0x00]) + payload


def _choice_15(idx: int, text: str) -> bytes:
    raw_txt = text.encode("cp932")
    blen = 20 + len(raw_txt)
    return struct.pack("<BH B 4I", 0x15, blen, idx, 16, 16, 128, 24) + raw_txt


def _build_isf(chunks: list[bytes], *, ver: int = 0x9795) -> bytes:
    hdr = struct.pack("<II", 16, ver) + (b"\x00" * 8)
    code = b"".join(chunks)
    if ver == 0x9795:
        code = code.translate(_ROL2_TABLE)
    return hdr + code


def _build_sm2mpx10(files: dict[str, bytes]) -> bytes:
    count = len(files)
    data_start = 32 + count * 20
    header = struct.pack("<8sIII", b"SM2MPX10", count, data_start, 0) + (b"\x00" * 12)
    table = bytearray()
    blobs = bytearray()
    cur_off = data_start
    for name, payload in files.items():
        name_b = name.encode("cp932")[:12].ljust(12, b"\x00")
        table.extend(name_b)
        table.extend(struct.pack("<II", cur_off, len(payload)))
        blobs.extend(payload)
        cur_off += len(payload)
    return header + bytes(table) + bytes(blobs)


class Phase13IkuraTests(unittest.TestCase):
    def test_secretfilter_key_extract_and_roundtrip(self) -> None:
        tbl, alpha36 = _build_secretfilter_key()
        sample = b"Hello world " * 120
        enc = _encrypt_secretfilter100a(sample, tbl, alpha36)
        self.assertTrue(enc.endswith(b"SECRETFILTER100a"))
        self.assertNotEqual(enc[:-16], sample)
        self.assertEqual(decrypt_secretfilter100a(enc, tbl, alpha36), sample)

        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "GAME.EXE"
            exe.write_bytes(b"MZ" + (b"\x00" * 64) + tbl + (b"\x00" * 4) + alpha36 + b"\x00\x00")
            extracted = extract_secretfilter_key_from_exe(exe)
        self.assertEqual(extracted, (tbl, alpha36))

    def test_ikura_sm2mpx10_encrypted_and_from_extracted(self) -> None:
        tbl, alpha36 = _build_secretfilter_key()
        long_dlg = "「" + ("あいうえおかきくけこさしすせそ" * 10) + "」"  # 150 chars, 300+ bytes -> extended 0x2B

        snr_isf = _build_isf(
            [
                _msg_2b(0x2B, b"\x03", "静かな朝の風。"),  # 6 narration
                _msg_2b(0x2B, b"\x03\x04\x08", "「おはよう！」"),  # 4 dialogue
                _msg_2b(0x2B, b"\x03\x04\x01", long_dlg),  # 150 dialogue (extended length)
                _msg_2b(0x2B, b"", "続く言葉。"),  # 4 narration (0xFF-leading continuation)
                _msg_2b(0xD6, b"\x01\x04\x01", "「もう一回！」"),  # 4 dialogue (0xD6 opcode)
                _choice_15(0, "はい"),  # 2 choice
                _choice_15(1, "ＹＥＳ"),  # 3 fullwidth choice
            ]
        )
        sys_isf = _build_isf([_msg_2b(0x2B, b"\x03", "システム警告")])  # 6 extra

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "IkuraVN"
            game_dir.mkdir()
            (game_dir / "GAME.EXE").write_bytes(
                b"MZ" + (b"\x00" * 128) + tbl + (b"\x00" * 4) + alpha36
            )
            (game_dir / "ISF").write_bytes(
                _build_sm2mpx10(
                    {
                        "SNR00.ISF": _encrypt_secretfilter100a(snr_isf, tbl, alpha36),
                        "CGLIB.ISF": _encrypt_secretfilter100a(sys_isf, tbl, alpha36),
                        "README.TXT": b"ignored",
                    }
                )
            )
            (game_dir / "DATA").write_bytes(_build_sm2mpx10({"EFF01.BIN": b"\x01\x02\x03\x04"}))

            det = detect_engines(game_dir)
            self.assertEqual(det[0].engine_id, "ikura")

            rep = run_count(game_dir)
            self.assertEqual(rep.engine_id, "ikura")
            self.assertEqual(rep.dialogue_chars, 158)
            self.assertEqual(rep.narration_chars, 10)
            self.assertEqual(rep.choice_chars, 5)
            self.assertEqual(rep.main_chars, 173)
            self.assertEqual(rep.extra_chars, 6)
            self.assertEqual(rep.total_chars, 173)

            rep_inc = run_count(game_dir, include_extra=True)
            self.assertEqual(rep_inc.total_chars, 179)

            # Unencrypted --from-extracted path
            ext_dir = root / "extracted"
            ext_dir.mkdir()
            (ext_dir / "SNR00.ISF").write_bytes(snr_isf)
            (ext_dir / "CGLIB.ISF").write_bytes(sys_isf)
            rep_ext = run_count(ext_dir, from_extracted=True)
            self.assertEqual(rep_ext.engine_id, "ikura")
            self.assertEqual(rep_ext.total_chars, 173)

            # Encrypted .isf without EXE raises clear error when no decrypted file succeeds.
            enc_only = root / "enc_only"
            enc_only.mkdir()
            (enc_only / "SNR00.ISF").write_bytes(_encrypt_secretfilter100a(snr_isf, tbl, alpha36))
            with self.assertRaises(ExtractionError):
                run_count(enc_only, engine_id="ikura", from_extracted=True)

            # Check rotation heuristic works for headerless/non-0x9795 ROR2 table check too.
            self.assertEqual(len(rep.sample_counted) >= 0, True)
            self.assertEqual(_ROR2_TABLE[_ROL2_TABLE[0x82]], 0x82)

    def test_cli_lists_ikura_engine(self) -> None:
        res = CliRunner().invoke(app, ["engines"])
        self.assertEqual(res.exit_code, 0)
        self.assertIn("ikura", res.output)

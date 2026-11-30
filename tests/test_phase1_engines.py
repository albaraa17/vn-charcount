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


def _encode_psb_int_array(vals: list[int]) -> bytes:
    max_v = max(vals, default=0)
    elen = 1 if max_v <= 0xFF else (2 if max_v <= 0xFFFF else 4)
    etag = {1: 0x0D, 2: 0x0E, 4: 0x10}[elen]
    cnt = len(vals)
    clen = 1 if cnt <= 0xFF else (2 if cnt <= 0xFFFF else 4)
    ctag = {1: 0x0D, 2: 0x0E, 4: 0x10}[clen]
    out = bytearray()
    out.append(ctag)
    out.extend(cnt.to_bytes(clen, "little"))
    out.append(etag)
    out.extend(b"".join(v.to_bytes(elen, "little") for v in vals))
    return bytes(out)


def _build_psb_v2(obj: dict) -> bytes:
    """Build a valid binary PSB v2 payload with a real double-array trie."""
    names_set: list[str] = []
    strings_list: list[str] = []

    def _collect(v):
        if isinstance(v, str):
            if v not in strings_list:
                strings_list.append(v)
        elif isinstance(v, list):
            for x in v:
                _collect(x)
        elif isinstance(v, dict):
            for k, val in v.items():
                if k not in names_set:
                    names_set.append(k)
                _collect(val)

    _collect(obj)
    names_sorted = sorted(names_set)
    name_to_id = {k: i for i, k in enumerate(names_sorted)}

    # Build prefix trie over UTF-8 NUL-terminated keys
    trie_nodes: list[dict[int, int]] = [{}]
    key_tails: dict[str, int] = {}
    for k in names_sorted:
        cur = 0
        for b in k.encode("utf-8") + b"\x00":
            if b not in trie_nodes[cur]:
                nxt = len(trie_nodes)
                trie_nodes.append({})
                trie_nodes[cur][b] = nxt
            cur = trie_nodes[cur][b]
        key_tails[k] = cur

    # Assign double-array slots
    used: set[int] = {0}
    node_to_slot: dict[int, int] = {0: 0}
    offsets_map: dict[int, int] = {}
    tree_map: dict[int, int] = {0: 0}

    def _alloc(nid: int) -> None:
        children = trie_nodes[nid]
        if not children:
            offsets_map[node_to_slot[nid]] = 0
            return
        base = 1
        while any((base + b) in used for b in children):
            base += 1
        parent_slot = node_to_slot[nid]
        offsets_map[parent_slot] = base
        for b, child_id in children.items():
            cslot = base + b
            used.add(cslot)
            node_to_slot[child_id] = cslot
            tree_map[cslot] = parent_slot
        for child_id in children.values():
            _alloc(child_id)

    _alloc(0)
    max_slot = max(used) + 1
    offsets = [offsets_map.get(i, 0) for i in range(max_slot)]
    tree = [tree_map.get(i, 0) for i in range(max_slot)]
    tails = [node_to_slot[key_tails[k]] for k in names_sorted]

    names_blob = (
        _encode_psb_int_array(offsets)
        + _encode_psb_int_array(tree)
        + _encode_psb_int_array(tails)
    )

    str_data = bytearray()
    str_offs: list[int] = []
    for s in strings_list:
        str_offs.append(len(str_data))
        str_data.extend(s.encode("utf-8") + b"\x00")
    strs_blob = _encode_psb_int_array(str_offs)

    def _encode_val(v) -> bytes:
        if v is None:
            return b"\x01"
        if isinstance(v, bool):
            return b"\x03" if v else b"\x02"
        if isinstance(v, int):
            if v == 0:
                return b"\x04"
            return b"\x08" + v.to_bytes(4, "little", signed=True)
        if isinstance(v, str):
            idx = strings_list.index(v)
            return b"\x16" + idx.to_bytes(2, "little")
        if isinstance(v, list):
            item_blobs = [_encode_val(x) for x in v]
            ioffs = []
            cur_o = 0
            for ib in item_blobs:
                ioffs.append(cur_o)
                cur_o += len(ib)
            return b"\x20" + _encode_psb_int_array(ioffs) + b"".join(item_blobs)
        if isinstance(v, dict):
            items = sorted(v.items(), key=lambda kv: name_to_id[kv[0]])
            k_ids = [name_to_id[k] for k, _ in items]
            val_blobs = [_encode_val(val) for _, val in items]
            voffs = []
            cur_o = 0
            for vb in val_blobs:
                voffs.append(cur_o)
                cur_o += len(vb)
            return (
                b"\x21"
                + _encode_psb_int_array(k_ids)
                + _encode_psb_int_array(voffs)
                + b"".join(val_blobs)
            )
        raise TypeError(type(v))

    entries_blob = _encode_val(obj)
    off_names = 40
    off_entries = off_names + len(names_blob)
    off_strs = off_entries + len(entries_blob)
    off_strs_data = off_strs + len(strs_blob)
    off_end = off_strs_data + len(str_data)

    hdr = struct.pack(
        "<4sHHIIIIIIII",
        b"PSB\x00",
        2,
        0,
        0,
        off_names,
        off_strs,
        off_strs_data,
        off_end,
        off_end,
        off_end,
        off_entries,
    )
    return hdr + names_blob + entries_blob + strs_blob + bytes(str_data)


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

            # Protected flag (0x80000000) with unencrypted valid payload should succeed
            prot_dir = root / "protected_unencrypted"
            prot_dir.mkdir()
            (prot_dir / "data.xp3").write_bytes(
                _build_xp3({"scenario/ch01.ks": ks.encode("cp932")}, encrypted_flag=True)
            )
            rep_prot = run_count(prot_dir, engine_id="kirikiri_kag")
            self.assertEqual(rep_prot.total_chars, 9)

            # Patch override (patch.xp3 overrides data.xp3 without double-counting)
            patch_dir = root / "patched_game"
            patch_dir.mkdir()
            (patch_dir / "data.xp3").write_bytes(
                _build_xp3({"scenario/ch01.ks": ks.encode("cp932")}, encrypted_flag=True)
            )
            patched_ks = "*start\n「更新！」\n"
            (patch_dir / "patch.xp3").write_bytes(
                _build_xp3({"ch01.ks": patched_ks.encode("cp932")}, encrypted_flag=True)
            )
            rep_patch = run_count(patch_dir, engine_id="kirikiri_kag")
            self.assertEqual(rep_patch.total_chars, 2)  # 更新 only, not 9+2

            # Genuinely encrypted/garbled XP3 payload should raise actionable ExtractionError
            enc_dir = root / "encrypted_game"
            enc_dir.mkdir()
            garbled = bytes((i * 73 + 19) & 0xFF for i in range(256))
            (enc_dir / "data.xp3").write_bytes(
                _build_xp3({"scenario/ch01.ks": garbled}, encrypted_flag=True)
            )
            with self.assertRaises(ExtractionError):
                run_count(enc_dir, engine_id="kirikiri_kag")

    def test_kirikiri_psb_binary_and_mdf_native(self) -> None:
        psb_obj = {
            "scenes": [
                {
                    "texts": [
                        ["ありす", None, "「おはよう、２ＤＫ！」"],
                        [None, None, "青い空。"],
                    ],
                    "selects": [
                        {"text": "外に出る"},
                    ],
                }
            ]
        }
        psb_raw = _build_psb_v2(psb_obj)
        mdf_raw = b"mdf\x00" + struct.pack("<I", len(psb_raw)) + zlib.compress(psb_raw)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Test XP3 containing protected-flag PSB + patch.xp3 override with mdf
            (root / "data.xp3").write_bytes(
                _build_xp3({"scn/ch01.scn": psb_raw}, encrypted_flag=True)
            )
            (root / "patch.xp3").write_bytes(
                _build_xp3({"ch01.scn": mdf_raw}, encrypted_flag=True)
            )
            det = detect_engines(root)
            self.assertEqual(det[0].engine_id, "kirikiri_psb")

            rep = run_count(root)
            self.assertEqual(rep.engine_id, "kirikiri_psb")
            # おはよう２ＤＫ (7) + 青い空 (3) + 外に出る (4) = 14 (no duplicate from data+patch)
            self.assertEqual(rep.total_chars, 14)
            self.assertEqual(rep.dialogue_chars, 7)
            self.assertEqual(rep.narration_chars, 3)
            self.assertEqual(rep.choice_chars, 4)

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

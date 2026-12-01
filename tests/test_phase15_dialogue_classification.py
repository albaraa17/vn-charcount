"""Phase 15 tests: Dialogue/narration classification, speaker resets, and leak guards."""

from __future__ import annotations

import csv
import struct
import tempfile
import unittest
from pathlib import Path

from vncc.counter import classify_text_kind
from vncc.pipeline import run_count
from tests.test_phase13_ikura import _build_isf, _build_sm2mpx10, _msg_2b
from tests.test_phase1_engines import _build_pf8_archive, _build_xp3
from tests.test_phase2_engines import _build_advhd_rio_arc, _build_bgi_arc20, _rol2_bytes
from tests.test_phase3_engines import _build_cst, _build_kif_int
from tests.test_phase6_engines import (
    _build_majiro_arc_v3,
    _build_mrgd00,
    _build_softpal_pac,
    _build_softpal_text_dat,
)
from vncc.engines.majiro import _MAJIRO_XOR_KEY


def _build_majiro_mjo_custom(ops: bytes) -> bytes:
    enc_bc = bytearray(ops)
    for i in range(len(enc_bc)):
        enc_bc[i] ^= _MAJIRO_XOR_KEY[i & 1023]
    return (
        b"MajiroObjX1.000\x00"
        + struct.pack("<III", 0, 2, 0)
        + struct.pack("<I", len(enc_bc))
        + bytes(enc_bc)
    )


class Phase15DialogueClassificationTests(unittest.TestCase):
    def test_classify_text_kind_edges(self) -> None:
        self.assertEqual(classify_text_kind("「おはよう」"), "dialogue")
        self.assertEqual(classify_text_kind("「よし……"), "dialogue")
        self.assertEqual(classify_text_kind("「……えっ」「……はい」"), "dialogue")
        self.assertEqual(classify_text_kind("「救世主」になってしまったのである。"), "narration")
        self.assertEqual(classify_text_kind("『僕たち結婚します！』"), "dialogue")
        self.assertEqual(
            classify_text_kind("『地龍』は信用できる組織と聞いていたのに。"),
            "narration",
        )
        self.assertEqual(classify_text_kind("（そんなはずは……）"), "dialogue")
        self.assertEqual(classify_text_kind("（注）説明文。"), "narration")
        self.assertEqual(classify_text_kind("“セリフだよ”"), "dialogue")
        self.assertEqual(classify_text_kind("“どん底”の一つ。"), "narration")
        self.assertEqual(classify_text_kind("心の声だよ。", speaker="智"), "dialogue")
        self.assertEqual(classify_text_kind("心の声だよ。", has_speaker=True), "dialogue")
        self.assertEqual(classify_text_kind("   "), "narration")

    def test_siglus_dat_csv_and_ss_speaker_resets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_dir = root / "csv_extracted"
            csv_dir.mkdir()
            with (csv_dir / "ch01.dat.csv").open("w", encoding="utf-8-sig", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["index", "kind", "original", "replacement"])
                w.writerow([0, 2, "朱音", "朱音"])
                w.writerow([1, 1, "「おはよう！」", "「おはよう！」"])
                w.writerow([2, 1, "誰かが叫んだ。", "誰かが叫んだ。"])
                w.writerow([3, 1, "『僕たち結婚します！』", "『僕たち結婚します！』"])

            rep = run_count(csv_dir, engine_id="siglus", from_extracted=True, sample_size=10)
            # dialogue: おはよう (4) + 僕たち結婚します (8) = 12
            # narration: 誰かが叫んだ (6)
            self.assertEqual(rep.dialogue_chars, 12)
            self.assertEqual(rep.narration_chars, 6)
            self.assertEqual(rep.total_chars, 18)
            self.assertEqual(rep.sample_counted[0].get("speaker"), "朱音")
            self.assertEqual(rep.sample_counted[1]["kind"], "narration")
            self.assertIsNone(rep.sample_counted[1].get("speaker"))

            ss_dir = root / "ss_extracted"
            ss_dir.mkdir()
            (ss_dir / "ch01.ss").write_text(
                (
                    "【美咲】「元気？」\n"
                    "静かな夜。\n"
                    "【美咲】\n"
                    "「またね」\n"
                    "@wait(100)\n"
                    "夜が明ける。\n"
                ),
                encoding="utf-8",
            )
            rep_ss = run_count(ss_dir, engine_id="siglus", from_extracted=True)
            # 元気 (2) + またね (3) = 5 dialogue; 静かな夜 (4) + 夜が明ける (5) = 9 narration
            self.assertEqual(rep_ss.dialogue_chars, 5)
            self.assertEqual(rep_ss.narration_chars, 9)

    def test_kirikiri_kag_tjs_strip_multiline_quote_and_speaker_resets(self) -> None:
        ks_plugin = (
            '@if exp="tf.on"\n'
            "@iscript\n"
            "var LayerNum = 2; // メッセージ枠クラス\n"
            "@endscript\n"
            "@endif\n"
            "[macro name=hlocate]\n"
            "var unused = 'マクロ日本語';\n"
            "[endmacro]\n"
            "@macro name=sub\n"
            "var unused2 = 'アットマクロ';\n"
            "@endmacro\n"
        )
        ks_story = (
            "*label01|\n"
            '[name fn=夜子]「現実、活字の世界」[ps]\n'
            "\u3000小さな世界に囲まれて。[ps]\n"
            '[CH_NAME_M name = "ハルト"]\\\n'
            "「よし……\n"
            "　この辺だ」[SYSTEM_MENU_ON]\\\n"
            "[CH_NAME_OFF]\\\n"
            "俺は歩く。[SYSTEM_MENU_ON]\\\n"
            "【智】\n"
            "「黒いのがいるよ！」\n"
            "僕は幼かった。\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.xp3").write_bytes(
                _build_xp3(
                    {
                        "scenario/plugin.ks": ks_plugin.encode("utf-8"),
                        "scenario/ch01.ks": ks_story.encode("utf-8"),
                    }
                )
            )
            rep = run_count(root, engine_id="kirikiri_kag", sample_size=20)
            # dialogue: 現実活字の世界 (7) + よし (2) + この辺だ (4) + 黒いのがいるよ (7) = 20
            # narration: 小さな世界に囲まれて (10) + 俺は歩く (4) + 僕は幼かった (6) = 20
            self.assertEqual(rep.dialogue_chars, 20)
            self.assertEqual(rep.narration_chars, 20)
            self.assertEqual(rep.total_chars, 40)
            all_texts = [item["text"] for item in rep.sample_counted]
            self.assertFalse(any("LayerNum" in t or "メッセージ枠" in t for t in all_texts))

    def test_tyrano_filters_plugins_strips_emotion_and_resets_speaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data" / "others" / "plugin" / "demo").mkdir(parents=True)
            (root / "data" / "scenario" / "system").mkdir(parents=True)
            (root / "data" / "others" / "plugin" / "demo" / "sample.ks").write_text(
                "プラグインの例文です。\n", encoding="utf-8"
            )
            (root / "data" / "scenario" / "system" / "_scene1.ks").write_text(
                "プリロード文字列。\n", encoding="utf-8"
            )
            (root / "data" / "scenario" / "scene1.ks").write_text(
                (
                    "@iscript\n"
                    "var ignoreMe = '日本語コード';\n"
                    "@endscript\n"
                    "#akane:happy\n"
                    "「今日は晴れたね」[p]\n"
                    "[_tb_end_text]\n"
                    "窓から空を見上げた。[p]\n"
                    "#\n"
                    "『心配はしなくていい』[p]\n"
                    "これもよくある“どん底”の一つ。[p]\n"
                ),
                encoding="utf-8",
            )
            rep = run_count(root, engine_id="tyrano", from_extracted=True, sample_size=20)
            # dialogue: 今日は晴れたね (7) + 心配はしなくていい (9) = 16
            # narration: 窓から空を見上げた (9) + これもよくあるどん底の一つ (13) = 22
            self.assertEqual(rep.dialogue_chars, 16)
            self.assertEqual(rep.narration_chars, 22)
            self.assertEqual(rep.total_chars, 38)
            self.assertEqual(rep.sample_counted[0]["speaker"], "akane")
            self.assertEqual(rep.sample_counted[1]["kind"], "narration")

    def test_majiro_rejects_ui_speaker_and_classifies_unattributed_quotes(self) -> None:
        bc = bytearray()
        # Non-speaker UI identifier containing underscore -> rejected as speaker
        ui_b = "大タイトル_null".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0801, len(ui_b)) + ui_b)
        nar_b = "スクロールしています。".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0840, len(nar_b)) + nar_b + struct.pack("<H", 0x0841))
        # Unattributed corner-quoted dialogue -> classified as dialogue
        dlg_b = "「おかえり」".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0840, len(dlg_b)) + dlg_b + struct.pack("<H", 0x0841))
        # Inline speaker「dialogue + multi-line continuation
        inl1 = "セツミ「－まだ早朝の空の下、".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0840, len(inl1)) + inl1 + struct.pack("<H", 0x0841))
        inl2 = "富士山からの帰路についた－」".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0840, len(inl2)) + inl2 + struct.pack("<H", 0x0841))
        # Narration with inline quote (not speaker「...」 dialogue)
        nar2 = "彼女は「おはよう」と言った。".encode("cp932") + b"\x00"
        bc.extend(struct.pack("<HH", 0x0840, len(nar2)) + nar2 + struct.pack("<H", 0x0841))

        mjo = _build_majiro_mjo_custom(bytes(bc))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scenario.arc").write_bytes(_build_majiro_arc_v3({"ep01.mjo": mjo}))
            rep = run_count(root, engine_id="majiro", sample_size=10)
            # narration: スクロールしています (10) + 彼女はおはようと言った (11) = 21
            # dialogue: おかえり (4) + まだ早朝の空の下 (8) + 富士山からの帰路についた (12) = 24
            self.assertEqual(rep.narration_chars, 21)
            self.assertEqual(rep.dialogue_chars, 24)
            self.assertIsNone(rep.sample_counted[0].get("speaker"))
            self.assertEqual(rep.sample_counted[2].get("speaker"), "セツミ")
            self.assertEqual(rep.sample_counted[3].get("speaker"), "セツミ")
            self.assertEqual(rep.sample_counted[4]["kind"], "narration")

    def test_unity_txt_fallback_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ep01.txt").write_text(
                "「ガ……アッ」\n静かな部屋。\n「……次は、そちらなのですね」\n",
                encoding="utf-8",
            )
            rep = run_count(root, engine_id="unity", from_extracted=True)
            # dialogue: ガアッ (3) + 次はそちらなのですね (10) = 13
            # narration: 静かな部屋 (5)
            self.assertEqual(rep.dialogue_chars, 13)
            self.assertEqual(rep.narration_chars, 5)

            sby_dir = root / "stand_by_you"
            sby_dir.mkdir()
            (sby_dir / "scenario04.txt").write_text(
                (
                    "#L(Ⅰ．はじめまして)\n"
                    "#MesName(アサギリ)\n"
                    "#MesSta(asagiri0238,1)\n"
                    "「きょーや」\n"
                    "#MesEnd()\n"
                    "#MesName()\n"
                    "少女の体が%rbs潰{つぶ}%rbeれた。\n"
                    "1,101,C0,thumb/h01,00_background/bg_020,profile/st_h01,芹沢千枝実\n"
                ),
                encoding="utf-8",
            )
            rep_sby = run_count(sby_dir, engine_id="unity", from_extracted=True, sample_size=10)
            # dialogue: きょーや (4); narration: 少女の体が潰れた (8)
            self.assertEqual(rep_sby.dialogue_chars, 4)
            self.assertEqual(rep_sby.narration_chars, 8)
            self.assertEqual(rep_sby.total_chars, 12)
            self.assertEqual(rep_sby.sample_counted[0].get("speaker"), "アサギリ")
            self.assertEqual(rep_sby.sample_counted[1]["text"], "少女の体が潰れた。")

    def test_bgi_rejects_phrase_speaker_and_classifies_single_quote(self) -> None:
        magic = b"BurikoCompiledScriptVer1.00\x00"
        header_extra = struct.pack("<I", 4)
        s1 = "今日、この日、".encode("cp932") + b"\x00"
        s2 = "街に雨は降っていない。".encode("cp932") + b"\x00"
        s3 = "「私は正しいと思う」".encode("cp932") + b"\x00"
        pool = s1 + s2 + s3
        # 2 pushes (16B) + msg_show (4B) + 1 push (8B) + msg_show (4B) = 32B
        bc_len = 32
        o1 = bc_len
        o2 = bc_len + len(s1)
        o3 = o2 + len(s2)
        bc = (
            struct.pack("<II", 0x03, o1)
            + struct.pack("<II", 0x03, o2)
            + struct.pack("<I", 0x140)
            + struct.pack("<II", 0x03, o3)
            + struct.pack("<I", 0x140)
        )
        script = magic + header_extra + bc + pool
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data01000.arc").write_bytes(_build_bgi_arc20({"ch01": script}))
            rep = run_count(root, engine_id="bgi", sample_size=10)
            # narration: 街に雨は降っていない (10), dialogue: 私は正しいと思う (8)
            self.assertEqual(rep.narration_chars, 10)
            self.assertEqual(rep.dialogue_chars, 8)
            self.assertEqual(rep.total_chars, 18)
            self.assertIsNone(rep.sample_counted[0].get("speaker"))

    def test_willplus_catsystem2_and_nscripter_speaker_resets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # WillPlus
            ws2 = (
                b"\x15"
                + "蓮".encode("cp932")
                + b"\x00"
                + b"\x14\x01\x00\x00\x00\x00"
                + "「おはよう」".encode("cp932")
                + b"\x00"
                + b"\x14\x02\x00\x00\x00\x00"
                + "朝の光。".encode("cp932")
                + b"\x00"
            )
            wp_dir = root / "willplus"
            wp_dir.mkdir()
            (wp_dir / "Rio.arc").write_bytes(_build_advhd_rio_arc({"01": _rol2_bytes(ws2)}))
            rep_wp = run_count(wp_dir, engine_id="willplus")
            self.assertEqual(rep_wp.dialogue_chars, 4)
            self.assertEqual(rep_wp.narration_chars, 3)

            # CatSystem2
            cst = _build_cst([(0x21, "悠真"), (0x20, "「おはよう」"), (0x20, "静かな教室。")])
            cs_dir = root / "catsystem2"
            cs_dir.mkdir()
            (cs_dir / "scene.int").write_bytes(_build_kif_int({"ch01.cst": cst}))
            rep_cs = run_count(cs_dir, engine_id="catsystem2")
            self.assertEqual(rep_cs.dialogue_chars, 4)
            self.assertEqual(rep_cs.narration_chars, 5)

            # NScripter
            nscr_dir = root / "nscripter"
            nscr_dir.mkdir()
            (nscr_dir / "00.txt").write_text("【美咲】「元気？」@\n朝の風。\\\n", encoding="cp932")
            rep_ns = run_count(nscr_dir, engine_id="nscripter", from_extracted=True)
            self.assertEqual(rep_ns.dialogue_chars, 2)
            self.assertEqual(rep_ns.narration_chars, 3)

    def test_softpal_ikura_typemoon_and_artemis_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Softpal: （心の声） is dialogue; 『地龍』は... is narration (not paired as speaker)
            sp_dir = root / "softpal"
            sp_dir.mkdir()
            dat = _build_softpal_text_dat(
                ["800以上", "引数オーバー%t", "（心の声）", "清楓", "『地龍』は信用できる組織。", "静かな風。"]
            )
            (sp_dir / "data.pac").write_bytes(_build_softpal_pac({"TEXT.DAT": dat}))
            rep_sp = run_count(sp_dir, engine_id="softpal", sample_size=10)
            # dialogue: 心の声 (3); narration: 清楓 (2) + 地龍は信用できる組織 (10) + 静かな風 (4) = 16
            self.assertEqual(rep_sp.dialogue_chars, 3)
            self.assertEqual(rep_sp.narration_chars, 16)
            self.assertEqual(rep_sp.skipped_jp_count, 2)

            # IKURA: 『地龍』は... without speaker flag is narration; （心の声） is dialogue
            ik_dir = root / "ikura"
            ik_dir.mkdir()
            isf = _build_isf(
                [
                    _msg_2b(0x2B, b"\x03", "『地龍』は信用できる組織。"),
                    _msg_2b(0x2B, b"\x03", "（心の声）"),
                ]
            )
            (ik_dir / "GAME.EXE").write_bytes(b"MZ")
            (ik_dir / "ISF").write_bytes(_build_sm2mpx10({"SNR00.ISF": isf}))
            rep_ik = run_count(ik_dir, engine_id="ikura")
            self.assertEqual(rep_ik.narration_chars, 10)
            self.assertEqual(rep_ik.dialogue_chars, 3)

            # Type-Moon: （月の光） is dialogue; “光”の庭。 is narration
            tm_dir = root / "typemoon"
            (tm_dir / "assets").mkdir(parents=True)
            (tm_dir / "assets" / "script_text.mrg").write_bytes(
                _build_mrgd00(["（月の光）", "“光”の庭。"])
            )
            rep_tm = run_count(tm_dir, engine_id="typemoon")
            self.assertEqual(rep_tm.dialogue_chars, 3)
            self.assertEqual(rep_tm.narration_chars, 3)

            # Artemis: exfont / /exfont stripped cleanly
            ast_script = (
                "astver = 2.0\n"
                "ast = {\n"
                "  block_00000 = {\n"
                "    text = {\n"
                "      ja = {\n"
                "        {\n"
                '          name = { name = "希", ja = "希" },\n'
                '          { {"exfont", size="12"}, "「おっぱいに、罪は無い…！」", {"/exfont"} },\n'
                "        },\n"
                "      },\n"
                "    },\n"
                "  },\n"
                "}\n"
            )
            art_dir = root / "artemis"
            art_dir.mkdir()
            (art_dir / "root.pfs").write_bytes(
                _build_pf8_archive({"script/ch01.ast": ast_script.encode("utf-8")})
            )
            rep_art = run_count(art_dir, engine_id="artemis", sample_size=5)
            # おっぱいに罪は無い (9)
            self.assertEqual(rep_art.dialogue_chars, 9)
            self.assertEqual(rep_art.total_chars, 9)
            self.assertEqual(rep_art.sample_counted[0]["text"], "「おっぱいに、罪は無い…！」")


if __name__ == "__main__":
    unittest.main()

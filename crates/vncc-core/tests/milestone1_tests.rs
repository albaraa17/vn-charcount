use flate2::write::ZlibEncoder;
use flate2::Compression;
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

use vncc_core::utils::encoding::decode_bytes;
use vncc_core::utils::extra::is_extra_script;
use vncc_core::utils::grouping::{group_file_counts, normalize_speaker_name, SpeakerTally};
use vncc_core::{
    classify_text_kind, count_chars_in_text, count_parse_result, count_path, detect_engines,
    has_japanese, is_jp_char, is_kana, is_kanji, strip_common_ruby, CountOptions, CountProfile,
    FileCount, ParseResult, ProgressEvent, ScriptUnit, SkippedUnit, UnitKind, VnccError,
};

fn build_pf8_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let count = files.len() as u32;
    let index_body_size: usize = 4 + files.iter().map(|(n, _)| 4 + n.len() + 12).sum::<usize>();
    let mut cur_offset = (7 + index_body_size) as u32;

    let mut index = Vec::new();
    index.extend_from_slice(&count.to_le_bytes());
    for (name, payload) in files {
        let nb = name.as_bytes();
        index.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        index.extend_from_slice(nb);
        index.extend_from_slice(&0u32.to_le_bytes());
        index.extend_from_slice(&cur_offset.to_le_bytes());
        index.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cur_offset += payload.len() as u32;
    }

    let mut hasher = Sha1::new();
    hasher.update(&index);
    let key = hasher.finalize();

    let mut out = Vec::new();
    out.extend_from_slice(b"pf8");
    out.extend_from_slice(&(index.len() as u32).to_le_bytes());
    out.extend_from_slice(&index);
    for (_, payload) in files {
        let mut enc = payload.to_vec();
        for (i, b) in enc.iter_mut().enumerate() {
            *b ^= key[i % 20];
        }
        out.extend_from_slice(&enc);
    }
    out
}

fn build_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut offset = 0usize;
    let mut blobs = Vec::new();
    let mut root_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    fn insert_entry(
        cur: &mut BTreeMap<String, serde_json::Value>,
        parts: &[&str],
        offset: usize,
        size: usize,
    ) {
        if parts.len() == 1 {
            cur.insert(
                parts[0].to_string(),
                serde_json::json!({ "offset": offset.to_string(), "size": size }),
            );
            return;
        }
        let dir = cur
            .entry(parts[0].to_string())
            .or_insert_with(|| serde_json::json!({ "files": {} }));
        let obj = dir
            .as_object_mut()
            .unwrap()
            .get_mut("files")
            .unwrap()
            .as_object_mut()
            .unwrap();
        let mut sub: BTreeMap<String, serde_json::Value> =
            obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        insert_entry(&mut sub, &parts[1..], offset, size);
        *obj = sub.into_iter().collect();
    }

    for (rel, content) in files {
        let parts: Vec<&str> = rel.split('/').collect();
        insert_entry(&mut root_map, &parts, offset, content.len());
        blobs.extend_from_slice(content);
        offset += content.len();
    }

    let tree = serde_json::json!({ "files": root_map });
    let json_bytes = serde_json::to_vec(&tree).unwrap();
    let pad = (4 - (json_bytes.len() % 4)) % 4;
    let mut padded = json_bytes.clone();
    padded.resize(json_bytes.len() + pad, 0);

    let header_payload_size = (4 + padded.len()) as u32;
    let mut header_buf = Vec::new();
    header_buf.extend_from_slice(&header_payload_size.to_le_bytes());
    header_buf.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&padded);

    let mut out = Vec::new();
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&(header_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_buf);
    out.extend_from_slice(&blobs);
    out
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn build_xp3(files: &[(&str, &[u8])], encrypted_flag: bool) -> Vec<u8> {
    let magic = b"XP3\r\n \n\x1a\x8b\x67\x01";
    let mut pos = 19u64;
    let mut payload_blobs = Vec::new();
    let mut index_chunks = Vec::new();

    for (name, raw) in files {
        let comp = zlib_compress(raw);
        let start = pos;
        payload_blobs.extend_from_slice(&comp);
        pos += comp.len() as u64;

        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let flags: u32 = if encrypted_flag { 0x8000_0000 } else { 0 };
        let mut info_data = Vec::new();
        info_data.extend_from_slice(&flags.to_le_bytes());
        info_data.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        info_data.extend_from_slice(&(comp.len() as u64).to_le_bytes());
        info_data.extend_from_slice(&(name_utf16.len() as u16).to_le_bytes());
        for u in name_utf16 {
            info_data.extend_from_slice(&u.to_le_bytes());
        }

        let mut segm_data = Vec::new();
        segm_data.extend_from_slice(&1u32.to_le_bytes());
        segm_data.extend_from_slice(&start.to_le_bytes());
        segm_data.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        segm_data.extend_from_slice(&(comp.len() as u64).to_le_bytes());

        let mut file_body = Vec::new();
        file_body.extend_from_slice(b"info");
        file_body.extend_from_slice(&(info_data.len() as u64).to_le_bytes());
        file_body.extend_from_slice(&info_data);
        file_body.extend_from_slice(b"segm");
        file_body.extend_from_slice(&(segm_data.len() as u64).to_le_bytes());
        file_body.extend_from_slice(&segm_data);

        index_chunks.extend_from_slice(b"File");
        index_chunks.extend_from_slice(&(file_body.len() as u64).to_le_bytes());
        index_chunks.extend_from_slice(&file_body);
    }

    let comp_index = zlib_compress(&index_chunks);
    let index_offset = pos;

    let mut out = Vec::new();
    out.extend_from_slice(magic);
    out.extend_from_slice(&index_offset.to_le_bytes());
    out.extend_from_slice(&payload_blobs);
    out.push(1);
    out.extend_from_slice(&(comp_index.len() as u64).to_le_bytes());
    out.extend_from_slice(&(index_chunks.len() as u64).to_le_bytes());
    out.extend_from_slice(&comp_index);
    out
}

fn encode_psb_int_array(vals: &[usize]) -> Vec<u8> {
    let max_v = vals.iter().copied().max().unwrap_or(0);
    let (elen, etag) = if max_v <= 0xFF {
        (1, 0x0Du8)
    } else if max_v <= 0xFFFF {
        (2, 0x0Eu8)
    } else {
        (4, 0x10u8)
    };
    let cnt = vals.len();
    let (clen, ctag) = if cnt <= 0xFF {
        (1, 0x0Du8)
    } else if cnt <= 0xFFFF {
        (2, 0x0Eu8)
    } else {
        (4, 0x10u8)
    };
    let mut out = Vec::new();
    out.push(ctag);
    out.extend_from_slice(&(cnt as u32).to_le_bytes()[..clen]);
    out.push(etag);
    for &v in vals {
        out.extend_from_slice(&(v as u32).to_le_bytes()[..elen]);
    }
    out
}

fn build_psb_v2(obj: &serde_json::Value) -> Vec<u8> {
    let mut names_set = Vec::new();
    let mut strings_list = Vec::new();

    fn collect(v: &serde_json::Value, names: &mut Vec<String>, strings: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => {
                if !strings.contains(s) {
                    strings.push(s.clone());
                }
            }
            serde_json::Value::Array(arr) => {
                for x in arr {
                    collect(x, names, strings);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    if !names.contains(k) {
                        names.push(k.clone());
                    }
                    collect(val, names, strings);
                }
            }
            _ => {}
        }
    }

    collect(obj, &mut names_set, &mut strings_list);
    names_set.sort();
    let name_to_id: HashMap<String, usize> = names_set
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), i))
        .collect();

    let mut trie_nodes: Vec<BTreeMap<u8, usize>> = vec![BTreeMap::new()];
    let mut key_tails: HashMap<String, usize> = HashMap::new();
    for k in &names_set {
        let mut cur = 0usize;
        for &b in k.as_bytes().iter().chain(std::iter::once(&0u8)) {
            if let Some(&nxt) = trie_nodes[cur].get(&b) {
                cur = nxt;
            } else {
                let nxt = trie_nodes.len();
                trie_nodes.push(BTreeMap::new());
                trie_nodes[cur].insert(b, nxt);
                cur = nxt;
            }
        }
        key_tails.insert(k.clone(), cur);
    }

    let mut used = std::collections::HashSet::from([0usize]);
    let mut node_to_slot = HashMap::from([(0usize, 0usize)]);
    let mut offsets_map = HashMap::new();
    let mut tree_map = HashMap::from([(0usize, 0usize)]);

    fn alloc(
        nid: usize,
        trie: &[BTreeMap<u8, usize>],
        used: &mut std::collections::HashSet<usize>,
        node_to_slot: &mut HashMap<usize, usize>,
        offsets_map: &mut HashMap<usize, usize>,
        tree_map: &mut HashMap<usize, usize>,
    ) {
        let children = &trie[nid];
        let parent_slot = node_to_slot[&nid];
        if children.is_empty() {
            offsets_map.insert(parent_slot, 0);
            return;
        }
        let mut base = 1usize;
        while children.keys().any(|&b| used.contains(&(base + b as usize))) {
            base += 1;
        }
        offsets_map.insert(parent_slot, base);
        for (&b, &child_id) in children {
            let cslot = base + b as usize;
            used.insert(cslot);
            node_to_slot.insert(child_id, cslot);
            tree_map.insert(cslot, parent_slot);
        }
        for &child_id in children.values() {
            alloc(child_id, trie, used, node_to_slot, offsets_map, tree_map);
        }
    }

    alloc(
        0,
        &trie_nodes,
        &mut used,
        &mut node_to_slot,
        &mut offsets_map,
        &mut tree_map,
    );
    let max_slot = used.iter().copied().max().unwrap_or(0) + 1;
    let offsets: Vec<usize> = (0..max_slot).map(|i| offsets_map.get(&i).copied().unwrap_or(0)).collect();
    let tree: Vec<usize> = (0..max_slot).map(|i| tree_map.get(&i).copied().unwrap_or(0)).collect();
    let tails: Vec<usize> = names_set.iter().map(|k| node_to_slot[&key_tails[k]]).collect();

    let mut names_blob = Vec::new();
    names_blob.extend_from_slice(&encode_psb_int_array(&offsets));
    names_blob.extend_from_slice(&encode_psb_int_array(&tree));
    names_blob.extend_from_slice(&encode_psb_int_array(&tails));

    let mut str_data = Vec::new();
    let mut str_offs = Vec::new();
    for s in &strings_list {
        str_offs.push(str_data.len());
        str_data.extend_from_slice(s.as_bytes());
        str_data.push(0);
    }
    let strs_blob = encode_psb_int_array(&str_offs);

    fn encode_val(
        v: &serde_json::Value,
        strings: &[String],
        name_to_id: &HashMap<String, usize>,
    ) -> Vec<u8> {
        match v {
            serde_json::Value::Null => vec![0x01],
            serde_json::Value::Bool(b) => vec![if *b { 0x03 } else { 0x02 }],
            serde_json::Value::Number(n) => {
                let i = n.as_i64().unwrap_or(0) as i32;
                if i == 0 {
                    vec![0x04]
                } else {
                    let mut b = vec![0x08];
                    b.extend_from_slice(&i.to_le_bytes());
                    b
                }
            }
            serde_json::Value::String(s) => {
                let idx = strings.iter().position(|x| x == s).unwrap() as u16;
                let mut b = vec![0x16];
                b.extend_from_slice(&idx.to_le_bytes());
                b
            }
            serde_json::Value::Array(arr) => {
                let mut ioffs = Vec::new();
                let mut body = Vec::new();
                for item in arr {
                    ioffs.push(body.len());
                    body.extend_from_slice(&encode_val(item, strings, name_to_id));
                }
                let mut out = vec![0x20];
                out.extend_from_slice(&encode_psb_int_array(&ioffs));
                out.extend_from_slice(&body);
                out
            }
            serde_json::Value::Object(map) => {
                let mut items: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                items.sort_by_key(|(k, _)| name_to_id[*k]);
                let k_ids: Vec<usize> = items.iter().map(|(k, _)| name_to_id[*k]).collect();
                let mut voffs = Vec::new();
                let mut body = Vec::new();
                for (_, val) in items {
                    voffs.push(body.len());
                    body.extend_from_slice(&encode_val(val, strings, name_to_id));
                }
                let mut out = vec![0x21];
                out.extend_from_slice(&encode_psb_int_array(&k_ids));
                out.extend_from_slice(&encode_psb_int_array(&voffs));
                out.extend_from_slice(&body);
                out
            }
        }
    }

    let entries_blob = encode_val(obj, &strings_list, &name_to_id);
    let off_names = 40u32;
    let off_entries = off_names + names_blob.len() as u32;
    let off_strs = off_entries + entries_blob.len() as u32;
    let off_strs_data = off_strs + strs_blob.len() as u32;
    let off_end = off_strs_data + str_data.len() as u32;

    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"PSB\0");
    hdr.extend_from_slice(&2u16.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&off_names.to_le_bytes());
    hdr.extend_from_slice(&off_strs.to_le_bytes());
    hdr.extend_from_slice(&off_strs_data.to_le_bytes());
    hdr.extend_from_slice(&off_end.to_le_bytes());
    hdr.extend_from_slice(&off_end.to_le_bytes());
    hdr.extend_from_slice(&off_end.to_le_bytes());
    hdr.extend_from_slice(&off_entries.to_le_bytes());

    let mut out = hdr;
    out.extend_from_slice(&names_blob);
    out.extend_from_slice(&entries_blob);
    out.extend_from_slice(&strs_blob);
    out.extend_from_slice(&str_data);
    out
}

#[test]
fn counter_classification_ruby_and_profiles() {
    for ch in ['漢', '字', '々', '〆', '〇'] {
        assert!(is_kanji(ch), "kanji: {ch}");
        assert!(is_jp_char(ch), "jp: {ch}");
    }
    for ch in ['あ', 'ん', 'ゝ', 'ゞ', 'ア', 'ン', 'ー', 'ヽ', 'ヾ', 'ｱ', 'ﾝ'] {
        assert!(is_kana(ch), "kana: {ch}");
        assert!(is_jp_char(ch), "jp: {ch}");
    }
    for ch in ['「', '」', '。', '、', '！', '？', '…', ' ', '\u{3000}', 'A', '1'] {
        assert!(!is_jp_char(ch), "non-jp: {ch}");
    }

    assert_eq!(strip_common_ruby("｜強敵《とも》と戦う"), "強敵と戦う");
    assert_eq!(strip_common_ruby("|紅蓮《ぐれん》の炎"), "紅蓮の炎");
    assert_eq!(strip_common_ruby("[運命/さだめ]の出会い"), "運命の出会い");
    assert_eq!(strip_common_ruby("[menu/option]"), "[menu/option]");

    assert_eq!(count_chars_in_text("「こんにちは、世界！」", CountProfile::Default, true), 7);
    assert_eq!(count_chars_in_text("HP100回復Ⅰ①", CountProfile::Default, true), 9);
    assert_eq!(count_chars_in_text("HP100回復Ⅰ①", CountProfile::Default, false), 2);
    assert_eq!(count_chars_in_text("「こんにちは、世界！」", CountProfile::Raw, true), 11);

    assert_eq!(classify_text_kind("「おはよう」", None, false), UnitKind::Dialogue);
    assert_eq!(classify_text_kind("「よし……", None, false), UnitKind::Dialogue);
    assert_eq!(
        classify_text_kind("「救世主」になってしまったのである。", None, false),
        UnitKind::Narration
    );
    assert_eq!(classify_text_kind("『僕たち結婚します！』", None, false), UnitKind::Dialogue);
    assert_eq!(
        classify_text_kind("『地龍』は信用できる組織と聞いていたのに。", None, false),
        UnitKind::Narration
    );
    assert_eq!(classify_text_kind("（そんなはずは……）", None, false), UnitKind::Dialogue);
    assert_eq!(classify_text_kind("（注）説明文。", None, false), UnitKind::Narration);
    assert_eq!(classify_text_kind("“どん底”の一つ。", None, false), UnitKind::Narration);
    assert_eq!(classify_text_kind("心の声だよ。", Some("智"), false), UnitKind::Dialogue);
    assert_eq!(classify_text_kind("心の声だよ。", None, true), UnitKind::Dialogue);

    let pr = ParseResult {
        units: vec![
            ScriptUnit::ja("01_ch1.txt", UnitKind::Speaker, "主人公"),
            ScriptUnit::ja("01_ch1.txt", UnitKind::Dialogue, "「おはよう、｜明日《あした》！」")
                .with_speaker(Some("主人公".to_string())),
            ScriptUnit::ja("01_ch1.txt", UnitKind::Narration, "朝日が昇る。"),
            ScriptUnit::ja("01_ch1.txt", UnitKind::Choice, "学校に行く"),
            ScriptUnit {
                source_file: "01_ch1.txt".to_string(),
                kind: UnitKind::Dialogue,
                text: "Hello!".to_string(),
                speaker: None,
                language: "en".to_string(),
                is_extra: false,
            },
            ScriptUnit::ja("omake.txt", UnitKind::Dialogue, "おまけです").with_extra(true),
        ],
        skipped: vec![
            SkippedUnit {
                source_file: "01_ch1.txt".to_string(),
                text: "白".to_string(),
                reason: "macro_arg".to_string(),
            },
            SkippedUnit {
                source_file: "01_ch1.txt".to_string(),
                text: "BGM01".to_string(),
                reason: "command_arg".to_string(),
            },
        ],
        warnings: Vec::new(),
    };

    let rep = count_parse_result(
        &pr,
        "dummy",
        "Dummy",
        ".",
        CountProfile::Default,
        false,
        true,
        5,
    );
    assert_eq!(rep.total_chars, 16);
    assert_eq!(rep.main_chars, 16);
    assert_eq!(rep.extra_chars, 5);
    assert_eq!(rep.dialogue_chars, 6);
    assert_eq!(rep.narration_chars, 5);
    assert_eq!(rep.choice_chars, 5);
    assert_eq!(rep.speaker_chars, 0);
    assert_eq!(rep.unique_kanji, 7);
    assert_eq!(rep.skipped_jp_count, 1);
    assert_eq!(rep.sample_skipped.len(), 1);
    assert_eq!(rep.sample_counted.len(), 3);

    let rep_spk = count_parse_result(
        &pr,
        "dummy",
        "Dummy",
        ".",
        CountProfile::WithSpeakers,
        true,
        true,
        0,
    );
    assert_eq!(rep_spk.total_chars, 24);
    assert_eq!(rep_spk.speaker_chars, 3);
    assert!(has_japanese("テスト"));
    assert!(!has_japanese("12345 ABC !?"));
}

#[test]
fn encoding_extra_and_grouping() {
    // Shift_JIS / CP932 bytes for "①テスト～Ⅰ"
    let cp932 = b"\x87\x40\x83\x65\x83\x58\x83\x67\x81\x60\x87\x54";
    assert_eq!(decode_bytes(cp932), "①テスト～Ⅰ");
    let utf8_text = "①テスト〜Ⅰ";
    assert_eq!(decode_bytes(utf8_text.as_bytes()), utf8_text);

    let mut bom16 = vec![0xFF, 0xFE];
    for u in utf8_text.encode_utf16() {
        bom16.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(decode_bytes(&bom16), utf8_text);

    let raw16: Vec<u8> = "label: ①テスト〜Ⅰ\r\n"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert_eq!(decode_bytes(&raw16), "label: ①テスト〜Ⅰ\r\n");

    assert!(is_extra_script("debug_01.ks"));
    assert!(is_extra_script("system/init.ks"));
    assert!(is_extra_script("omake.ast"));
    assert!(is_extra_script("00_macro.ks"));
    assert!(is_extra_script("staffroll.dat.csv"));
    assert!(!is_extra_script("system_shock.ks"));
    assert!(!is_extra_script("chapter01_system_shock.ks"));
    assert!(!is_extra_script("contest_day1.ast"));
    assert!(!is_extra_script("scene_001.ss"));

    assert_eq!(normalize_speaker_name(Some("【春香@voice01】")), "春香");
    assert_eq!(normalize_speaker_name(Some("？？？")), "");

    let fcs = vec![
        FileCount {
            source_file: "aka_01.ks".into(),
            chars: 500,
            dialogue_chars: 300,
            narration_chars: 200,
            choice_chars: 0,
            speaker_chars: 0,
            lines: 20,
            is_extra: false,
        },
        FileCount {
            source_file: "aka_02.ks".into(),
            chars: 600,
            dialogue_chars: 400,
            narration_chars: 200,
            choice_chars: 0,
            speaker_chars: 0,
            lines: 25,
            is_extra: false,
        },
        FileCount {
            source_file: "ao_01.ks".into(),
            chars: 400,
            dialogue_chars: 250,
            narration_chars: 150,
            choice_chars: 0,
            speaker_chars: 0,
            lines: 15,
            is_extra: false,
        },
        FileCount {
            source_file: "ao_02.ks".into(),
            chars: 350,
            dialogue_chars: 200,
            narration_chars: 150,
            choice_chars: 0,
            speaker_chars: 0,
            lines: 14,
            is_extra: false,
        },
    ];
    let mut spk_map = HashMap::new();
    let mut aka_tally = SpeakerTally::default();
    aka_tally.add("茜", 10);
    spk_map.insert("aka_01.ks".to_string(), aka_tally);
    let groups = group_file_counts(&fcs, &spk_map, false);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].group_name, "aka");
    assert_eq!(groups[0].chars, 1100);
    assert_eq!(groups[0].top_speakers, vec!["茜"]);
}

#[test]
fn siglus_dat_csv_and_ss() {
    let tmp = TempDir::new().unwrap();
    let csv_dir = tmp.path().join("csv_extracted");
    std::fs::create_dir_all(&csv_dir).unwrap();
    std::fs::write(
        csv_dir.join("01_prologue.dat.csv"),
        "\u{FEFF}index,kind,original,replacement\n0,2,美咲,美咲\n1,1,\"「おはよう、｛明日／あした｝！」\",\"「おはよう、｛明日／あした｝！」\"\n2,3,白,白\n3,1,誰かが叫んだ。\\n,誰かが叫んだ。\\n\n",
    )
    .unwrap();

    let rep = count_path(
        &csv_dir,
        &CountOptions {
            engine_id: Some("siglus".into()),
            from_extracted: true,
            include_alnum: true,
            sample_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.dialogue_chars, 6); // おはよう明日
    assert_eq!(rep.narration_chars, 6); // 誰かが叫んだ
    assert_eq!(rep.total_chars, 12);
    assert_eq!(rep.skipped_jp_count, 1);
    assert_eq!(rep.sample_counted[0].speaker.as_deref(), Some("美咲"));
    assert_eq!(rep.sample_counted[1].speaker, None);

    let ss_dir = tmp.path().join("ss_extracted");
    std::fs::create_dir_all(&ss_dir).unwrap();
    std::fs::write(
        ss_dir.join("ch01.ss"),
        "// comment\n#z00\n/* ignored テスト */\n@bg(\"黒\")\n@テキスト中央表示(\"静かな夜。\")\n【美咲】「元気？」\n夜の風。\nsel(\"進む\", \"戻る\")\n",
    )
    .unwrap();
    let rep_ss = count_path(
        &ss_dir,
        &CountOptions {
            from_extracted: true,
            include_alnum: true,
            sample_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep_ss.engine_id, "siglus");
    assert_eq!(rep_ss.dialogue_chars, 2); // 元気
    assert_eq!(rep_ss.narration_chars, 7); // 静かな夜 + 夜の風
    assert_eq!(rep_ss.choice_chars, 4); // 進む + 戻る
    assert_eq!(rep_ss.total_chars, 13);
    assert_eq!(rep_ss.skipped_jp_count, 1);
}

#[test]
fn artemis_pf8_ast_and_exfont() {
    let ast = r#"
astver = 2.0
ast = {
    block_00000 = {
        {"bg", file="bg01"},
        text = {
            ja = {
                {
                    name = { name = "紗雪", ja = "紗雪" },
                    { {"exfont", size="12"}, "「おはよう、", {"ruby", text="かんじ"}, "漢字", {"/ruby"}, "」", {"rt2"}, {"/exfont"} },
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
"#;
    let tmp = TempDir::new().unwrap();
    let pfs = build_pf8_archive(&[
        ("script/ch01.ast", ast.as_bytes()),
        ("system/logo.png", b"\x89PNG"),
    ]);
    std::fs::write(tmp.path().join("root.pfs"), pfs).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "artemis");

    let rep = count_path(
        tmp.path(),
        &CountOptions {
            include_alnum: true,
            sample_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.engine_id, "artemis");
    assert_eq!(rep.dialogue_chars, 6);
    assert_eq!(rep.choice_chars, 8);
    assert_eq!(rep.total_chars, 14);
    assert!(rep.skipped_jp_count >= 1);
    assert_eq!(rep.sample_counted[0].text, "「おはよう、漢字」");
}

#[test]
fn tyrano_asar_filters_plugins_and_resets_speaker() {
    let ks_main = "\
@iscript
var ignoreMe = '日本語';
@endscript
#akane:happy
「今日は[ruby text=\"は\"]晴れたね」[p]
[_tb_end_text]
静かな時間。[wait time=500]
[glink text=\"公園に行く\" target=\"*park\"]
";
    let tmp = TempDir::new().unwrap();
    let res_dir = tmp.path().join("resources");
    std::fs::create_dir_all(&res_dir).unwrap();
    let asar = build_asar(&[
        ("tyrano/tyrano.js", b"// tyrano"),
        ("data/others/plugin/demo/sample.ks", "プラグイン例文".as_bytes()),
        ("data/scenario/system/_scene1.ks", "システムロード".as_bytes()),
        ("data/scenario/scene1.ks", ks_main.as_bytes()),
    ]);
    std::fs::write(res_dir.join("app.asar"), asar).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "tyrano");

    let rep = count_path(
        tmp.path(),
        &CountOptions {
            include_alnum: true,
            sample_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    // 今日は晴れたね (7) + 静かな時間 (5) + 公園に行く (5) = 17
    assert_eq!(rep.dialogue_chars, 7);
    assert_eq!(rep.narration_chars, 5);
    assert_eq!(rep.choice_chars, 5);
    assert_eq!(rep.total_chars, 17);
    assert_eq!(rep.sample_counted[0].speaker.as_deref(), Some("akane"));
}

#[test]
fn kirikiri_kag_xp3_tjs_strip_multiline_and_patch() {
    let ks_plugin = "\
@iscript
var LayerNum = 2; // メッセージ枠
@endscript
[macro name=test]
var m = 'マクロ';
[endmacro]
";
    let ks_story = "\
*label01|
[name fn=夜子]「現実」[ps]
小さな世界。
[CH_NAME_M name = \"ハルト\"]\\
「よし……
　この辺だ」[SYSTEM_MENU_ON]\\
[CH_NAME_OFF]\\
[link target=\"*a\"]返事をする[endlink]
@bg storage=\"黒\"
";
    let tmp = TempDir::new().unwrap();
    let game = tmp.path().join("kag_game");
    std::fs::create_dir_all(&game).unwrap();
    std::fs::write(
        game.join("data.xp3"),
        build_xp3(
            &[
                ("scenario/plugin.ks", ks_plugin.as_bytes()),
                ("scenario/ch01.ks", ks_story.as_bytes()),
            ],
            false,
        ),
    )
    .unwrap();

    let rep = count_path(
        &game,
        &CountOptions {
            engine_id: Some("kirikiri_kag".into()),
            include_alnum: true,
            sample_size: 10,
            ..Default::default()
        },
    )
    .unwrap();
    // 現実 (2) + よし (2) + この辺だ (4) + 小さな世界 (5) + 返事をする (5) = 18
    assert_eq!(rep.dialogue_chars, 8);
    assert_eq!(rep.narration_chars, 5);
    assert_eq!(rep.choice_chars, 5);
    assert_eq!(rep.total_chars, 18);
    assert_eq!(rep.skipped_jp_count, 1);

    // Patch override
    std::fs::write(
        game.join("patch.xp3"),
        build_xp3(&[("ch01.ks", "*start\n「更新！」\n".as_bytes())], true),
    )
    .unwrap();
    let rep_patch = count_path(
        &game,
        &CountOptions {
            engine_id: Some("kirikiri_kag".into()),
            include_alnum: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep_patch.total_chars, 2);

    // Encrypted failure raises Extraction
    let enc_dir = tmp.path().join("enc");
    std::fs::create_dir_all(&enc_dir).unwrap();
    let garbled: Vec<u8> = (0..256).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    std::fs::write(
        enc_dir.join("data.xp3"),
        build_xp3(&[("scenario/ch01.ks", &garbled)], true),
    )
    .unwrap();
    let err = count_path(
        &enc_dir,
        &CountOptions {
            engine_id: Some("kirikiri_kag".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, VnccError::Extraction(_)));
}

#[test]
fn kirikiri_psb_binary_and_mdf_and_json() {
    let psb_obj = serde_json::json!({
        "scenes": [{
            "texts": [
                ["ありす", null, "「おはよう、２ＤＫ！」"],
                [null, null, "青い空。"]
            ],
            "selects": [
                {"text": "外に出る"}
            ]
        }]
    });
    let psb_raw = build_psb_v2(&psb_obj);
    let comp = zlib_compress(&psb_raw);
    let mut mdf_raw = Vec::from(&b"mdf\0"[..]);
    mdf_raw.extend_from_slice(&(psb_raw.len() as u32).to_le_bytes());
    mdf_raw.extend_from_slice(&comp);

    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("data.xp3"),
        build_xp3(&[("scn/ch01.scn", &psb_raw)], true),
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("patch.xp3"),
        build_xp3(&[("ch01.scn", &mdf_raw)], true),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "kirikiri_psb");

    let rep = count_path(tmp.path(), &CountOptions::new()).unwrap();
    assert_eq!(rep.dialogue_chars, 7);
    assert_eq!(rep.narration_chars, 3);
    assert_eq!(rep.choice_chars, 4);
    assert_eq!(rep.total_chars, 14);
}

#[test]
fn cancel_flag_and_progress_events() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("ch01.ks"), "*start\n「テスト」\n").unwrap();

    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_clone = events.clone();
    let opts = CountOptions {
        engine_id: Some("kirikiri_kag".into()),
        from_extracted: true,
        include_alnum: true,
        progress: Some(Arc::new(move |ev: ProgressEvent| {
            ev_clone.lock().unwrap().push(ev.message);
        })),
        ..Default::default()
    };
    let rep = count_path(tmp.path(), &opts).unwrap();
    assert_eq!(rep.total_chars, 3);
    assert!(!events.lock().unwrap().is_empty());

    let cancel = Arc::new(AtomicBool::new(true));
    let cancelled_opts = CountOptions {
        cancel: Some(cancel),
        ..opts
    };
    let err = count_path(tmp.path(), &cancelled_opts).unwrap_err();
    assert!(matches!(err, VnccError::Cancelled));
    let _ = Ordering::Relaxed;
}

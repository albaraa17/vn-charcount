use encoding_rs::SHIFT_JIS;
use tempfile::TempDir;

use vncc_core::engines::ikura::{
    decrypt_secretfilter100a, extract_secretfilter_key_from_exe, ROR2_TABLE,
};
use vncc_core::engines::leaf::decompress_leaf_lzss;
use vncc_core::engines::lightvn::{decrypt_mcdat_bytes, DEFAULT_LIGHTVN_KEY};
use vncc_core::engines::majiro::majiro_xor_key;
use vncc_core::engines::unity::parse_serialized_text_assets;
use vncc_core::extractors::external::select_candidate_archives;
use vncc_core::{
    count_path, detect_engines, list_engines, CountOptions, UnpackerMode, VnccError,
};

fn cp932(s: &str) -> Vec<u8> {
    let (cow, _, _) = SHIFT_JIS.encode(s);
    cow.into_owned()
}

fn default_opts() -> CountOptions {
    CountOptions {
        unpacker: UnpackerMode::Native,
        ..CountOptions::new()
    }
}

fn build_majiro_arc_v3(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut names_blob = Vec::new();
    for (name, _) in files {
        names_blob.extend_from_slice(&cp932(name));
        names_blob.push(0);
    }
    let names_off = 28 + files.len() * 16;
    let data_off = names_off + names_blob.len();

    let mut table = Vec::new();
    let mut blobs = Vec::new();
    let mut cur_off = data_off;
    for (i, (_, payload)) in files.iter().enumerate() {
        table.extend_from_slice(&((i + 1) as u64).to_le_bytes());
        table.extend_from_slice(&(cur_off as u32).to_le_bytes());
        table.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        blobs.extend_from_slice(payload);
        cur_off += payload.len();
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"MajiroArcV3.000\0");
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&(names_off as u32).to_le_bytes());
    out.extend_from_slice(&(data_off as u32).to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&names_blob);
    out.extend_from_slice(&blobs);
    out
}

fn build_majiro_mjo_xor(speaker: &str, dialogue: &str, narration: &str) -> Vec<u8> {
    let mut bc = Vec::new();
    let spk_b = [cp932(speaker), vec![0u8]].concat();
    bc.extend_from_slice(&0x0801u16.to_le_bytes());
    bc.extend_from_slice(&(spk_b.len() as u16).to_le_bytes());
    bc.extend_from_slice(&spk_b);

    let dlg_b = [cp932(dialogue), vec![0u8]].concat();
    bc.extend_from_slice(&0x0840u16.to_le_bytes());
    bc.extend_from_slice(&(dlg_b.len() as u16).to_le_bytes());
    bc.extend_from_slice(&dlg_b);
    bc.extend_from_slice(&0x0841u16.to_le_bytes());

    let nar_b = [cp932(narration), vec![0u8]].concat();
    bc.extend_from_slice(&0x0840u16.to_le_bytes());
    bc.extend_from_slice(&(nar_b.len() as u16).to_le_bytes());
    bc.extend_from_slice(&nar_b);
    bc.extend_from_slice(&0x0841u16.to_le_bytes());

    let key = majiro_xor_key();
    let enc_bc: Vec<u8> = bc
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i & 1023])
        .collect();

    let mut out = Vec::new();
    out.extend_from_slice(b"MajiroObjX1.000\0");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(enc_bc.len() as u32).to_le_bytes());
    out.extend_from_slice(&enc_bc);
    out
}

fn compress_leaf_literal(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for chunk in raw.chunks(8) {
        body.push(0xFF);
        body.extend_from_slice(chunk);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_kcap_pak(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut table = Vec::new();
    let mut blobs = Vec::new();
    let mut cur_off = 16 + files.len() * 44;
    for (name, raw) in files {
        let comp = compress_leaf_literal(raw);
        let mut name_f = [0u8; 24];
        let nb = cp932(name);
        name_f[..nb.len().min(24)].copy_from_slice(&nb[..nb.len().min(24)]);
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&name_f);
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&(cur_off as u32).to_le_bytes());
        table.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        blobs.extend_from_slice(&comp);
        cur_off += comp.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"KCAP");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&blobs);
    out
}

fn build_softpal_pac(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"PAC \x00\x00\x00\x00");
    hdr.extend_from_slice(&(files.len() as u32).to_le_bytes());
    hdr.resize(0x804, 0);

    let mut table = Vec::new();
    let mut blobs = Vec::new();
    let mut cur_off = 0x804 + files.len() * 40;
    for (name, payload) in files {
        let mut nb = [0u8; 32];
        let src = cp932(name);
        nb[..src.len().min(32)].copy_from_slice(&src[..src.len().min(32)]);
        table.extend_from_slice(&nb);
        table.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        table.extend_from_slice(&(cur_off as u32).to_le_bytes());
        blobs.extend_from_slice(payload);
        cur_off += payload.len();
    }
    hdr.extend_from_slice(&table);
    hdr.extend_from_slice(&blobs);
    hdr
}

fn build_softpal_text_dat(entries: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, s) in entries.iter().enumerate() {
        body.extend_from_slice(&(i as u32).to_le_bytes());
        body.extend_from_slice(&cp932(s));
        body.push(0);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"_TEXT_LIST__");
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_mrgd00(lines: &[&str]) -> Vec<u8> {
    let mut idx_blob = Vec::new();
    let mut txt_blob = Vec::new();
    for ln in lines {
        idx_blob.extend_from_slice(&(txt_blob.len() as u32).to_be_bytes());
        txt_blob.extend_from_slice(ln.as_bytes());
        txt_blob.push(0);
    }
    let so0 = 0u16;
    let ro0 = 0u16;
    let e1_off = idx_blob.len();
    let so1 = (e1_off / 2048) as u16;
    let ro1 = (e1_off % 2048) as u16;

    let mut out = Vec::new();
    out.extend_from_slice(b"mrgd00");
    out.extend_from_slice(&2u16.to_le_bytes());
    for v in [so0, ro0, 0u16, idx_blob.len() as u16] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [so1, ro1, 0u16, txt_blob.len() as u16] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&idx_blob);
    out.extend_from_slice(&txt_blob);
    out
}

fn build_sr10_kgo(strings: &[&str]) -> Vec<u8> {
    let code_stub = [0u8; 12];
    let str_off = 64 + code_stub.len();
    let mut str_pool = Vec::new();
    for s in strings {
        let mut raw = s.as_bytes().to_vec();
        raw.push(0);
        let rec_len = (2 + raw.len()) as u16;
        str_pool.extend_from_slice(&rec_len.to_le_bytes());
        str_pool.extend_from_slice(&raw);
    }
    let mut hdr = [0u8; 64];
    hdr[..4].copy_from_slice(b"SR10");
    hdr[52..56].copy_from_slice(&(str_off as u32).to_le_bytes());
    hdr[56..60].copy_from_slice(&(str_pool.len() as u32).to_le_bytes());
    hdr[60..64].copy_from_slice(&(strings.len() as u32).to_le_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&code_stub);
    out.extend_from_slice(&str_pool);
    out
}

fn build_hypack(files: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let mut blobs = Vec::new();
    let mut idx_buf = Vec::new();
    for (fname, payload, flags) in files {
        let (stem, ext) = fname.split_once('.').unwrap_or((fname, ""));
        let off = blobs.len() as u32;
        blobs.extend_from_slice(payload);

        let mut stem_b = [0u8; 21];
        let s_raw = cp932(stem);
        stem_b[..s_raw.len().min(21)].copy_from_slice(&s_raw[..s_raw.len().min(21)]);
        idx_buf.extend_from_slice(&stem_b);

        let mut ext_b = [0u8; 3];
        let e_raw = ext.as_bytes();
        ext_b[..e_raw.len().min(3)].copy_from_slice(&e_raw[..e_raw.len().min(3)]);
        idx_buf.extend_from_slice(&ext_b);

        idx_buf.extend_from_slice(&off.to_le_bytes());
        idx_buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        idx_buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        idx_buf.extend_from_slice(&flags.to_le_bytes());
        idx_buf.extend_from_slice(&[0u8; 10]);
    }
    let idx_off = blobs.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(b"HyPack\x00\x03");
    out.extend_from_slice(&idx_off.to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&blobs);
    out.extend_from_slice(&idx_buf);
    out
}

fn build_secretfilter_key() -> (Vec<u8>, Vec<u8>) {
    let alpha36: Vec<u8> = b"QWERTYUIOPASDFGHJKLZXCVBNM0123456789".to_vec();
    let mut inv36 = [0usize; 256];
    for (i, &b) in alpha36.iter().enumerate() {
        inv36[b as usize] = i;
    }
    let mut tbl = vec![0u8; 2048];
    for (i, slot) in tbl.iter_mut().enumerate() {
        *slot = alpha36[(i * 7 + 3) % 36];
    }
    // Set seed_len = 0x10 (16) by forcing tbl[0x500..0x502] - tbl[0x100..0x102] == "10"
    for (i, &ch) in b"10".iter().enumerate() {
        tbl[0x500 + i] = alpha36[(inv36[tbl[0x100 + i] as usize] + inv36[ch as usize]) % 36];
    }
    (tbl, alpha36)
}

fn encrypt_secretfilter100a(plain: &[u8], tbl: &[u8], alpha36: &[u8]) -> Vec<u8> {
    let mut inv36 = [0usize; 256];
    for (i, &b) in alpha36.iter().enumerate() {
        inv36[b as usize] = i;
    }
    let seed_len = 16usize;
    let mut kb = vec![0u8; seed_len];
    for i in 0..seed_len {
        let s_i = alpha36[(inv36[tbl[0x510 + i] as usize] + 36 - inv36[tbl[0x110 + i] as usize]) % 36];
        kb[i] = alpha36[(inv36[s_i as usize] + inv36[tbl[i] as usize]) % 36];
    }

    let mut body = plain.to_vec();
    let mut blk = 0usize;
    let mut pos = 0usize;
    for byte in &mut body {
        *byte ^= kb[pos];
        pos += 1;
        if pos >= seed_len {
            pos = 0;
            blk += 1;
            let off = (blk & 0x3F) * 16;
            for i in 0..seed_len {
                kb[i] = alpha36[(inv36[kb[i] as usize] + inv36[tbl[off + i] as usize]) % 36];
            }
        }
    }
    body.extend_from_slice(b"SECRETFILTER100a");
    body
}

fn rol2_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| (b << 2) | (b >> 6)).collect()
}

fn isf_msg_2b(opcode: u8, prefix: &[u8], text: &str) -> Vec<u8> {
    let mut payload = prefix.to_vec();
    payload.push(0xFF);
    payload.extend_from_slice(&cp932(text));
    payload.extend_from_slice(&[0x00, 0x00]);
    let short_len = 3 + payload.len();
    let mut out = Vec::new();
    if short_len < 0x80 {
        out.push(opcode);
        out.push(short_len as u8);
        out.push(0x00);
    } else {
        let ext_len = 4 + payload.len();
        out.push(opcode);
        out.push(0x80 | ((ext_len >> 8) as u8));
        out.push((ext_len & 0xFF) as u8);
        out.push(0x00);
    }
    out.extend_from_slice(&payload);
    out
}

fn isf_choice_15(idx: u8, text: &str) -> Vec<u8> {
    let raw_txt = cp932(text);
    let blen = (20 + raw_txt.len()) as u16;
    let mut out = Vec::new();
    out.push(0x15);
    out.extend_from_slice(&blen.to_le_bytes());
    out.push(idx);
    for v in [16u32, 16, 128, 24] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&raw_txt);
    out
}

fn build_isf(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&0x9795u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    let mut code = Vec::new();
    for ch in chunks {
        code.extend_from_slice(ch);
    }
    out.extend_from_slice(&rol2_bytes(&code));
    out
}

fn build_sm2mpx10(files: &[(&str, &[u8])]) -> Vec<u8> {
    let count = files.len();
    let data_start = 32 + count * 20;
    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"SM2MPX10");
    hdr.extend_from_slice(&(count as u32).to_le_bytes());
    hdr.extend_from_slice(&(data_start as u32).to_le_bytes());
    hdr.extend_from_slice(&[0u8; 16]);

    let mut table = Vec::new();
    let mut blobs = Vec::new();
    let mut cur_off = data_start;
    for (name, payload) in files {
        let mut nb = [0u8; 12];
        let raw_n = cp932(name);
        nb[..raw_n.len().min(12)].copy_from_slice(&raw_n[..raw_n.len().min(12)]);
        table.extend_from_slice(&nb);
        table.extend_from_slice(&(cur_off as u32).to_le_bytes());
        table.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        blobs.extend_from_slice(payload);
        cur_off += payload.len();
    }
    hdr.extend_from_slice(&table);
    hdr.extend_from_slice(&blobs);
    hdr
}

fn build_unity_serialized_v22(text_assets: &[(&str, &[u8])]) -> Vec<u8> {
    // Build SerializedFile version 22 (little-endian body, big-endian 16B header)
    let mut obj_blobs = Vec::new();
    let mut obj_metas: Vec<(i64, usize, usize)> = Vec::new();
    for (idx, (name, script)) in text_assets.iter().enumerate() {
        let start = obj_blobs.len();
        obj_blobs.extend_from_slice(&(name.len() as u32).to_le_bytes());
        obj_blobs.extend_from_slice(name.as_bytes());
        while obj_blobs.len() % 4 != 0 {
            obj_blobs.push(0);
        }
        obj_blobs.extend_from_slice(&(script.len() as u32).to_le_bytes());
        obj_blobs.extend_from_slice(script);
        while obj_blobs.len() % 4 != 0 {
            obj_blobs.push(0);
        }
        let sz = obj_blobs.len() - start;
        obj_metas.push(((idx + 1) as i64, start, sz));
    }

    let mut meta = Vec::new();
    meta.extend_from_slice(b"2021.3.32f1\0"); // unity_version
    meta.extend_from_slice(&19i32.to_le_bytes()); // target_platform = Win64
    meta.push(0); // enable_type_tree = false

    // types: 1 type (class_id = 49 = TextAsset)
    meta.extend_from_slice(&1i32.to_le_bytes());
    meta.extend_from_slice(&49i32.to_le_bytes()); // class_id
    meta.push(0); // is_stripped_type
    meta.extend_from_slice(&(-1i16).to_le_bytes()); // script_type_index
    meta.extend_from_slice(&[0u8; 16]); // old_type_hash

    // objects
    meta.extend_from_slice(&(obj_metas.len() as i32).to_le_bytes());
    for (path_id, start, sz) in obj_metas {
        while (48 + meta.len()) % 4 != 0 {
            meta.push(0);
        }
        meta.extend_from_slice(&path_id.to_le_bytes());
        meta.extend_from_slice(&(start as i64).to_le_bytes());
        meta.extend_from_slice(&(sz as u32).to_le_bytes());
        meta.extend_from_slice(&0i32.to_le_bytes()); // type_id = 0 -> class_id 49
    }

    // trailing script_types/externals/ref_types counts (optional at EOF, kept minimal)
    meta.extend_from_slice(&0i32.to_le_bytes());
    meta.extend_from_slice(&0i32.to_le_bytes());
    meta.extend_from_slice(&0i32.to_le_bytes());

    let header_len = 48usize;
    let data_offset = header_len + meta.len();
    let total_size = data_offset + obj_blobs.len();

    let mut out = Vec::with_capacity(total_size);
    // 16B v9 legacy prefix (BE)
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&(total_size as u32).to_be_bytes());
    out.extend_from_slice(&22u32.to_be_bytes()); // version = 22
    out.extend_from_slice(&(data_offset as u32).to_be_bytes());
    // endian + reserved (LE = 0)
    out.extend_from_slice(&[0u8, 0, 0, 0]);
    // 28B v22 extended header (BE)
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&(total_size as i64).to_be_bytes());
    out.extend_from_slice(&(data_offset as i64).to_be_bytes());
    out.extend_from_slice(&0i64.to_be_bytes());
    assert_eq!(out.len(), header_len);

    out.extend_from_slice(&meta);
    out.extend_from_slice(&obj_blobs);
    out
}

fn build_unityfs_bundle(node_name: &str, serialized_payload: &[u8]) -> Vec<u8> {
    let comp_block = lz4_flex::block::compress(serialized_payload);

    let mut info = Vec::new();
    info.extend_from_slice(&[0u8; 16]); // hash
    info.extend_from_slice(&1i32.to_be_bytes()); // block_count = 1
    info.extend_from_slice(&(serialized_payload.len() as u32).to_be_bytes());
    info.extend_from_slice(&(comp_block.len() as u32).to_be_bytes());
    info.extend_from_slice(&3u16.to_be_bytes()); // flags = LZ4HC (3)

    info.extend_from_slice(&1i32.to_be_bytes()); // node_count = 1
    info.extend_from_slice(&0i64.to_be_bytes()); // offset
    info.extend_from_slice(&(serialized_payload.len() as i64).to_be_bytes()); // size
    info.extend_from_slice(&4u32.to_be_bytes()); // flags
    info.extend_from_slice(node_name.as_bytes());
    info.push(0);

    let comp_info = lz4_flex::block::compress(&info);

    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"UnityFS\0");
    hdr.extend_from_slice(&7u32.to_be_bytes()); // version = 7 (16B aligned)
    hdr.extend_from_slice(b"5.x.x\0");
    hdr.extend_from_slice(b"2021.3.32f1\0");

    // placeholder bundle size + sizes + flags
    let size_pos = hdr.len();
    hdr.extend_from_slice(&0i64.to_be_bytes());
    hdr.extend_from_slice(&(comp_info.len() as u32).to_be_bytes());
    hdr.extend_from_slice(&(info.len() as u32).to_be_bytes());
    // flags: BlocksAndDirectoryInfoCombined (0x40) | LZ4HC (3) = 67
    hdr.extend_from_slice(&67u32.to_be_bytes());

    while hdr.len() % 16 != 0 {
        hdr.push(0);
    }
    hdr.extend_from_slice(&comp_info);
    hdr.extend_from_slice(&comp_block);

    let total_len = hdr.len() as i64;
    hdr[size_pos..size_pos + 8].copy_from_slice(&total_len.to_be_bytes());
    hdr
}

#[test]
fn registry_has_all_21_engines() {
    let engines = list_engines();
    assert_eq!(engines.len(), 21);
    for expected in [
        "siglus",
        "artemis",
        "tyrano",
        "kirikiri_psb",
        "kirikiri_kag",
        "unity",
        "bgi",
        "willplus",
        "yuris",
        "renpy",
        "catsystem2",
        "nscripter",
        "lucasystem",
        "qlie",
        "majiro",
        "leaf",
        "softpal",
        "typemoon",
        "kogado",
        "lightvn",
        "ikura",
    ] {
        assert!(
            engines.iter().any(|e| e.engine_id() == expected),
            "Missing engine {expected}"
        );
    }
}

#[test]
fn majiro_arc_v3_and_mjo_xor() {
    let mjo = build_majiro_mjo_xor("姫子", "「おかえり！」", "静かな夕暮れ。");
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("scenario.arc"),
        build_majiro_arc_v3(&[("ep01.mjo", &mjo)]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "majiro");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "majiro");
    assert_eq!(rep.dialogue_chars, 4); // おかえり
    assert_eq!(rep.narration_chars, 6); // 静かな夕暮れ
    assert_eq!(rep.total_chars, 10);
}

#[test]
fn leaf_kcap_lzss_and_ic_dedup() {
    let s1 = cp932(",武也,「おはよう！」,<R空港|ここ>に着いた。\n");
    let s2 = cp932("「重複テキスト！」\n");
    assert_eq!(decompress_leaf_lzss(&compress_leaf_literal(&s1)), s1);

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("IC")).unwrap();
    std::fs::write(tmp.path().join("script.pak"), build_kcap_pak(&[("1001.txt", &s1)])).unwrap();
    // IC/script.pak duplicates 1001.txt and adds 2001.txt -> only 2001.txt is newly extracted
    std::fs::write(
        tmp.path().join("IC/script.pak"),
        build_kcap_pak(&[("1001.txt", &s1), ("2001.txt", &s2)]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "leaf");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "leaf");
    assert_eq!(rep.dialogue_chars, 10); // おはよう (4) + 重複テキスト (6)
    assert_eq!(rep.narration_chars, 6); // 空港に着いた (6)
    assert_eq!(rep.total_chars, 16);
}

#[test]
fn softpal_pac_text_dat_and_system_filters() {
    let dat = build_softpal_text_dat(&[
        "MS ゴシック",
        "オリジナル",
        "**MovieGifSetEx(): %f は、テーブルに登録されていません",
        "槐 ボイス有効",
        "800以下",
        "あ",
        "清楓",
        "「ただいま」",
        "風が吹く。<br>冷たい。",
    ]);
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("data.pac"),
        build_softpal_pac(&[("TEXT.DAT", &dat)]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "softpal");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "softpal");
    assert_eq!(rep.dialogue_chars, 4); // ただいま
    assert_eq!(rep.narration_chars, 7); // 風が吹く冷たい
    assert_eq!(rep.total_chars, 11);
    assert_eq!(rep.skipped_jp_count, 6);
}

#[test]
fn typemoon_mrgd00_ruby_and_ctrl() {
    let mrg = build_mrgd00(&["@r<月の光|るな>が照らす。", "「おはよう」@k"]);
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("assets")).unwrap();
    std::fs::write(tmp.path().join("assets/script_text.mrg"), mrg).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "typemoon");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "typemoon");
    assert_eq!(rep.total_chars, 11); // 月の光が照らす (7) + おはよう (4)
}

#[test]
fn kogado_sr10_hypack_and_candidate_selection() {
    // 1) SR10 UTF-8 parser + uncompressed HyPack + compressed HyPack error
    let blob = build_sr10_kgo(&[
        "\t\t\t\t夢を見ていた。",
        "\t【フォーニ】",
        "\t\t\t\t「おはよう」",
        "bg01_雨.png",
        "ascii_cmd_only",
    ]);

    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("Script_Ja.pak"),
        build_hypack(&[("scr01.kgo", &blob, 0x100)]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "kogado");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "kogado");
    assert_eq!(rep.dialogue_chars, 4); // おはよう
    assert_eq!(rep.narration_chars, 6); // 夢を見ていた
    assert_eq!(rep.total_chars, 10);
    assert_eq!(rep.skipped_jp_count, 1);

    // Compressed entry (flags & 2) raises actionable Extraction error
    let tmp_comp = TempDir::new().unwrap();
    std::fs::write(
        tmp_comp.path().join("Script_Ja.pak"),
        build_hypack(&[("scr01.kgo", b"xxx", 0x102)]),
    )
    .unwrap();
    let err = count_path(tmp_comp.path(), &default_opts()).unwrap_err();
    assert!(matches!(err, VnccError::Extraction(_)));

    // 2) Candidate archive selection skips Voice/Song/En packs
    let tmp_cand = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp_cand.path().join("Voice")).unwrap();
    std::fs::create_dir_all(tmp_cand.path().join("Song/SR01")).unwrap();
    for rel in [
        "Voice/ev001.pak",
        "Song/SR01/Key.pak",
        "EvBG.pak",
        "Game_Ja.pak",
        "Game_En.pak",
        "Script_En.pak",
        "Script_Ja.pak",
    ] {
        std::fs::write(tmp_cand.path().join(rel), b"HyPack\x00\x03").unwrap();
    }
    let selected = select_candidate_archives(tmp_cand.path(), "kogado");
    let names: Vec<_> = selected
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["Script_Ja.pak"]);
}

#[test]
fn lightvn_mcdat_roundtrip_and_csv_txt_parsers() {
    let manifest_json = serde_json::json!({
        "Scripts/story.txt": "Data/_/1.mcdat",
        "Scripts/table.csv": "Data/_/2.mcdat",
        "Shaders/fx.txt": "Data/_/3.mcdat",
    })
    .to_string();

    let story_txt = "\
/* block\ncomment */\n\
~bg 01\n\
chara 花音\n\
~choice(\"進む\", \"戻る\")\n\
花音「こんにちは！」\n\
.静かな<ruby rt=\"あさ\">朝</ruby>。\n\
";
    let table_csv = "ID,Japanese,English\n1,星が綺麗ですね。,The stars are pretty.\n";

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("Data/_");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(tmp.path().join("LightTests.exe"), b"MZ\0Light.vn\0").unwrap();
    std::fs::write(
        data_dir.join("0.mcdat"),
        decrypt_mcdat_bytes(manifest_json.as_bytes(), true, DEFAULT_LIGHTVN_KEY),
    )
    .unwrap();
    std::fs::write(
        data_dir.join("1.mcdat"),
        decrypt_mcdat_bytes(story_txt.as_bytes(), false, DEFAULT_LIGHTVN_KEY),
    )
    .unwrap();
    std::fs::write(
        data_dir.join("2.mcdat"),
        decrypt_mcdat_bytes(table_csv.as_bytes(), false, DEFAULT_LIGHTVN_KEY),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "lightvn");

    // With CSV present in manifest, CSV parser takes priority (same as Python): 星が綺麗ですね = 7
    let rep_csv = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep_csv.engine_id, "lightvn");
    assert_eq!(rep_csv.narration_chars, 7);
    assert_eq!(rep_csv.total_chars, 7);

    // Extracted .txt parser: choices (進む+戻る=4) + 花音「こんにちは！」 (5) + 静かな朝 (4) = 13
    let tmp_txt = TempDir::new().unwrap();
    std::fs::write(tmp_txt.path().join("01.txt"), story_txt).unwrap();
    let mut ext_opts = default_opts();
    ext_opts.engine_id = Some("lightvn".to_string());
    ext_opts.from_extracted = true;
    let rep_txt = count_path(tmp_txt.path(), &ext_opts).unwrap();
    assert_eq!(rep_txt.dialogue_chars, 5);
    assert_eq!(rep_txt.narration_chars, 4);
    assert_eq!(rep_txt.choice_chars, 4);
    assert_eq!(rep_txt.total_chars, 13);
}

#[test]
fn ikura_secretfilter_and_sm2mpx10_and_system_extra() {
    let (tbl, alpha36) = build_secretfilter_key();
    let sample = b"Hello IKURA GDL script ".repeat(20);
    let enc_sample = encrypt_secretfilter100a(&sample, &tbl, &alpha36);
    assert!(enc_sample.ends_with(b"SECRETFILTER100a"));
    assert_eq!(
        decrypt_secretfilter100a(&enc_sample, &tbl, &alpha36).unwrap(),
        sample
    );
    assert_eq!(ROR2_TABLE[((0x82u8 << 2) | (0x82u8 >> 6)) as usize], 0x82);

    let long_dlg = format!("「{}」", "あいうえおかきくけこさしすせそ".repeat(10)); // 150 chars
    let snr_isf = build_isf(&[
        isf_msg_2b(0x2B, b"\x03", "静かな朝の風。"),          // 6 nar
        isf_msg_2b(0x2B, b"\x03\x04\x08", "「おはよう！」"), // 4 dlg
        isf_msg_2b(0x2B, b"\x03\x04\x01", &long_dlg),        // 150 dlg
        isf_msg_2b(0x2B, b"", "続く言葉。"),                 // 4 nar
        isf_msg_2b(0xD6, b"\x01\x04\x01", "「もう一回！」"), // 4 dlg
        isf_choice_15(0, "はい"),                            // 2 choice
        isf_choice_15(1, "ＹＥＳ"),                          // 3 fullwidth choice
    ]);
    let sys_isf = build_isf(&[isf_msg_2b(0x2B, b"\x03", "システム警告")]); // 6 extra

    let tmp = TempDir::new().unwrap();
    let mut exe_blob = b"MZ".to_vec();
    exe_blob.resize(128, 0);
    exe_blob.extend_from_slice(&tbl);
    exe_blob.extend_from_slice(&[0u8; 4]);
    exe_blob.extend_from_slice(&alpha36);
    std::fs::write(tmp.path().join("GAME.EXE"), exe_blob).unwrap();

    let found_key = extract_secretfilter_key_from_exe(&tmp.path().join("GAME.EXE")).unwrap();
    assert_eq!(found_key, (tbl.clone(), alpha36.clone()));

    let snr_enc = encrypt_secretfilter100a(&snr_isf, &tbl, &alpha36);
    let sys_enc = encrypt_secretfilter100a(&sys_isf, &tbl, &alpha36);
    std::fs::write(
        tmp.path().join("ISF"),
        build_sm2mpx10(&[
            ("SNR00.ISF", &snr_enc),
            ("CGLIB.ISF", &sys_enc),
            ("README.TXT", b"ignored"),
        ]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "ikura");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "ikura");
    assert_eq!(rep.dialogue_chars, 158);
    assert_eq!(rep.narration_chars, 10);
    assert_eq!(rep.choice_chars, 5);
    assert_eq!(rep.main_chars, 173);
    assert_eq!(rep.extra_chars, 6);
    assert_eq!(rep.total_chars, 173);

    let inc_opts = CountOptions {
        include_extra: true,
        ..default_opts()
    };
    let rep_inc = count_path(tmp.path(), &inc_opts).unwrap();
    assert_eq!(rep_inc.total_chars, 179);
}

#[test]
fn unity_native_serialized_and_unityfs_bundle_textassets() {
    // 1) Standalone SerializedFile v22 containing Naninovel .nani + Utage .csv
    let nani = "\
; comment\n\
@bgm main\n\
咲: <ruby=\"きせき\">奇跡</ruby>だ[w]！\n\
@choice \"右へ進む\"\n\
静かな部屋。\n\
";
    let utage_csv = "\
Command,Arg1,Japanese\n\
,,空が青い。\n\
bg,sky,背景変更\n\
Selection,,選択肢です\n\
Text,美咲,「こんにちは」\n\
";
    let sf_bytes = build_unity_serialized_v22(&[
        ("ep01.nani", nani.as_bytes()),
        ("scenario.csv", utage_csv.as_bytes()),
        ("ignored_ascii", b"just ascii config"),
    ]);

    let parsed = parse_serialized_text_assets(&sf_bytes).unwrap();
    assert_eq!(parsed.len(), 3);

    let tmp_sf = TempDir::new().unwrap();
    let data_dir = tmp_sf.path().join("Game_Data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(tmp_sf.path().join("UnityPlayer.dll"), b"MZ").unwrap();
    std::fs::write(data_dir.join("resources.assets"), &sf_bytes).unwrap();

    let det = detect_engines(tmp_sf.path()).unwrap();
    assert_eq!(det[0].engine_id, "unity");

    let rep_sf = count_path(tmp_sf.path(), &default_opts()).unwrap();
    assert_eq!(rep_sf.engine_id, "unity");
    // nani: 咲 dialogue 奇跡だ(3) + choice 右へ進む(4) + nar 静かな部屋(5) = 12
    // utage: 空が青い(4) + choice 選択肢です(5) + 美咲 dialogue こんにちは(5) = 14
    assert_eq!(rep_sf.dialogue_chars, 8);
    assert_eq!(rep_sf.narration_chars, 9);
    assert_eq!(rep_sf.choice_chars, 9);
    assert_eq!(rep_sf.total_chars, 26);

    // 2) LZ4HC-compressed UnityFS bundle containing #MesName fallback .txt TextAsset
    let txt_script = "\
// header\n\
#MesName(葵)\n\
%rbs桜{さくら}%rbeが咲く。%co1\n\
#MesEnd()\n\
風音。\n\
";
    let sf_txt = build_unity_serialized_v22(&[("chapter01", txt_script.as_bytes())]);
    let bundle = build_unityfs_bundle("CAB-test", &sf_txt);

    let tmp_fs = TempDir::new().unwrap();
    let b_dir = tmp_fs.path().join("BundleGame_Data");
    std::fs::create_dir_all(&b_dir).unwrap();
    std::fs::write(b_dir.join("scripts.bundle"), bundle).unwrap();

    let rep_fs = count_path(tmp_fs.path(), &default_opts()).unwrap();
    assert_eq!(rep_fs.engine_id, "unity");
    assert_eq!(rep_fs.dialogue_chars, 4); // 桜が咲く
    assert_eq!(rep_fs.narration_chars, 2); // 風音
    assert_eq!(rep_fs.total_chars, 6);
}

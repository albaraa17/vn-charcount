use encoding_rs::SHIFT_JIS;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;
use tempfile::TempDir;

use vncc_core::engines::bgi::{bgi_update_key, decompress_bgi_dsc};
use vncc_core::engines::willplus::ror2_bytes;
use vncc_core::{
    count_path, detect_engines, parse_path, CountOptions, CountProfile, UnitKind, UnpackerMode,
    VnccError,
};

fn cp932(s: &str) -> Vec<u8> {
    let (cow, _, _) = SHIFT_JIS.encode(s);
    cow.into_owned()
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn rol2_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| (b << 2) | (b >> 6)).collect()
}

fn default_opts() -> CountOptions {
    CountOptions {
        unpacker: UnpackerMode::Native,
        ..CountOptions::new()
    }
}

fn compress_bgi_dsc_literal(payload: &[u8], seed: u32) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(32);
    hdr.extend_from_slice(b"DSC FORMAT 1.00\0");
    hdr.extend_from_slice(&seed.to_le_bytes());
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());

    let mut key = seed;
    let mut table = [0u8; 512];
    for sym in 0..512usize {
        let (val, next_key) = bgi_update_key(key);
        key = next_key;
        let bl: u8 = if sym < 256 { 8 } else { 0 };
        table[sym] = bl.wrapping_add((val & 0xFF) as u8);
    }
    let mut out = hdr;
    out.extend_from_slice(&table);
    out.extend_from_slice(payload);
    out
}

fn build_bgi_arc(magic: &[u8; 12], name_len: usize, entry_pad: usize, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(magic);
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());

    let mut offset = 0u32;
    for (name, data) in files {
        let mut name_buf = vec![0u8; name_len];
        let nb = name.as_bytes();
        let copy_len = nb.len().min(name_len);
        name_buf[..copy_len].copy_from_slice(&nb[..copy_len]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend(std::iter::repeat_n(0u8, entry_pad));
        offset += data.len() as u32;
    }
    for (_, data) in files {
        out.extend_from_slice(data);
    }
    out
}

fn build_advhd_rio_arc(ws2_files: &[(&str, &[u8])]) -> Vec<u8> {
    // 1 extension entry ("WS2") at index_offset = 20
    let mut index = Vec::new();
    let mut blobs = Vec::new();
    let mut rel_off = 0u32;
    for (name, payload) in ws2_files {
        index.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        index.extend_from_slice(&rel_off.to_le_bytes());
        for u in name.encode_utf16() {
            index.extend_from_slice(&u.to_le_bytes());
        }
        index.extend_from_slice(&0u16.to_le_bytes());
        blobs.extend_from_slice(payload);
        rel_off += payload.len() as u32;
    }

    let mut hdr = Vec::new();
    hdr.extend_from_slice(&1u32.to_le_bytes()); // type_count = 1
    let mut ext_units = [0u16; 4];
    for (i, u) in "WS2".encode_utf16().enumerate().take(4) {
        ext_units[i] = u;
    }
    for u in ext_units {
        hdr.extend_from_slice(&u.to_le_bytes());
    }
    hdr.extend_from_slice(&(ws2_files.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&20u32.to_le_bytes()); // index_offset

    hdr.extend_from_slice(&index);
    hdr.extend_from_slice(&blobs);
    hdr
}

fn xor4_bytes(buf: &[u8], key: [u8; 4]) -> Vec<u8> {
    buf.iter().enumerate().map(|(i, &b)| b ^ key[i & 3]).collect()
}

fn build_ystb_v479(entries: &[(u16, &[u8])], key: [u8; 4]) -> Vec<u8> {
    let mut res = Vec::new();
    let mut args = Vec::new();
    let mut cmds = Vec::new();
    let mut lines = Vec::new();

    for (idx, (atype, payload)) in entries.iter().enumerate() {
        let roff = res.len() as u32;
        res.extend_from_slice(payload);
        args.extend_from_slice(&(idx as u16).to_le_bytes());
        args.extend_from_slice(&atype.to_le_bytes());
        args.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        args.extend_from_slice(&roff.to_le_bytes());
        cmds.extend_from_slice(&[0x5B, 1, 0, 0]);
        lines.extend_from_slice(&((10 + idx) as u32).to_le_bytes());
    }

    let cmd_enc = xor4_bytes(&cmds, key);
    let arg_enc = xor4_bytes(&args, key);
    let res_enc = xor4_bytes(&res, key);
    let line_enc = xor4_bytes(&lines, key);

    let mut out = Vec::new();
    out.extend_from_slice(b"YSTB");
    out.extend_from_slice(&479u32.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(cmd_enc.len() as u32).to_le_bytes());
    out.extend_from_slice(&(arg_enc.len() as u32).to_le_bytes());
    out.extend_from_slice(&(res_enc.len() as u32).to_le_bytes());
    out.extend_from_slice(&(line_enc.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cmd_enc);
    out.extend_from_slice(&arg_enc);
    out.extend_from_slice(&res_enc);
    out.extend_from_slice(&line_enc);
    out
}

fn build_ystl(mapping: &[(u32, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"YSTL");
    out.extend_from_slice(&479u32.to_le_bytes());
    out.extend_from_slice(&(mapping.len() as u32).to_le_bytes());
    for (sid, vpath) in mapping {
        let raw = cp932(vpath);
        out.extend_from_slice(&sid.to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&raw);
        out.extend(std::iter::repeat_n(0u8, 20));
    }
    out
}

fn build_ypf(files: &[(&str, &[u8], bool)], version: u32, invert_name: bool) -> Vec<u8> {
    let mut index = Vec::new();
    let mut payloads = Vec::new();

    // First compute index size
    let idx_size: usize = files
        .iter()
        .map(|(n, _, _)| 5 + n.len() + 14 + if version >= 200 { 4 } else { 0 })
        .sum();
    let mut offset = 32 + idx_size;

    for (name, raw, compress) in files {
        let stored = if *compress {
            zlib_compress(raw)
        } else {
            raw.to_vec()
        };
        let nb = name.as_bytes();
        let raw_len = nb.len() as u8;
        index.extend_from_slice(&0u32.to_le_bytes());
        index.push(if invert_name { !raw_len } else { raw_len });
        if invert_name {
            index.extend(nb.iter().map(|&b| !b));
        } else {
            index.extend_from_slice(nb);
        }
        index.push(0); // file_type
        index.push(if *compress { 1 } else { 0 });
        index.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        index.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        index.extend_from_slice(&(offset as u32).to_le_bytes());
        if version >= 200 {
            index.extend_from_slice(&0u32.to_le_bytes());
        }
        payloads.extend_from_slice(&stored);
        offset += stored.len();
    }

    let mut hdr = Vec::with_capacity(32);
    hdr.extend_from_slice(b"YPF\0");
    hdr.extend_from_slice(&version.to_le_bytes());
    hdr.extend_from_slice(&(files.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(index.len() as u32).to_le_bytes());
    hdr.resize(32, 0);
    hdr.extend_from_slice(&index);
    hdr.extend_from_slice(&payloads);
    hdr
}

fn build_rpa3(files: &[(&str, &[u8])], key: u32) -> Vec<u8> {
    // Prefix 128 bytes so data offset > 0
    let mut body = vec![0u8; 128];
    let header_str = format!("RPA-3.0 {:016x} {:08x}\n", 0u64, key);
    body[..header_str.len()].copy_from_slice(header_str.as_bytes());

    let mut entries: Vec<(&str, u32, u32)> = Vec::new();
    for (name, data) in files {
        let off = body.len() as u32;
        body.extend_from_slice(data);
        entries.push((name, off ^ key, (data.len() as u32) ^ key));
    }

    // Build Pickle protocol 2 dict: { name: [(off_xor, len_xor, b"")] }
    let mut pkl = Vec::new();
    pkl.extend_from_slice(&[0x80, 0x02, b'}', b'(']);
    for (name, off_x, len_x) in entries {
        let nb = name.as_bytes();
        pkl.push(0x8C); // SHORT_BINUNICODE
        pkl.push(nb.len() as u8);
        pkl.extend_from_slice(nb);

        pkl.push(b']'); // EMPTY_LIST
        for v in [off_x, len_x] {
            if v <= i32::MAX as u32 {
                pkl.push(b'J');
                pkl.extend_from_slice(&v.to_le_bytes());
            } else {
                pkl.push(0x8A); // LONG1
                pkl.push(5);
                pkl.extend_from_slice(&v.to_le_bytes());
                pkl.push(0);
            }
        }
        pkl.extend_from_slice(&[b'C', 0]); // empty SHORT_BINBYTES prefix
        pkl.push(0x87); // TUPLE3
        pkl.push(b'a'); // APPEND
    }
    pkl.extend_from_slice(&[b'u', b'.']); // SETITEMS + STOP

    let comp_idx = zlib_compress(&pkl);
    let idx_offset = body.len();
    body.extend_from_slice(&comp_idx);

    let real_hdr = format!("RPA-3.0 {:016x} {:08x}\n", idx_offset, key);
    body[..real_hdr.len()].copy_from_slice(real_hdr.as_bytes());
    body
}

fn build_cst(lines: &[(u8, u8, &str)]) -> Vec<u8> {
    let mut str_table = Vec::new();
    let mut entries = Vec::new();
    for (kind, sub, text) in lines {
        let off = str_table.len() as u32;
        entries.push((off, *kind, *sub));
        str_table.push(*kind);
        str_table.push(*sub);
        str_table.extend_from_slice(&cp932(text));
        str_table.push(0);
    }

    let script_len = (str_table.len() + entries.len() * 4) as u32;
    let entry_count = entries.len() as u32;
    let mut raw = Vec::new();
    raw.extend_from_slice(&script_len.to_le_bytes());
    raw.extend_from_slice(&entry_count.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes()); // fn_table_offset = 0
    raw.extend_from_slice(&(entries.len() as u32 * 4).to_le_bytes()); // str_table_offset

    // 4 bytes per entry? In CatScene header, fn_table is u32 entries at +16; str_table starts at +16 + str_table_offset
    // catsystem2.rs reads table_start = 16 + str_table_offset, num_entries = (raw.len() - table_start) if ...
    // Let's write raw offsets matching catsystem2.rs:
    raw.clear();
    let str_table_offset = (entries.len() * 4) as u32;
    raw.extend_from_slice(&((16 + str_table_offset as usize + str_table.len()) as u32).to_le_bytes());
    raw.extend_from_slice(&entry_count.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&str_table_offset.to_le_bytes());
    for (off, _, _) in &entries {
        raw.extend_from_slice(&off.to_le_bytes());
    }
    raw.extend_from_slice(&str_table);

    let comp = zlib_compress(&raw);
    let mut out = Vec::new();
    out.extend_from_slice(b"CatScene");
    out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&comp);
    out
}

fn build_kif_int(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut table = Vec::new();
    let mut blobs = Vec::new();
    let mut offset = 8 + files.len() * 72;
    for (name, data) in files {
        let mut nb = [0u8; 64];
        let src = name.as_bytes();
        nb[..src.len().min(64)].copy_from_slice(&src[..src.len().min(64)]);
        table.extend_from_slice(&nb);
        table.extend_from_slice(&(offset as u32).to_le_bytes());
        table.extend_from_slice(&(data.len() as u32).to_le_bytes());
        blobs.extend_from_slice(data);
        offset += data.len();
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"KIF\0");
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&blobs);
    out
}

fn luca_inst(op: u8, flg: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let len = (4 + body.len()) as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.push(op);
    out.push(flg);
    out.extend_from_slice(body);
    if out.len() & 1 == 1 {
        out.push(0);
    }
    out
}

fn luca_len_str(text: &str) -> Vec<u8> {
    let utf16: Vec<u16> = text.encode_utf16().collect();
    let mut out = Vec::with_capacity(2 + utf16.len() * 2 + 2);
    out.extend_from_slice(&(utf16.len() as u16).to_le_bytes());
    for u in utf16 {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_luca_pak(entries: &[(&str, &[u8])], block_size: usize) -> Vec<u8> {
    let count = entries.len();
    let table_off = 0x28usize;
    let name_off = table_off + count * 8;
    let mut name_blob = Vec::new();
    for (name, _) in entries {
        name_blob.extend_from_slice(&cp932(name));
        name_blob.push(0);
    }
    let raw_data_off = name_off + name_blob.len();
    let pad_hdr = (block_size - (raw_data_off % block_size)) % block_size;
    let data_off = raw_data_off + pad_hdr;

    let mut cursor = data_off;
    let mut table = Vec::new();
    let mut payloads = Vec::new();
    for (_, blob) in entries {
        let off_sec = (cursor / block_size) as u32;
        table.extend_from_slice(&off_sec.to_le_bytes());
        table.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        payloads.extend_from_slice(blob);
        let pad = (block_size - (blob.len() % block_size)) % block_size;
        payloads.extend(std::iter::repeat_n(0u8, pad));
        cursor += blob.len() + pad;
    }

    let mut header = Vec::new();
    for val in [
        data_off as u32,
        count as u32,
        1u32,
        block_size as u32,
        0u32,
        0u32,
        0u32,
        0u32,
        0x600u32,
        name_off as u32,
    ] {
        header.extend_from_slice(&val.to_le_bytes());
    }

    let mut out = header;
    out.extend_from_slice(&table);
    out.extend_from_slice(&name_blob);
    out.extend(std::iter::repeat_n(0u8, pad_hdr));
    out.extend_from_slice(&payloads);
    out
}

#[test]
fn bgi_dsc_arc20_and_false_string_rejection() {
    // 1) DSC roundtrip + PackFile ARC v1 unpack
    let magic = b"BurikoCompiledScriptVer1.00\0";
    let hdr_extra = 4u32.to_le_bytes();
    let mut bc = Vec::new();
    bc.extend_from_slice(&3u32.to_le_bytes());
    bc.extend_from_slice(&12u32.to_le_bytes());
    bc.extend_from_slice(&0x140u32.to_le_bytes());
    let s_txt = [cp932("「光の翼！」"), vec![0u8]].concat();
    let mut script = Vec::new();
    script.extend_from_slice(magic);
    script.extend_from_slice(&hdr_extra);
    script.extend_from_slice(&bc);
    script.extend_from_slice(&s_txt);

    let dsc = compress_bgi_dsc_literal(&script, 0x12345678);
    assert_eq!(decompress_bgi_dsc(&dsc, None, None).unwrap(), script);

    let tmp = TempDir::new().unwrap();
    let arc_v1 = build_bgi_arc(b"PackFile    ", 16, 8, &[("aiy00010", &dsc)]);
    std::fs::write(tmp.path().join("data01000.arc"), arc_v1).unwrap();
    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "bgi");
    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.total_chars, 3); // 光の翼

    // 2) ARC20 (v2) with false push_int -> halfwidth katakana garbage rejection
    let real_str = [cp932("「本当の話！」"), vec![0u8]].concat();
    let mut bc2 = Vec::new();
    bc2.extend_from_slice(&0x03u32.to_le_bytes());
    bc2.extend_from_slice(&12u32.to_le_bytes());
    bc2.extend_from_slice(&0u32.to_le_bytes());
    bc2.extend_from_slice(&[0xB1, 0xC4, 0x00, 0x00]); // halfwidth ｱﾄ
    bc2.extend_from_slice(&0x03u32.to_le_bytes());
    bc2.extend_from_slice(&28u32.to_le_bytes());
    bc2.extend_from_slice(&0x140u32.to_le_bytes());
    let mut script2 = Vec::new();
    script2.extend_from_slice(magic);
    script2.extend_from_slice(&hdr_extra);
    script2.extend_from_slice(&bc2);
    script2.extend_from_slice(&real_str);

    let tmp2 = TempDir::new().unwrap();
    let arc_v2 = build_bgi_arc(b"BURIKO ARC20", 96, 24, &[("aiy00020", &script2)]);
    std::fs::write(tmp2.path().join("data01000.arc"), arc_v2).unwrap();
    let rep2 = count_path(tmp2.path(), &default_opts()).unwrap();
    assert_eq!(rep2.total_chars, 4); // 本当の話
}

#[test]
fn willplus_rio_arc_and_ws2_ror2() {
    // 0x15 speaker\0, 0x14 + 4 bytes + dialogue\0, then narration, ensuring speaker resets
    let mut plain = Vec::new();
    plain.push(0x15);
    plain.extend_from_slice(&cp932("莉子"));
    plain.extend_from_slice(&[0x00, 0x14, 0x01, 0x00, 0x00, 0x00]);
    plain.extend_from_slice(&cp932("%LC「おはよう！」%K%P"));
    plain.extend_from_slice(&[0x00, 0x14, 0x01, 0x00, 0x00, 0x00]);
    plain.extend_from_slice(&cp932("静かな朝。%K%P"));
    plain.push(0x00);

    let enc_ws2 = rol2_bytes(&plain);
    assert_eq!(ror2_bytes(&enc_ws2), plain);

    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("AdvHD.exe"),
        b"MZ\x00\x00AdvHD\x00Rio.arc\x00",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("Rio.arc"),
        build_advhd_rio_arc(&[("01_main", &enc_ws2)]),
    )
    .unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "willplus");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "willplus");
    assert_eq!(rep.dialogue_chars, 4); // おはよう
    assert_eq!(rep.narration_chars, 4); // 静かな朝
    assert_eq!(rep.speaker_chars, 0);
    assert_eq!(rep.total_chars, 8);
}

#[test]
fn yuris_ypf_and_ystb_v479_key_inference() {
    let key = [0xD3, 0x6F, 0xAC, 0x96];
    let main_ybn = build_ystb_v479(
        &[
            (0, b"M\x12\x00\"es.CONFIG.INIT\""),
            (0, b"H\x03\x00@\x01\x00"),
            (3, &cp932("\"背景名\"")),
            (0, &cp932("【彗】「おはよう！」")),
            (0, &cp932("静かな放課後。")),
        ],
        key,
    );
    let extra_ybn = build_ystb_v479(&[(0, &cp932("システム定義です。"))], key);
    let ystl = build_ystl(&[
        (150, r"game\script\userscript\01_main.txt"),
        (34, r"game\script\userdefine\config.txt"),
    ]);

    let tmp = TempDir::new().unwrap();
    let ypf = build_ypf(
        &[
            ("ysbin/yst_list.ybn", &ystl, false),
            ("ysbin/yst00150.ybn", &main_ybn, true),
            ("ysbin/yst00034.ybn", &extra_ybn, false),
        ],
        479,
        true,
    );
    std::fs::write(tmp.path().join("ysbin.ypf"), ypf).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "yuris");

    let (_, _, parse_res) = parse_path(tmp.path(), &default_opts()).unwrap();
    let main_units: Vec<_> = parse_res.units.iter().filter(|u| !u.is_extra).collect();
    let extra_units: Vec<_> = parse_res.units.iter().filter(|u| u.is_extra).collect();

    assert_eq!(main_units.len(), 3);
    assert_eq!(main_units[0].kind, UnitKind::Speaker);
    assert_eq!(main_units[0].text, "彗");
    assert_eq!(main_units[0].source_file, "game/script/userscript/01_main.txt");
    assert_eq!(main_units[1].kind, UnitKind::Dialogue);
    assert_eq!(main_units[1].text, "「おはよう！」");
    assert_eq!(main_units[2].kind, UnitKind::Narration);
    assert_eq!(main_units[2].text, "静かな放課後。");

    assert_eq!(extra_units.len(), 1);
    assert_eq!(extra_units[0].source_file, "game/script/userdefine/config.txt");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.dialogue_chars, 4); // おはよう
    assert_eq!(rep.narration_chars, 6); // 静かな放課後
    assert_eq!(rep.total_chars, 10);
}

#[test]
fn renpy_rpa3_pickle_rpy_and_tl_skip() {
    let story = r#"
define a = Character("あかり")
label start:
    a "{rb}光{/rb}{rt}ひかり{/rt}が差す[var]{w}。"
    "静かな部屋。"
    menu:
        "部屋を出る":
            jump out
        "まだ待つ":
            jump stay
"#;
    let tl_dup = "label start:\n    \"翻訳テキスト重複\"\n";

    let rpa = build_rpa3(
        &[
            ("script.rpy", story.as_bytes()),
            ("tl/english/script.rpy", tl_dup.as_bytes()),
        ],
        0xDEAD_BEEF,
    );

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("renpy")).unwrap();
    std::fs::create_dir_all(tmp.path().join("game")).unwrap();
    std::fs::write(tmp.path().join("game/archive.rpa"), rpa).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "renpy");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "renpy");
    assert_eq!(rep.dialogue_chars, 4); // 光が差す
    assert_eq!(rep.narration_chars, 5); // 静かな部屋
    assert_eq!(rep.choice_chars, 9); // 部屋を出る (5) + まだ待つ (4)
    assert_eq!(rep.total_chars, 18);
}

#[test]
fn catsystem2_kif_and_cst_parser_and_blowfish_error() {
    let cst = build_cst(&[
        (0x01, 0x21, "美咲"),
        (0x01, 0x20, "「おかえり\\nなさい！」\\@"),
        (0x01, 0x30, "cg bg01.png"),
        (0x01, 0x20, "雨が止んだ。"),
        (0x01, 0x30, "select 声をかける"),
    ]);

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("cs2.exe"), b"MZ").unwrap();
    std::fs::write(tmp.path().join("scene.int"), build_kif_int(&[("001.cst", &cst)])).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "catsystem2");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "catsystem2");
    assert_eq!(rep.dialogue_chars, 7); // おかえりなさい
    assert_eq!(rep.narration_chars, 5); // 雨が止んだ
    assert_eq!(rep.choice_chars, 5); // 声をかける
    assert_eq!(rep.speaker_chars, 0);
    assert_eq!(rep.total_chars, 17);

    // Blowfish-encrypted KIF payload must error cleanly with Blowfish message
    let tmp_enc = TempDir::new().unwrap();
    std::fs::write(
        tmp_enc.path().join("scene.int"),
        build_kif_int(&[("001.cst", b"NOTCATSC_ENCRYPTED_PAYLOAD")]),
    )
    .unwrap();
    let err = count_path(tmp_enc.path(), &default_opts()).unwrap_err();
    assert!(matches!(err, VnccError::Extraction(_)));
    assert!(err.to_string().contains("Blowfish"));
}

#[test]
fn nscripter_xor_dat_and_speaker_reset() {
    let script = "\
*start\n\
mov %0, 1\n\
【アリス】「こんにちは！」\\\n\
静かな夜。\\\n\
select \"右へ\", *right, \"左へ\", *left\n\
";
    let enc: Vec<u8> = cp932(script).into_iter().map(|b| b ^ 0x84).collect();

    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("nscr.exe"), b"MZ\0NScripter").unwrap();
    std::fs::write(tmp.path().join("nscript.dat"), enc).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "nscripter");

    let rep = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep.engine_id, "nscripter");
    assert_eq!(rep.dialogue_chars, 5); // こんにちは
    assert_eq!(rep.narration_chars, 4); // 静かな夜
    assert_eq!(rep.choice_chars, 4); // 右へ + 左へ
    assert_eq!(rep.total_chars, 13);
}

#[test]
fn lucasystem_script_pak_and_with_speakers() {
    let mut story = Vec::new();
    let mut b1 = vec![0x3F, 0x00, 0x02, 0x00, 0x87, 0x0F];
    b1.extend_from_slice(&luca_len_str("@秋五@「$[嬌声$/きょうせい$]が響く」"));
    story.extend_from_slice(&luca_inst(0x24, 3, &b1));

    let mut b2 = vec![0x40, 0x00, 0x03, 0x00, 0x00, 0x00];
    b2.extend_from_slice(&luca_len_str("手紙$I2{MAX-41}"));
    story.extend_from_slice(&luca_inst(0x24, 3, &b2));

    let mut b3 = vec![0x41, 0x00, 0x04, 0x00, 0x88, 0x02];
    b3.extend_from_slice(&luca_len_str("@凛@$S(72)「そ・れ」"));
    story.extend_from_slice(&luca_inst(0x24, 3, &b3));

    let mut b4 = b"\xfe\x00am\x00\x00\x00\x00\x00\x40".to_vec();
    b4.extend_from_slice(&luca_len_str("引き受ける$d断る"));
    story.extend_from_slice(&luca_inst(0x28, 1, &b4));

    let mut b5 = vec![0x88, 0x00, 0x00, 0x00, 0x00, 0xEE, 0x26];
    b5.extend_from_slice(&luca_len_str("海の音。"));
    b5.push(0x19);
    story.extend_from_slice(&luca_inst(0x2B, 3, &b5));

    let mut sys_body = vec![0u8; 6];
    sys_body.extend_from_slice(&luca_len_str("プロローグをスキップしますか"));
    let sys_var = luca_inst(0x24, 1, &sys_body);

    let pak = build_luca_pak(&[("0206-01-00", &story), ("_varstr", &sys_var)], 4);

    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("Cartagra.exe"),
        b"MZ\0\0LucaSystem\0PROTOTYPE\0",
    )
    .unwrap();
    std::fs::create_dir_all(tmp.path().join("files")).unwrap();
    std::fs::write(tmp.path().join("files/SCRIPT.PAK"), pak).unwrap();

    let det = detect_engines(tmp.path()).unwrap();
    assert_eq!(det[0].engine_id, "lucasystem");

    let rep_def = count_path(tmp.path(), &default_opts()).unwrap();
    assert_eq!(rep_def.dialogue_chars, 7); // 嬌声が響く (5) + それ (2)
    assert_eq!(rep_def.narration_chars, 5); // 手紙 (2) + 海の音 (3)
    assert_eq!(rep_def.choice_chars, 7); // 引き受ける (5) + 断る (2)
    assert_eq!(rep_def.speaker_chars, 0);
    assert_eq!(rep_def.total_chars, 19);

    let spk_opts = CountOptions {
        profile: CountProfile::WithSpeakers,
        ..default_opts()
    };
    let rep_spk = count_path(tmp.path(), &spk_opts).unwrap();
    assert_eq!(rep_spk.speaker_chars, 3); // 秋五 (2) + 凛 (1)
    assert_eq!(rep_spk.total_chars, 22);
}

#[test]
fn qlie_parsed_scripts_and_filepackver_error() {
    let script = "\
^bg,bg01.png\n\
【湊】「[rb,漢,かん]字を読む！」[wait]\n\
空が曇る。\n\
^select(\"進む\", label1, \"戻る\", label2)\n\
^sel, \"確認\"\n\
";
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("scenario")).unwrap();
    std::fs::write(tmp.path().join("scenario/01.s"), cp932(script)).unwrap();

    let mut from_ext = default_opts();
    from_ext.engine_id = Some("qlie".to_string());
    from_ext.from_extracted = true;

    let rep = count_path(tmp.path(), &from_ext).unwrap();
    assert_eq!(rep.engine_id, "qlie");
    assert_eq!(rep.dialogue_chars, 5); // 漢字を読む
    assert_eq!(rep.narration_chars, 4); // 空が曇る
    assert_eq!(rep.choice_chars, 6); // 進む (2) + 戻る (2) + 確認 (2)
    assert_eq!(rep.total_chars, 15);

    // FilePackVer encrypted .pack without GARbro reports actionable Extraction error
    let tmp_pack = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp_pack.path().join("GameData")).unwrap();
    let mut pack = vec![0u8; 64];
    pack.extend_from_slice(b"FilePackVer3.0\0\0");
    std::fs::write(tmp_pack.path().join("GameData/data.pack"), pack).unwrap();

    let det = detect_engines(tmp_pack.path()).unwrap();
    assert_eq!(det[0].engine_id, "qlie");

    let err = count_path(tmp_pack.path(), &default_opts()).unwrap_err();
    assert!(matches!(err, VnccError::Extraction(_)));
}

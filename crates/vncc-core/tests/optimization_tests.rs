use flate2::write::ZlibEncoder;
use flate2::Compression;
use sha1::{Digest, Sha1};
use std::io::Write;
use tempfile::TempDir;

use vncc_core::{count_path, CountOptions, CountProfile};

fn assert_in_memory_matches_extracted(game_dir: &std::path::Path, engine_id: &str) {
    let mem_report = count_path(
        game_dir,
        &CountOptions {
            engine_id: Some(engine_id.to_string()),
            profile: CountProfile::WithSpeakers,
            include_extra: true,
            ..Default::default()
        },
    )
    .expect("in-memory count");

    let ext_tmp = TempDir::new().unwrap();
    let disk_report = count_path(
        game_dir,
        &CountOptions {
            engine_id: Some(engine_id.to_string()),
            profile: CountProfile::WithSpeakers,
            include_extra: true,
            keep_extracted: Some(ext_tmp.path().to_path_buf()),
            ..Default::default()
        },
    )
    .expect("extracted count");

    assert_eq!(mem_report.total_chars, disk_report.total_chars, "{engine_id} total_chars");
    assert_eq!(mem_report.main_chars, disk_report.main_chars, "{engine_id} main_chars");
    assert_eq!(mem_report.extra_chars, disk_report.extra_chars, "{engine_id} extra_chars");
    assert_eq!(mem_report.dialogue_chars, disk_report.dialogue_chars, "{engine_id} dialogue");
    assert_eq!(mem_report.narration_chars, disk_report.narration_chars, "{engine_id} narration");
    assert_eq!(mem_report.choice_chars, disk_report.choice_chars, "{engine_id} choice");
    assert_eq!(mem_report.speaker_chars, disk_report.speaker_chars, "{engine_id} speaker");
    assert_eq!(mem_report.unique_kanji, disk_report.unique_kanji, "{engine_id} kanji");
    assert_eq!(mem_report.line_count, disk_report.line_count, "{engine_id} lines");
    assert_eq!(mem_report.file_counts.len(), disk_report.file_counts.len(), "{engine_id} files");
}

#[test]
fn in_memory_matches_extracted_for_artemis_and_kag_and_luca() {
    // 1. Artemis PF8 archive + patch overlay
    {
        let dir = TempDir::new().unwrap();
        let build_pf8 = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let count = entries.len() as u32;
            let idx_len: usize = 4 + entries.iter().map(|(n, _)| 4 + n.len() + 12).sum::<usize>();
            let mut off = (7 + idx_len) as u32;
            let mut idx = Vec::new();
            idx.extend_from_slice(&count.to_le_bytes());
            for (n, p) in entries {
                idx.extend_from_slice(&(n.len() as u32).to_le_bytes());
                idx.extend_from_slice(n.as_bytes());
                idx.extend_from_slice(&0u32.to_le_bytes());
                idx.extend_from_slice(&off.to_le_bytes());
                idx.extend_from_slice(&(p.len() as u32).to_le_bytes());
                off += p.len() as u32;
            }
            let key = Sha1::digest(&idx);
            let mut out = Vec::new();
            out.extend_from_slice(b"pf8");
            out.extend_from_slice(&(idx.len() as u32).to_le_bytes());
            out.extend_from_slice(&idx);
            for (_, p) in entries {
                let mut enc = p.to_vec();
                for (i, b) in enc.iter_mut().enumerate() {
                    *b ^= key[i % 20];
                }
                out.extend_from_slice(&enc);
            }
            out
        };
        let s1 = "ast = { text = { { name = { name = \"さくら\" }, ja = { { \"「おはよう」\" } } } } }\n";
        let s2 = "ast = { text = { { name = { name = \"さくら\" }, ja = { { \"「こんばんは！」\" } } } } }\n";
        std::fs::write(dir.path().join("root.pfs"), build_pf8(&[("script/a.ast", s1.as_bytes())])).unwrap();
        std::fs::write(dir.path().join("root.pfs.000"), build_pf8(&[("script/a.ast", s2.as_bytes())])).unwrap();
        assert_in_memory_matches_extracted(dir.path(), "artemis");
    }

    // 2. Kirikiri KAG XP3 (parallel zlib-rs) + patch override
    {
        let dir = TempDir::new().unwrap();
        let build_xp3 = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut body = vec![0u8; 19];
            body[..11].copy_from_slice(b"XP3\r\n \n\x1a\x8b\x67\x01");
            let mut idx_raw = Vec::new();
            for (name, raw) in entries {
                let start = body.len() as u64;
                let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(raw).unwrap();
                let comp = enc.finish().unwrap();
                body.extend_from_slice(&comp);

                let name_u16: Vec<u16> = name.encode_utf16().collect();
                let mut info = Vec::new();
                info.extend_from_slice(&0u32.to_le_bytes());
                info.extend_from_slice(&(raw.len() as u64).to_le_bytes());
                info.extend_from_slice(&(comp.len() as u64).to_le_bytes());
                info.extend_from_slice(&(name_u16.len() as u16).to_le_bytes());
                for u in name_u16 {
                    info.extend_from_slice(&u.to_le_bytes());
                }
                let mut segm = Vec::new();
                segm.extend_from_slice(&1u32.to_le_bytes());
                segm.extend_from_slice(&start.to_le_bytes());
                segm.extend_from_slice(&(raw.len() as u64).to_le_bytes());
                segm.extend_from_slice(&(comp.len() as u64).to_le_bytes());

                let mut file_chunk = Vec::new();
                file_chunk.extend_from_slice(b"info");
                file_chunk.extend_from_slice(&(info.len() as u64).to_le_bytes());
                file_chunk.extend_from_slice(&info);
                file_chunk.extend_from_slice(b"segm");
                file_chunk.extend_from_slice(&(segm.len() as u64).to_le_bytes());
                file_chunk.extend_from_slice(&segm);

                idx_raw.extend_from_slice(b"File");
                idx_raw.extend_from_slice(&(file_chunk.len() as u64).to_le_bytes());
                idx_raw.extend_from_slice(&file_chunk);
            }
            let idx_ofs = body.len() as u64;
            body[11..19].copy_from_slice(&idx_ofs.to_le_bytes());
            body.push(0x00);
            body.extend_from_slice(&(idx_raw.len() as u64).to_le_bytes());
            body.extend_from_slice(&idx_raw);
            body
        };
        let ks1 = "[nm name=\"葵\"]「最初の台詞です。」[p]\n";
        let ks2 = "[nm name=\"葵\"]「パッチ後の台詞だよ。」[p]\n";
        let ks3 = "*omake\nおまけテキスト。[p]\n";
        std::fs::write(
            dir.path().join("data.xp3"),
            build_xp3(&[
                ("scenario/s01.ks", ks1.as_bytes()),
                ("extra/omake.ks", ks3.as_bytes()),
            ]),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("patch.xp3"),
            build_xp3(&[("patch/s01.ks", ks2.as_bytes())]),
        )
        .unwrap();
        assert_in_memory_matches_extracted(dir.path(), "kirikiri_kag");
    }

    // 3. LucaSystem SCRIPT.PAK
    {
        let dir = TempDir::new().unwrap();
        let make_lsc = |msg: &str| -> Vec<u8> {
            let u16s: Vec<u16> = msg.encode_utf16().collect();
            let mut body = vec![0u8; 6];
            body.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
            for u in u16s {
                body.extend_from_slice(&u.to_le_bytes());
            }
            body.extend_from_slice(&[0u8, 0u8]);
            let total_len = (4 + body.len()) as u16;
            let mut inst = Vec::new();
            inst.extend_from_slice(&total_len.to_le_bytes());
            inst.push(0x24);
            inst.push(0);
            inst.extend_from_slice(&body);
            if inst.len() % 2 == 1 {
                inst.push(0);
            }
            inst
        };
        let s1 = make_lsc("【澪】「こんにちは」");
        let name_b = b"scene01\0";
        let hdr_sz = 0x28 + 8;
        let data_off = hdr_sz + name_b.len();
        let data_off_aligned = ((data_off + 3) / 4) * 4;
        let mut pak = vec![0u8; data_off_aligned];
        pak[0..4].copy_from_slice(&(data_off_aligned as u32).to_le_bytes());
        pak[4..8].copy_from_slice(&1u32.to_le_bytes());
        pak[12..16].copy_from_slice(&4u32.to_le_bytes());
        pak[0x20..0x24].copy_from_slice(&0x200u32.to_le_bytes());
        pak[0x24..0x28].copy_from_slice(&(hdr_sz as u32).to_le_bytes());
        let sec = (data_off_aligned / 4) as u32;
        pak[0x28..0x2C].copy_from_slice(&sec.to_le_bytes());
        pak[0x2C..0x30].copy_from_slice(&(s1.len() as u32).to_le_bytes());
        pak[hdr_sz..hdr_sz + name_b.len()].copy_from_slice(name_b);
        pak.extend_from_slice(&s1);
        std::fs::write(dir.path().join("SCRIPT.PAK"), pak).unwrap();
        assert_in_memory_matches_extracted(dir.path(), "lucasystem");
    }
}

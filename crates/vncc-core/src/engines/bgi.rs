use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932, decode_cp932_strict};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const ARC_V1_MAGIC: &[u8; 12] = b"PackFile    ";
const ARC_V2_MAGIC: &[u8; 12] = b"BURIKO ARC20";
const DSC_MAGIC: &[u8; 16] = b"DSC FORMAT 1.00\0";
const SCRIPT_MAGIC: &[u8; 27] = b"BurikoCompiledScriptVer1.00";
const SKIP_EXTS: &[&str] = &[
    ".ogg", ".wav", ".png", ".jpg", ".jpeg", ".bmp", ".webp", ".ttf", ".otf",
];
const NON_SCRIPT_MAGICS: &[&[u8]] = &[
    b"CompressedBG",
    b"BM",
    b"\x89PNG",
    b"OggS",
    b"RIFF",
    b"\xff\xd8\xff",
];

const OP_PUSH_STR: u32 = 0x0000_0003;
const OP_MSG_SHOW: u32 = 0x0000_0140;
const OP_CHOICE: u32 = 0x0000_0142;

fn is_bgi_non_speaker_char(ch: char) -> bool {
    matches!(
        ch,
        '、' | '。'
            | '！'
            | '…'
            | '「'
            | '」'
            | '『'
            | '』'
            | '（'
            | '）'
            | '_'
            | '/'
            | '\\'
            | '='
            | '\n'
            | '\r'
            | '\t'
    )
}

fn is_plausible_bgi_speaker(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 16 {
        return false;
    }
    if s.chars().any(is_bgi_non_speaker_char) {
        return false;
    }
    if (s.contains('？') || s.contains('?')) && !s.chars().all(|c| c == '？' || c == '?') {
        return false;
    }
    true
}

#[inline]
pub fn bgi_update_key(key: u32) -> (u32, u32) {
    let v0 = 20021u32.wrapping_mul(key & 0xFFFF);
    let v1 = 20021u32
        .wrapping_mul((key >> 16) & 0xFFFF)
        .wrapping_add(346u32.wrapping_mul(key & 0xFFFF))
        .wrapping_add(v0 >> 16);
    let new_key = (((v1 & 0xFFFF) << 16) | (v0 & 0xFFFF)).wrapping_add(1);
    ((new_key >> 16) & 0x7FFF, new_key)
}

pub fn decompress_bgi_dsc(
    data: &[u8],
    max_out: Option<usize>,
    require_prefix: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if data.len() < 544 || &data[..16] != DSC_MAGIC {
        return Err(VnccError::Extraction("Invalid BGI DSC header".to_string()));
    }
    let mut key = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let uncomp_size = u32::from_le_bytes([data[20], data[21], data[22], data[23]]) as usize;
    let dec_count = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;

    if uncomp_size == 0 {
        return Ok(Vec::new());
    }
    if uncomp_size > 64 * 1024 * 1024 {
        return Err(VnccError::Extraction(
            "BGI DSC uncompressed size out of bounds".to_string(),
        ));
    }
    let target_limit = max_out.map_or(uncomp_size, |m| uncomp_size.min(m));

    let mut syms_by_len: Vec<(u8, u16)> = Vec::new();
    for sym in 0..512u16 {
        let (val, next_key) = bgi_update_key(key);
        key = next_key;
        let bit_len = data[32 + sym as usize].wrapping_sub((val & 0xFF) as u8);
        if bit_len > 0 {
            syms_by_len.push((bit_len, sym));
        }
    }
    if syms_by_len.is_empty() {
        return Err(VnccError::Extraction(
            "Empty BGI DSC Huffman table".to_string(),
        ));
    }
    syms_by_len.sort();
    let max_len = syms_by_len.last().unwrap().0;
    if max_len > 32 {
        return Err(VnccError::Extraction(
            "Corrupt BGI DSC Huffman bit length".to_string(),
        ));
    }

    let mut left: Vec<i32> = vec![-1];
    let mut right: Vec<i32> = vec![-1];
    let mut leaf: Vec<i32> = vec![-1];
    let mut level: Vec<usize> = vec![0];
    let mut by_depth: HashMap<u8, Vec<u16>> = HashMap::new();
    for (bl, sym) in syms_by_len {
        by_depth.entry(bl).or_default().push(sym);
    }

    for depth in 1..=max_len {
        let mut slots: Vec<(usize, u8)> = Vec::with_capacity(level.len() * 2);
        for &node_idx in &level {
            slots.push((node_idx, 0));
            slots.push((node_idx, 1));
        }
        let leaves = by_depth.get(&depth).map(|v| v.as_slice()).unwrap_or(&[]);
        if leaves.len() > slots.len() {
            return Err(VnccError::Extraction(
                "Corrupt BGI DSC canonical Huffman tree".to_string(),
            ));
        }
        for (idx, &sym) in leaves.iter().enumerate() {
            let (parent_idx, branch) = slots[idx];
            let child_idx = left.len();
            left.push(-1);
            right.push(-1);
            leaf.push(sym as i32);
            if branch == 0 {
                left[parent_idx] = child_idx as i32;
            } else {
                right[parent_idx] = child_idx as i32;
            }
        }
        let mut next_level = Vec::new();
        for &(parent_idx, branch) in &slots[leaves.len()..] {
            let child_idx = left.len();
            left.push(-1);
            right.push(-1);
            leaf.push(-1);
            if branch == 0 {
                left[parent_idx] = child_idx as i32;
            } else {
                right[parent_idx] = child_idx as i32;
            }
            next_level.push(child_idx);
        }
        level = next_level;
        if level.is_empty() {
            break;
        }
    }

    let mut fast_val = [-1i32; 256];
    let mut fast_len = [0u8; 256];
    for idx in 0..256usize {
        let mut node: i32 = 0;
        let mut completed_loop = true;
        for step in 1..=8u8 {
            let bit = (idx >> (8 - step)) & 1;
            let nxt = if bit != 0 {
                right[node as usize]
            } else {
                left[node as usize]
            };
            if nxt < 0 {
                node = -1;
                completed_loop = false;
                break;
            }
            node = nxt;
            let sym = leaf[node as usize];
            if sym >= 0 {
                fast_val[idx] = sym;
                fast_len[idx] = step;
                completed_loop = false;
                break;
            }
        }
        if completed_loop && node >= 0 {
            fast_val[idx] = -node - 2;
            fast_len[idx] = 8;
        }
    }

    let mut src_pos = 544usize;
    let src_len = data.len();
    let mut bit_buf = 0u64;
    let mut bit_cnt = 0u32;

    let mut out = Vec::with_capacity(target_limit.min(1024 * 1024));
    let mut req_prefix = require_prefix;

    for _ in 0..dec_count {
        while bit_cnt < 8 {
            let b = if src_pos < src_len { data[src_pos] } else { 0 };
            src_pos += 1;
            bit_buf = (bit_buf << 8) | (b as u64);
            bit_cnt += 8;
        }

        let top8 = ((bit_buf >> (bit_cnt - 8)) & 0xFF) as usize;
        let fval = fast_val[top8];
        let sym: i32;
        if fval >= 0 {
            bit_cnt -= fast_len[top8] as u32;
            bit_buf &= (1u64 << bit_cnt) - 1;
            sym = fval;
        } else if fval == -1 {
            return Err(VnccError::Extraction(
                "Corrupt BGI DSC bitstream".to_string(),
            ));
        } else {
            let mut node = -fval - 2;
            bit_cnt -= 8;
            bit_buf &= (1u64 << bit_cnt) - 1;
            loop {
                if bit_cnt == 0 {
                    let b = if src_pos < src_len { data[src_pos] } else { 0 };
                    src_pos += 1;
                    bit_buf = b as u64;
                    bit_cnt = 8;
                }
                bit_cnt -= 1;
                let bit = (bit_buf >> bit_cnt) & 1;
                bit_buf &= (1u64 << bit_cnt) - 1;
                node = if bit != 0 {
                    right[node as usize]
                } else {
                    left[node as usize]
                };
                if node < 0 {
                    return Err(VnccError::Extraction(
                        "Corrupt BGI DSC bitstream".to_string(),
                    ));
                }
                let s = leaf[node as usize];
                if s >= 0 {
                    sym = s;
                    break;
                }
            }
        }

        if sym < 256 {
            out.push(sym as u8);
        } else {
            let length = ((sym & 0xFF) + 2) as usize;
            while bit_cnt < 12 {
                let b = if src_pos < src_len { data[src_pos] } else { 0 };
                src_pos += 1;
                bit_buf = (bit_buf << 8) | (b as u64);
                bit_cnt += 8;
            }
            bit_cnt -= 12;
            let dist = (((bit_buf >> bit_cnt) & 0xFFF) + 2) as usize;
            bit_buf &= (1u64 << bit_cnt) - 1;
            if dist <= out.len() {
                if dist >= length {
                    let start = out.len() - dist;
                    out.extend_from_within(start..start + length);
                } else {
                    for _ in 0..length {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                }
            } else {
                for _ in 0..length {
                    let b = if dist <= out.len() {
                        out[out.len() - dist]
                    } else {
                        0
                    };
                    out.push(b);
                }
            }
        }

        if let Some(rp) = req_prefix {
            if out.len() >= rp.len() {
                if &out[..rp.len()] != rp {
                    return Ok(Vec::new());
                }
                req_prefix = None;
            }
        }

        if out.len() >= target_limit {
            break;
        }
    }

    if out.len() > target_limit {
        out.truncate(target_limit);
    }
    Ok(out)
}

fn looks_like_headerless_bgi_script(payload: &[u8]) -> bool {
    if payload.len() < 16 || NON_SCRIPT_MAGICS.iter().any(|m| payload.starts_with(m)) {
        return false;
    }
    let mut has_push = false;
    let mut has_msg = false;
    let limit = (payload.len().saturating_sub(3)).min(65536);
    let mut pos = 0usize;
    while pos < limit {
        let op = u32::from_le_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        if op == OP_PUSH_STR && pos + 8 <= payload.len() {
            let off = u32::from_le_bytes([
                payload[pos + 4],
                payload[pos + 5],
                payload[pos + 6],
                payload[pos + 7],
            ]) as usize;
            if pos + 8 <= off && off < payload.len() {
                has_push = true;
            }
            pos += 8;
            continue;
        }
        if op == OP_MSG_SHOW || op == OP_CHOICE {
            has_msg = true;
        }
        pos += 4;
    }
    has_push && has_msg
}

fn has_hiragana_kanji_block(s: &str) -> bool {
    s.chars().any(|c| ('\u{3040}'..='\u{9FFF}').contains(&c))
}

fn is_valid_bgi_string(data: &[u8], target: usize, code_start: usize) -> bool {
    if target <= code_start || target >= data.len() {
        return false;
    }
    if data[target - 1] != 0 {
        return false;
    }
    let Some(nul_rel) = data[target..].iter().position(|&b| b == 0) else {
        return false;
    };
    if nul_rel == 0 || nul_rel > 4096 {
        return false;
    }
    let raw = &data[target..target + nul_rel];
    let Some(s) = decode_cp932_strict(raw) else {
        return false;
    };
    for ch in s.chars() {
        if (ch as u32) < 32 && !matches!(ch, '\t' | '\r' | '\n') {
            return false;
        }
    }
    if has_japanese(&s) && !has_hiragana_kanji_block(&s) {
        return false;
    }
    true
}

fn read_c_string(buf: &[u8], offset: usize) -> String {
    if offset >= buf.len() {
        return String::new();
    }
    let end = buf[offset..]
        .iter()
        .position(|&b| b == 0)
        .map_or(buf.len(), |p| offset + p);
    decode_cp932(&buf[offset..end])
}

fn decode_dsc_batch(dsc_jobs: &[(Vec<u8>, String)]) -> Vec<(String, Vec<u8>)> {
    if dsc_jobs.is_empty() {
        return Vec::new();
    }
    let total_bytes: usize = dsc_jobs.iter().map(|(raw, _)| raw.len()).sum();
    let decode_one = |(raw, rel): &(Vec<u8>, String)| -> Option<(String, Vec<u8>)> {
        let payload = decompress_bgi_dsc(raw, None, Some(SCRIPT_MAGIC)).ok()?;
        if payload.starts_with(SCRIPT_MAGIC) {
            Some((rel.clone(), payload))
        } else {
            None
        }
    };

    let results: Vec<Option<(String, Vec<u8>)>> =
        if dsc_jobs.len() >= 8 && total_bytes >= 256 * 1024 {
            dsc_jobs.par_iter().map(decode_one).collect()
        } else {
            dsc_jobs.iter().map(decode_one).collect()
        };
    results.into_iter().flatten().collect()
}

fn read_bgi_arc_entries_in_memory(arc_path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let arc_name = arc_path.file_name().unwrap_or_default().to_string_lossy();
    let file_size = arc_path.metadata()?.len() as usize;
    if file_size < 16 {
        return Err(VnccError::Extraction(format!(
            "Truncated BGI archive: {arc_name}"
        )));
    }

    let mut fh = File::open(arc_path)?;
    let mut hdr = [0u8; 16];
    fh.read_exact(&mut hdr)?;
    let magic = &hdr[..12];
    let (entry_size, name_len) = if magic == ARC_V1_MAGIC {
        (32usize, 16usize)
    } else if magic == ARC_V2_MAGIC {
        (128usize, 96usize)
    } else {
        return Err(VnccError::Extraction(format!(
            "Unsupported BGI archive header {:?} in {arc_name}; unpack manually with GARbro and pass --from-extracted.",
            String::from_utf8_lossy(magic)
        )));
    };

    let count = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let table_end = 16usize
        .checked_add(count.saturating_mul(entry_size))
        .ok_or_else(|| VnccError::Extraction(format!("Corrupt BGI entry table in {arc_name}")))?;
    if count > 200_000 || table_end > file_size {
        return Err(VnccError::Extraction(format!(
            "Corrupt BGI entry table in {arc_name}"
        )));
    }

    let mut table_bytes = vec![0u8; count * entry_size];
    fh.read_exact(&mut table_bytes)?;

    let mut out = Vec::new();
    let mut dsc_jobs: Vec<(Vec<u8>, String)> = Vec::new();
    let mut dsc_bytes = 0usize;

    for i in 0..count {
        let pos = i * entry_size;
        let name_slice = &table_bytes[pos..pos + name_len];
        let name_end = name_slice.iter().position(|&b| b == 0).unwrap_or(name_len);
        let name = decode_bytes(&name_slice[..name_end])
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        let low_name = name.to_ascii_lowercase();
        if name.is_empty() || SKIP_EXTS.iter().any(|ext| low_name.ends_with(ext)) {
            continue;
        }
        let rel_offset = u32::from_le_bytes([
            table_bytes[pos + name_len],
            table_bytes[pos + name_len + 1],
            table_bytes[pos + name_len + 2],
            table_bytes[pos + name_len + 3],
        ]) as usize;
        let size = u32::from_le_bytes([
            table_bytes[pos + name_len + 4],
            table_bytes[pos + name_len + 5],
            table_bytes[pos + name_len + 6],
            table_bytes[pos + name_len + 7],
        ]) as usize;
        let abs_offset = table_end + rel_offset;
        if size < 32 || abs_offset + size > file_size {
            continue;
        }

        fh.seek(SeekFrom::Start(abs_offset as u64))?;
        let head_len = size.min(32);
        let mut head = vec![0u8; head_len];
        fh.read_exact(&mut head)?;

        if NON_SCRIPT_MAGICS.iter().any(|m| head.starts_with(m)) {
            continue;
        }
        if head.starts_with(b"bw\0") || (head.len() >= 8 && &head[4..8] == b"bw  ") {
            continue;
        }

        let safe_parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }
        let rel_path = safe_parts.join("/");

        let payload = if head.starts_with(SCRIPT_MAGIC) {
            let mut full = Vec::with_capacity(size);
            full.extend_from_slice(&head);
            full.resize(size, 0);
            fh.read_exact(&mut full[head_len..])?;
            full
        } else if head.starts_with(DSC_MAGIC) {
            if size > 4 * 1024 * 1024 {
                continue;
            }
            let mut raw_dsc = Vec::with_capacity(size);
            raw_dsc.extend_from_slice(&head);
            raw_dsc.resize(size, 0);
            fh.read_exact(&mut raw_dsc[head_len..])?;
            dsc_bytes += raw_dsc.len();
            dsc_jobs.push((raw_dsc, rel_path));
            if dsc_bytes >= 64 * 1024 * 1024 {
                out.extend(decode_dsc_batch(&dsc_jobs));
                dsc_jobs.clear();
                dsc_bytes = 0;
            }
            continue;
        } else {
            if size > 4 * 1024 * 1024 {
                continue;
            }
            let mut full = Vec::with_capacity(size);
            full.extend_from_slice(&head);
            full.resize(size, 0);
            fh.read_exact(&mut full[head_len..])?;
            if !looks_like_headerless_bgi_script(&full) {
                continue;
            }
            full
        };

        out.push((rel_path, payload));
    }

    out.extend(decode_dsc_batch(&dsc_jobs));
    Ok(out)
}

fn unpack_bgi_arc(arc_path: &Path, dest_dir: &Path) -> Result<usize> {
    let entries = read_bgi_arc_entries_in_memory(arc_path)?;
    let count = entries.len();
    for (rel_path, payload) in entries {
        let mut out_path = dest_dir.to_path_buf();
        for p in rel_path.split('/') {
            out_path.push(p);
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, payload)?;
    }
    Ok(count)
}

fn parse_bgi_script(raw_data: &[u8], rel: &str) -> (Vec<ScriptUnit>, Vec<SkippedUnit>, Vec<String>) {
    let mut units = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    let owned_data;
    let data: &[u8] = if raw_data.starts_with(DSC_MAGIC) {
        match decompress_bgi_dsc(raw_data, None, None) {
            Ok(d) => {
                owned_data = d;
                &owned_data
            }
            Err(e) => {
                warnings.push(format!("{rel}: {e}"));
                return (units, skipped, warnings);
            }
        }
    } else {
        raw_data
    };

    let code_start = if data.starts_with(SCRIPT_MAGIC) {
        if data.len() < 32 {
            return (units, skipped, warnings);
        }
        let header_extra = u32::from_le_bytes([data[28], data[29], data[30], data[31]]) as usize;
        if header_extra >= 4 && 28 + header_extra < data.len() {
            28 + header_extra
        } else {
            32
        }
    } else if looks_like_headerless_bgi_script(data) {
        0
    } else {
        return (units, skipped, warnings);
    };

    let extra = is_extra_script(rel);
    let word_count = (data.len() - code_start) / 4;
    let mut words = Vec::with_capacity(word_count);
    for wi in 0..word_count {
        let off = code_start + wi * 4;
        words.push(u32::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
        ]));
    }

    let mut string_pool_start = data.len();
    let mut wi = 0usize;
    while code_start + (wi + 1) * 4 <= string_pool_start && wi < word_count {
        if words[wi] == OP_PUSH_STR && wi + 1 < word_count {
            let target = code_start + words[wi + 1] as usize;
            let pos = code_start + wi * 4;
            if pos + 8 <= target
                && target < string_pool_start
                && is_valid_bgi_string(data, target, code_start)
            {
                string_pool_start = target;
            }
            wi += 2;
            continue;
        }
        wi += 1;
    }

    let mut pushed_strings: Vec<String> = Vec::new();
    let mut found_display_op = false;
    let limit_wi = word_count.min(string_pool_start.saturating_sub(code_start) / 4);
    wi = 0;

    while wi < limit_wi {
        let op = words[wi];
        if op == OP_PUSH_STR && wi + 1 < limit_wi {
            let target = code_start + words[wi + 1] as usize;
            if is_valid_bgi_string(data, target, code_start) {
                pushed_strings.push(read_c_string(data, target));
            }
            wi += 2;
            continue;
        }

        if op == OP_MSG_SHOW {
            found_display_op = true;
            let jp_strs: Vec<&String> = pushed_strings
                .iter()
                .filter(|s| !s.is_empty() && has_japanese(s))
                .collect();
            if jp_strs.len() >= 2 {
                let cand_spk = jp_strs[jp_strs.len() - 2].trim().to_string();
                let txt = jp_strs[jp_strs.len() - 1].trim().to_string();
                if is_plausible_bgi_speaker(&cand_spk)
                    && classify_text_kind(&txt, None, false) == UnitKind::Dialogue
                {
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Speaker, cand_spk.clone())
                            .with_speaker(Some(cand_spk.clone()))
                            .with_extra(extra),
                    );
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Dialogue, txt)
                            .with_speaker(Some(cand_spk))
                            .with_extra(extra),
                    );
                } else {
                    let kind = classify_text_kind(&txt, None, false);
                    units.push(ScriptUnit::ja(rel, kind, txt).with_extra(extra));
                }
            } else if jp_strs.len() == 1 {
                let txt = jp_strs[0].trim().to_string();
                let kind = classify_text_kind(&txt, None, false);
                units.push(ScriptUnit::ja(rel, kind, txt).with_extra(extra));
            }
            pushed_strings.clear();
        } else if op == OP_CHOICE {
            found_display_op = true;
            for s in &pushed_strings {
                if !s.is_empty() && has_japanese(s) {
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Choice, s.trim().to_string())
                            .with_extra(extra),
                    );
                }
            }
            pushed_strings.clear();
        } else if pushed_strings.len() > 8 {
            let cut = pushed_strings.len() - 4;
            for old in pushed_strings.drain(..cut) {
                if !old.is_empty() && has_japanese(&old) {
                    skipped.push(SkippedUnit {
                        source_file: rel.to_string(),
                        text: old,
                        reason: "bgi_non_dialogue".to_string(),
                    });
                }
            }
        }
        wi += 1;
    }

    for leftover in pushed_strings {
        if !leftover.is_empty() && has_japanese(&leftover) {
            skipped.push(SkippedUnit {
                source_file: rel.to_string(),
                text: leftover,
                reason: "bgi_non_dialogue".to_string(),
            });
        }
    }

    if !found_display_op && string_pool_start < data.len() {
        warnings.push(format!(
            "{rel}: no standard BGI display opcodes found; falling back to string pool scan."
        ));
        for chunk in data[string_pool_start..].split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let Some(raw_s) = decode_cp932_strict(chunk) else {
                continue;
            };
            let s = raw_s.trim().to_string();
            if !s.is_empty() && has_japanese(&s) && has_hiragana_kanji_block(&s) {
                let kind = classify_text_kind(&s, None, false);
                units.push(ScriptUnit::ja(rel, kind, s).with_extra(extra));
            }
        }
    }

    (units, skipped, warnings)
}

pub struct BgiPlugin;

impl EnginePlugin for BgiPlugin {
    fn engine_id(&self) -> &'static str {
        "bgi"
    }

    fn display_name(&self) -> &'static str {
        "BGI / Ethornell"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        if ctx.has_name("BGI.exe") || ctx.has_name("BHVC.exe") {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.96,
                reason: "Found BGI.exe / BHVC.exe".to_string(),
                warnings: Vec::new(),
            });
        }

        for arc in ctx.find_by_ext(".arc") {
            let magic = ctx.peek_magic(&arc, 12);
            if magic.as_slice() == ARC_V1_MAGIC || magic.as_slice() == ARC_V2_MAGIC {
                let name = arc.file_name().unwrap_or_default().to_string_lossy();
                let mstr = String::from_utf8_lossy(&magic);
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found BGI archive ({name}, {})", mstr.trim()),
                    warnings: Vec::new(),
                });
            }
        }

        if !ctx
            .find_pe_markers(&[b"Ethornell", b"BurikoGeneralInterpreter", b"BURIKO"])
            .is_empty()
        {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.88,
                reason: "Found Ethornell/BURIKO executable marker".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let files = collect_sorted_files(script_dir, |p| {
            let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()));
            !ext.as_deref().is_some_and(|e| SKIP_EXTS.contains(&e))
        });
        for p in files.iter().take(40) {
            if let Ok(mut fh) = File::open(p) {
                let mut head = [0u8; 64];
                if let Ok(n) = fh.read(&mut head) {
                    let h = &head[..n];
                    if h.starts_with(SCRIPT_MAGIC) || h.starts_with(DSC_MAGIC) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut arcs = ctx.find_by_ext(".arc");
        arcs.sort();
        let mut extracted_total = 0usize;
        for arc in arcs {
            let magic = ctx.peek_magic(&arc, 12);
            if magic.as_slice() == ARC_V1_MAGIC || magic.as_slice() == ARC_V2_MAGIC {
                extracted_total += unpack_bgi_arc(&arc, work_dir)?;
            }
        }

        if extracted_total == 0 {
            if self.can_parse_extracted(game_dir) {
                return Ok(game_dir.to_path_buf());
            }
            return Err(VnccError::Extraction(format!(
                "No BGI compiled scripts extracted from {}. If scripts are packed in an unsupported archive variant, extract with GARbro and pass --from-extracted.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let all_files = collect_sorted_files(script_dir, |p| {
            let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()));
            !ext.as_deref().is_some_and(|e| SKIP_EXTS.contains(&e))
        });
        let mut script_files = Vec::new();
        for p in all_files {
            if let Ok(bytes) = std::fs::read(&p) {
                if bytes.starts_with(SCRIPT_MAGIC)
                    || bytes.starts_with(DSC_MAGIC)
                    || looks_like_headerless_bgi_script(&bytes)
                {
                    script_files.push(p);
                }
            }
        }
        if script_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No BGI script files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let jobs: Vec<(PathBuf, String)> = script_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();
        let total_weight: u64 = jobs
            .iter()
            .map(|(p, _)| p.metadata().map_or(0, |m| m.len()))
            .sum();

        let batch: Vec<_> = if jobs.len() >= 8 && total_weight >= 256 * 1024 {
            jobs.par_iter()
                .map(|(p, rel)| match std::fs::read(p) {
                    Ok(b) => parse_bgi_script(&b, rel),
                    Err(e) => (Vec::new(), Vec::new(), vec![format!("{rel}: {e}")]),
                })
                .collect()
        } else {
            jobs.iter()
                .map(|(p, rel)| match std::fs::read(p) {
                    Ok(b) => parse_bgi_script(&b, rel),
                    Err(e) => (Vec::new(), Vec::new(), vec![format!("{rel}: {e}")]),
                })
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        for (u, s, w) in batch {
            units.extend(u);
            skipped.extend(s);
            warnings.extend(w);
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let mut arcs = ctx.find_by_ext(".arc");
        arcs.sort();

        let mut extracted_total = 0usize;
        let mut entries_map: HashMap<String, (String, Vec<u8>)> = HashMap::new();
        for arc in arcs {
            let magic = ctx.peek_magic(&arc, 12);
            if magic.as_slice() == ARC_V1_MAGIC || magic.as_slice() == ARC_V2_MAGIC {
                let Ok(items) = read_bgi_arc_entries_in_memory(&arc) else {
                    return None;
                };
                for (rel, payload) in items {
                    extracted_total += 1;
                    entries_map.insert(rel.to_ascii_lowercase(), (rel, payload));
                }
            }
        }

        if extracted_total == 0 {
            if self.can_parse_extracted(game_dir) {
                return Some(self.parse(game_dir));
            }
            return None;
        }

        let mut script_entries: Vec<(String, Vec<u8>)> = entries_map
            .into_values()
            .filter(|(_, bytes)| {
                bytes.starts_with(SCRIPT_MAGIC)
                    || bytes.starts_with(DSC_MAGIC)
                    || looks_like_headerless_bgi_script(bytes)
            })
            .collect();
        script_entries.sort_by(|a, b| a.0.cmp(&b.0));

        if script_entries.is_empty() {
            return Some(Ok(ParseResult {
                warnings: vec![format!(
                    "No BGI script files found in {}",
                    game_dir.display()
                )],
                ..Default::default()
            }));
        }

        let total_weight: usize = script_entries.iter().map(|(_, b)| b.len()).sum();
        let batch: Vec<_> = if script_entries.len() >= 8 && total_weight >= 256 * 1024 {
            script_entries
                .par_iter()
                .map(|(rel, b)| parse_bgi_script(b, rel))
                .collect()
        } else {
            script_entries
                .iter()
                .map(|(rel, b)| parse_bgi_script(b, rel))
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        for (u, s, w) in batch {
            units.extend(u);
            skipped.extend(s);
            warnings.extend(w);
        }

        Some(Ok(ParseResult {
            units,
            skipped,
            warnings,
        }))
    }
}

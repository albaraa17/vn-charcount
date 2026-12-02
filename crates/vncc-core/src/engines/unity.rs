use csv::ReaderBuilder;
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese, is_kana};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static NANI_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<ruby\s*=\s*"?[^>\"']+"?>([^<]+)</ruby>"#).unwrap());
static UNITY_RICH_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)</?(?:color|b|i|size|material|ruby|quad|align|line-height)[^>]*>").unwrap()
});
static NANI_INLINE_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[^\[\]\r\n]+\]").unwrap());
static NANI_CHOICE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^@choice\s+(?:"([^"]*)"|'([^']*)'|([^\s]+))"#).unwrap());
static NANI_SPEAKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^\s:：\[\]@;#][^:：]{0,30})[:：]\s*(.+)$").unwrap());
static UNITY_RBS_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%rbs([^%{}]+)\{[^}]*\}%rbe").unwrap());
static UNITY_PCT_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%co\d+|%coe").unwrap());
static HASH_MESNAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^#MesName\(([^)]*)\)$").unwrap());
static HASH_CMD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#[A-Za-z_][A-Za-z0-9_]*\(.*\)$").unwrap());
static UNITY_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+)\.(\d+)\.(\d+)").unwrap());

const UTAGE_SKIP_COMMANDS: &[&str] = &[
    "param",
    "bg",
    "bgm",
    "se",
    "ambience",
    "voice",
    "sprite",
    "characteroff",
    "layer",
    "tween",
    "fadein",
    "fadeout",
    "wait",
    "jump",
    "sendmessage",
    "endscenario",
    "comment",
];

// ---------------------------------------------------------------------------
// Native Rust Unity BundleFile (UnityFS/UnityWeb/UnityRaw) & SerializedFile
// ---------------------------------------------------------------------------

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
    big_endian: bool,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8], big_endian: bool) -> Self {
        Self {
            buf,
            pos: 0,
            big_endian,
        }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let s = self.read_bytes(2)?;
        let arr = [s[0], s[1]];
        Some(if self.big_endian {
            u16::from_be_bytes(arr)
        } else {
            u16::from_le_bytes(arr)
        })
    }

    fn read_i16(&mut self) -> Option<i16> {
        self.read_u16().map(|v| v as i16)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let s = self.read_bytes(4)?;
        let arr = [s[0], s[1], s[2], s[3]];
        Some(if self.big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        })
    }

    fn read_i32(&mut self) -> Option<i32> {
        self.read_u32().map(|v| v as i32)
    }

    fn read_u64(&mut self) -> Option<u64> {
        let s = self.read_bytes(8)?;
        let arr: [u8; 8] = s.try_into().ok()?;
        Some(if self.big_endian {
            u64::from_be_bytes(arr)
        } else {
            u64::from_le_bytes(arr)
        })
    }

    fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn read_cstr(&mut self) -> Option<String> {
        let tail = self.buf.get(self.pos..)?;
        let rel_end = tail.iter().position(|&b| b == 0)?;
        let s = String::from_utf8_lossy(&tail[..rel_end]).into_owned();
        self.pos += rel_end + 1;
        Some(s)
    }

    fn align(&mut self, boundary: usize) {
        if boundary > 1 {
            let rem = self.pos % boundary;
            if rem != 0 {
                self.pos = self.pos.saturating_add(boundary - rem).min(self.buf.len());
            }
        }
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }
}

pub struct ExtractedTextAsset {
    pub path_id: i64,
    pub name: String,
    pub script: Vec<u8>,
}

fn decompress_unity_lzma(
    src: &[u8],
    has_uncomp_size: bool,
    known_uncomp_sz: Option<usize>,
) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if has_uncomp_size {
        if src.len() < 13 {
            return Err("Truncated LZMA13 stream".to_string());
        }
        lzma_rs::lzma_decompress(&mut Cursor::new(src), &mut out).map_err(|e| e.to_string())?;
    } else {
        if src.len() < 5 {
            return Err("Truncated UnityFS LZMA stream".to_string());
        }
        let uncomp_hdr = known_uncomp_sz.map_or(u64::MAX, |n| n as u64);
        let mut framed = Vec::with_capacity(13 + src.len() - 5);
        framed.extend_from_slice(&src[..5]);
        framed.extend_from_slice(&uncomp_hdr.to_le_bytes());
        framed.extend_from_slice(&src[5..]);
        lzma_rs::lzma_decompress(&mut Cursor::new(&framed), &mut out)
            .map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn decompress_unity_block(
    src: &[u8],
    uncomp_sz: usize,
    flags: u32,
) -> std::result::Result<Vec<u8>, String> {
    match flags & 0x3F {
        0 => Ok(src.to_vec()),
        1 => decompress_unity_lzma(src, false, Some(uncomp_sz)),
        2 | 3 => lz4_flex::block::decompress(src, uncomp_sz).map_err(|e| e.to_string()),
        other => Err(format!("Unsupported Unity compression flag {other}")),
    }
}

fn parse_unity_version_tuple(ver: &str) -> (u32, u32, u32) {
    if let Some(caps) = UNITY_VER_RE.captures(ver) {
        let maj = caps[1].parse().unwrap_or(0);
        let min = caps[2].parse().unwrap_or(0);
        let pat = caps[3].parse().unwrap_or(0);
        (maj, min, pat)
    } else {
        (0, 0, 0)
    }
}

fn skip_typetree_legacy(r: &mut BinReader<'_>, version: u32) -> Option<()> {
    // Stack of remaining child counts at each level (matching TypeTreeNode.parse)
    let mut stack = vec![1usize];
    let mut steps = 0usize;
    while let Some(last) = stack.last_mut() {
        steps += 1;
        if steps > 100_000 {
            return None;
        }
        if *last == 1 {
            stack.pop();
        } else {
            *last -= 1;
        }
        let _m_type = r.read_cstr()?;
        let _m_name = r.read_cstr()?;
        let _byte_size = r.read_i32()?;
        if version == 2 {
            let _var_cnt = r.read_i32()?;
        }
        if version != 3 {
            let _idx = r.read_i32()?;
        }
        let _type_flags = r.read_i32()?;
        let _ver = r.read_i32()?;
        if version != 3 {
            let _meta = r.read_i32()?;
        }
        let child_count = r.read_i32()?;
        if child_count > 0 {
            if child_count > 10_000 {
                return None;
            }
            stack.push(child_count as usize);
        }
    }
    Some(())
}

/// Extract all `TextAsset` (class_id = 49) objects from a raw Unity `SerializedFile` buffer.
pub fn parse_serialized_text_assets(raw: &[u8]) -> Option<Vec<ExtractedTextAsset>> {
    if raw.len() < 20 {
        return None;
    }
    let mut r = BinReader::new(raw, true);
    let metadata_size = r.read_u32()? as usize;
    let mut file_size = r.read_u32()? as u64;
    let version = r.read_u32()?;
    let mut data_offset = r.read_u32()? as usize;

    if !(5..=35).contains(&version) {
        return None;
    }

    let is_be = if version >= 9 {
        let endian_b = r.read_u8()?;
        let _reserved = r.read_bytes(3)?;
        if version >= 22 {
            let _meta22 = r.read_u32()?;
            file_size = r.read_i64()?.max(0) as u64;
            data_offset = r.read_i64()?.max(0) as usize;
            let _unknown = r.read_i64()?;
        }
        endian_b != 0
    } else {
        if (file_size as usize) < metadata_size || (file_size as usize) > raw.len() {
            return None;
        }
        r.pos = (file_size as usize) - metadata_size;
        r.read_u8()? != 0
    };

    if file_size == 0 || data_offset > raw.len() {
        return None;
    }

    r.big_endian = is_be;

    if version >= 7 {
        let _unity_ver = r.read_cstr()?;
    }
    if version >= 8 {
        let _target_platform = r.read_i32()?;
    }
    let enable_type_tree = if version >= 13 {
        r.read_u8()? != 0
    } else {
        true
    };

    let type_count = r.read_i32()?;
    if !(0..=200_000).contains(&type_count) {
        return None;
    }
    let mut type_class_ids = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let class_id = r.read_i32()?;
        let mut script_type_index = -1i16;
        if version >= 16 {
            let _is_stripped = r.read_u8()?;
        }
        if version >= 17 {
            script_type_index = r.read_i16()?;
        }
        if version >= 13 {
            let has_script_id = (version < 16 && class_id < 0)
                || (version >= 16 && class_id == 114)
                || (script_type_index >= 0 && class_id == 114);
            if has_script_id {
                r.skip(16)?;
            }
            r.skip(16)?; // old_type_hash
        }
        if enable_type_tree {
            let mut tt_size = 1usize;
            if version >= 23 {
                r.skip(16)?; // type_tree_content_hash
                tt_size = r.read_i32()?.max(0) as usize;
            }
            if version >= 12 || version == 10 {
                if version < 23 || tt_size > 0 {
                    if version >= 23 {
                        if r.read_bytes(4)? != b"mhtt" {
                            return None;
                        }
                        let fmt_ver = r.read_u32()?;
                        if fmt_ver != version {
                            return None;
                        }
                    }
                    let node_count = r.read_i32()?;
                    let str_buf_sz = r.read_i32()?;
                    if node_count < 0 || str_buf_sz < 0 {
                        return None;
                    }
                    let node_sz = if version >= 19 { 32usize } else { 24usize };
                    r.skip((node_count as usize).checked_mul(node_sz)?)?;
                    r.skip(str_buf_sz as usize)?;
                }
            } else {
                skip_typetree_legacy(&mut r, version)?;
            }
            if version >= 21 {
                let dep_cnt = r.read_i32()?;
                if dep_cnt > 0 {
                    r.skip((dep_cnt as usize).checked_mul(4)?)?;
                }
            }
        }
        type_class_ids.push(class_id);
    }

    let big_id_enabled = if (7..14).contains(&version) {
        r.read_i32()?
    } else {
        0
    };

    let object_count = r.read_i32()?;
    if !(0..=1_000_000).contains(&object_count) {
        return None;
    }

    let mut out = Vec::new();
    for _ in 0..object_count {
        let path_id = if big_id_enabled != 0 {
            r.read_i64()?
        } else if version < 14 {
            r.read_i32()? as i64
        } else {
            r.align(4);
            r.read_i64()?
        };

        let rel_start = if version >= 22 {
            r.read_i64()?.max(0) as usize
        } else {
            r.read_u32()? as usize
        };
        let byte_start = data_offset.checked_add(rel_start)?;
        let byte_size = r.read_u32()? as usize;
        let type_id = r.read_i32()?;

        let class_id = if version < 16 {
            r.read_u16()? as i32
        } else {
            *type_class_ids.get(type_id as usize)?
        };
        if version < 11 {
            let _is_destroyed = r.read_u16()?;
        }
        if (11..17).contains(&version) {
            let _script_idx = r.read_i16()?;
        }
        if version == 15 || version == 16 {
            let _is_stripped = r.read_u8()?;
        }

        if class_id == 49 {
            let end = byte_start.checked_add(byte_size)?;
            if end <= raw.len() {
                if let Some(asset) = read_text_asset_bytes(&raw[byte_start..end], path_id, is_be) {
                    out.push(asset);
                }
            }
        }
    }

    Some(out)
}

fn read_text_asset_bytes(obj_bytes: &[u8], path_id: i64, big_endian: bool) -> Option<ExtractedTextAsset> {
    let mut r = BinReader::new(obj_bytes, big_endian);
    let name_len = r.read_u32()? as usize;
    if name_len > r.remaining() {
        return None;
    }
    let name_raw = r.read_bytes(name_len)?;
    let decoded_name = decode_bytes(name_raw);
    let name = if decoded_name.is_empty() {
        format!("text_{path_id}")
    } else {
        decoded_name
    };
    r.align(4);
    let script_len = r.read_u32()? as usize;
    let avail = r.remaining();
    let script_raw = r.read_bytes(script_len.min(avail))?;
    Some(ExtractedTextAsset {
        path_id,
        name,
        script: script_raw.to_vec(),
    })
}

fn read_bundle_text_assets(raw: &[u8]) -> Vec<ExtractedTextAsset> {
    let mut assets = Vec::new();
    let mut r = BinReader::new(raw, true);
    let Some(sig) = r.read_cstr() else {
        return assets;
    };

    if sig == "UnityFS" || ((sig == "UnityWeb" || sig == "UnityRaw") && r.buf.len() >= r.pos + 4) {
        let Some(version) = r.read_u32() else {
            return assets;
        };
        let Some(_ver_player) = r.read_cstr() else {
            return assets;
        };
        let Some(ver_engine) = r.read_cstr() else {
            return assets;
        };

        if sig == "UnityFS" || version == 6 {
            let Some(_bundle_size) = r.read_i64() else {
                return assets;
            };
            let Some(comp_sz) = r.read_u32().map(|v| v as usize) else {
                return assets;
            };
            let Some(uncomp_sz) = r.read_u32().map(|v| v as usize) else {
                return assets;
            };
            let Some(data_flags) = r.read_u32() else {
                return assets;
            };
            if sig != "UnityFS" {
                let _ = r.read_u8();
            }

            let ver = parse_unity_version_tuple(&ver_engine);
            let old_flags = ver < (2020, 0, 0)
                || (ver.0 == 2020 && ver < (2020, 3, 34))
                || (ver.0 == 2021 && ver < (2021, 3, 2))
                || (ver.0 == 2022 && ver < (2022, 1, 1));
            let uses_enc = if old_flags {
                (data_flags & 0x200) != 0
            } else {
                (data_flags & 0x1400) != 0
            };
            if uses_enc {
                return assets;
            }
            if version >= 7 || (ver.0 == 2019 && ver >= (2019, 4, 15)) {
                r.align(16);
            }

            let start = r.pos;
            let blocks_info_comp: &[u8] = if (data_flags & 0x80) != 0 {
                if comp_sz > raw.len() {
                    return assets;
                }
                &raw[raw.len() - comp_sz..]
            } else {
                let Some(s) = r.read_bytes(comp_sz) else {
                    return assets;
                };
                s
            };
            if (data_flags & 0x80) != 0 {
                r.pos = start;
            }

            let Ok(blocks_info_raw) = decompress_unity_block(blocks_info_comp, uncomp_sz, data_flags)
            else {
                return assets;
            };

            let mut ir = BinReader::new(&blocks_info_raw, true);
            if ir.skip(16).is_none() {
                return assets;
            }
            let Some(block_cnt) = ir.read_i32().filter(|&n| n >= 0 && n <= 200_000) else {
                return assets;
            };
            let mut blocks = Vec::with_capacity(block_cnt as usize);
            let mut total_uncomp = 0usize;
            for _ in 0..block_cnt {
                let (Some(u_sz), Some(c_sz), Some(b_flags)) = (
                    ir.read_u32().map(|v| v as usize),
                    ir.read_u32().map(|v| v as usize),
                    ir.read_u16().map(|v| v as u32),
                ) else {
                    return assets;
                };
                total_uncomp = total_uncomp.saturating_add(u_sz);
                blocks.push((u_sz, c_sz, b_flags));
            }
            if total_uncomp > 1024 * 1024 * 1024 {
                return assets;
            }

            let Some(node_cnt) = ir.read_i32().filter(|&n| n >= 0 && n <= 200_000) else {
                return assets;
            };
            let mut nodes = Vec::with_capacity(node_cnt as usize);
            for _ in 0..node_cnt {
                let (Some(off), Some(sz), Some(_n_flags), Some(path)) = (
                    ir.read_i64(),
                    ir.read_i64(),
                    ir.read_u32(),
                    ir.read_cstr(),
                ) else {
                    return assets;
                };
                nodes.push((off.max(0) as usize, sz.max(0) as usize, path));
            }

            if !old_flags && (data_flags & 0x200) != 0 {
                r.align(16);
            }

            let mut blocks_data = Vec::with_capacity(total_uncomp);
            for (u_sz, c_sz, b_flags) in blocks {
                let Some(comp_slice) = r.read_bytes(c_sz) else {
                    return assets;
                };
                let Ok(dec_block) = decompress_unity_block(comp_slice, u_sz, b_flags) else {
                    return assets;
                };
                blocks_data.extend_from_slice(&dec_block);
            }

            for (off, sz, node_path) in nodes {
                let low = node_path.to_ascii_lowercase();
                if low.ends_with(".ress") || low.ends_with(".resource") {
                    continue;
                }
                if let Some(end) = off.checked_add(sz) {
                    if end <= blocks_data.len() {
                        if let Some(mut found) = parse_serialized_text_assets(&blocks_data[off..end])
                        {
                            assets.append(&mut found);
                        }
                    }
                }
            }
            return assets;
        }

        // Legacy UnityWeb / UnityRaw (version < 6)
        if version >= 4 && (r.skip(16).is_none() || r.read_u32().is_none()) {
            return assets;
        }
        let (Some(_min_stream), Some(hdr_sz), Some(_dl_lvls), Some(lvl_cnt)) =
            (r.read_u32(), r.read_u32(), r.read_u32(), r.read_i32())
        else {
            return assets;
        };
        if lvl_cnt < 1 || r.skip((lvl_cnt as usize - 1).saturating_mul(8)).is_none() {
            return assets;
        }
        let (Some(comp_sz), Some(_uncomp_sz)) = (r.read_u32(), r.read_u32()) else {
            return assets;
        };
        if hdr_sz as usize > raw.len() {
            return assets;
        }
        r.pos = hdr_sz as usize;
        let Some(comp_slice) = r.read_bytes(comp_sz as usize) else {
            return assets;
        };
        let raw_payload: Vec<u8> = if sig == "UnityWeb" {
            let Ok(dec) = decompress_unity_lzma(comp_slice, true, None) else {
                return assets;
            };
            dec
        } else {
            comp_slice.to_vec()
        };

        let mut br = BinReader::new(&raw_payload, true);
        let Some(node_cnt) = br.read_i32().filter(|&n| n >= 0 && n <= 200_000) else {
            return assets;
        };
        let mut nodes = Vec::with_capacity(node_cnt as usize);
        for _ in 0..node_cnt {
            let (Some(path), Some(off), Some(sz)) = (br.read_cstr(), br.read_u32(), br.read_u32())
            else {
                return assets;
            };
            nodes.push((path, off as usize, sz as usize));
        }
        for (node_path, off, sz) in nodes {
            let low = node_path.to_ascii_lowercase();
            if low.ends_with(".ress") || low.ends_with(".resource") {
                continue;
            }
            if let Some(end) = off.checked_add(sz) {
                if end <= raw_payload.len() {
                    if let Some(mut found) = parse_serialized_text_assets(&raw_payload[off..end]) {
                        assets.append(&mut found);
                    }
                }
            }
        }
    }

    assets
}

fn load_unity_text_assets_from_file(path: &Path) -> Vec<ExtractedTextAsset> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    if raw.starts_with(b"UnityFS") || raw.starts_with(b"UnityWeb") || raw.starts_with(b"UnityRaw") {
        return read_bundle_text_assets(&raw);
    }
    parse_serialized_text_assets(&raw).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Text Cleanup & Scenario Format Parsers
// ---------------------------------------------------------------------------

fn strip_unity_tags(text: &str) -> String {
    let cleaned = NANI_RUBY_RE.replace_all(text, "$1");
    let cleaned = UNITY_RICH_TAG_RE.replace_all(&cleaned, "");
    NANI_INLINE_BRACKET_RE.replace_all(&cleaned, "").trim().to_string()
}

fn is_utage_csv(path: &Path) -> bool {
    let is_delim = path.extension().is_some_and(|e| {
        let s = e.to_string_lossy();
        s.eq_ignore_ascii_case("csv") || s.eq_ignore_ascii_case("tsv")
    });
    if !is_delim {
        return false;
    }
    let Ok(head) = read_text_file(path) else {
        return false;
    };
    let sample: String = head.chars().take(2048).collect();
    let first_lines: String = sample
        .lines()
        .take(6)
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    first_lines.contains("command")
        && (first_lines.contains("text")
            || first_lines.contains("japanese")
            || first_lines.contains("arg1"))
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn parse_nani_content(
    content: &str,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    let extra = is_extra_script(rel);

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(caps) = NANI_CHOICE_RE.captures(line) {
            let raw_opt = caps
                .get(1)
                .or_else(|| caps.get(2))
                .or_else(|| caps.get(3))
                .map_or("", |m| m.as_str());
            let choice_txt = strip_unity_tags(raw_opt);
            if !choice_txt.is_empty() && has_japanese(&choice_txt) {
                units.push(ScriptUnit::ja(rel, UnitKind::Choice, choice_txt).with_extra(extra));
            }
            continue;
        }
        if line.starts_with('@') {
            if has_japanese(line) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text: line.to_string(),
                    reason: "nani_cmd".to_string(),
                });
            }
            continue;
        }
        if let Some(caps) = NANI_SPEAKER_RE.captures(line) {
            let spk = strip_unity_tags(&caps[1]);
            let dlg = strip_unity_tags(&caps[2]);
            if !spk.is_empty() {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
            }
            if !dlg.is_empty() && has_japanese(&dlg) {
                let spk_opt = if spk.is_empty() { None } else { Some(spk) };
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, dlg)
                        .with_speaker(spk_opt)
                        .with_extra(extra),
                );
            }
            continue;
        }
        let cleaned = strip_unity_tags(line);
        if !cleaned.is_empty() && has_japanese(&cleaned) {
            let kind = classify_text_kind(&cleaned, None, false);
            units.push(ScriptUnit::ja(rel, kind, cleaned).with_extra(extra));
        }
    }
}

fn parse_nani(
    path: &Path,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    warnings: &mut Vec<String>,
) {
    match read_text_file(path) {
        Ok(c) => parse_nani_content(&c, rel, units, skipped),
        Err(e) => warnings.push(format!("Failed reading {rel}: {e}")),
    }
}

fn parse_utage_csv_content(
    content: &str,
    delimiter: u8,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    warnings: &mut Vec<String>,
) {
    let extra = is_extra_script(rel);
    let mut rdr = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(content.as_bytes());
    let rows: Vec<csv::StringRecord> = match rdr.records().collect() {
        Ok(r) => r,
        Err(e) => {
            warnings.push(format!("Failed reading Utage sheet {rel}: {e}"));
            return;
        }
    };

    let mut header_idx = None;
    let mut col_map: HashMap<String, usize> = HashMap::new();
    for (idx, row) in rows.iter().take(10).enumerate() {
        let low_cells: Vec<String> = row.iter().map(|c| c.trim().to_ascii_lowercase()).collect();
        if low_cells.iter().any(|c| c == "command")
            && (low_cells.iter().any(|c| c == "text") || low_cells.iter().any(|c| c == "japanese"))
        {
            header_idx = Some(idx);
            for (c_idx, col_name) in low_cells.into_iter().enumerate() {
                col_map.insert(col_name, c_idx);
            }
            break;
        }
    }
    let Some(h_idx) = header_idx else {
        return;
    };
    let Some(&cmd_col) = col_map.get("command") else {
        return;
    };
    let spk_col = col_map.get("arg1").copied();
    let Some(&text_col) = col_map.get("japanese").or_else(|| col_map.get("text")) else {
        return;
    };

    for row in &rows[h_idx + 1..] {
        let Some(cmd_raw) = row.get(cmd_col) else {
            continue;
        };
        let cmd = cmd_raw.trim();
        if cmd.starts_with("//") || cmd.starts_with('*') {
            continue;
        }
        let raw_text = row.get(text_col).unwrap_or("").trim();
        let cleaned = strip_unity_tags(raw_text);
        if cleaned.is_empty() {
            continue;
        }

        let low_cmd = cmd.to_ascii_lowercase();
        if low_cmd == "selection" {
            if has_japanese(&cleaned) {
                units.push(ScriptUnit::ja(rel, UnitKind::Choice, cleaned).with_extra(extra));
            }
            continue;
        }
        if UTAGE_SKIP_COMMANDS.contains(&low_cmd.as_str()) {
            if has_japanese(&cleaned) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text: cleaned,
                    reason: format!("utage_{low_cmd}"),
                });
            }
            continue;
        }

        let speaker = spk_col
            .and_then(|c| row.get(c))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref spk) = speaker {
            if has_japanese(spk) {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
            }
        }
        if has_japanese(&cleaned) {
            let kind = classify_text_kind(&cleaned, speaker.as_deref(), false);
            units.push(
                ScriptUnit::ja(rel, kind, cleaned)
                    .with_speaker(speaker)
                    .with_extra(extra),
            );
        }
    }
}

fn parse_utage_csv(
    path: &Path,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    warnings: &mut Vec<String>,
) {
    let delimiter = if path
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("tsv"))
    {
        b'\t'
    } else {
        b','
    };

    match read_text_file(path) {
        Ok(c) => parse_utage_csv_content(&c, delimiter, rel, units, skipped, warnings),
        Err(e) => warnings.push(format!("Failed reading Utage sheet {rel}: {e}")),
    }
}

fn parse_json_fallback_content(
    content: &str,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    warnings: &mut Vec<String>,
) {
    let extra = is_extra_script(rel);
    let data: Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(e) => {
            warnings.push(format!("Failed reading JSON {rel}: {e}"));
            return;
        }
    };

    fn walk(val: &Value, rel: &str, extra: bool, units: &mut Vec<ScriptUnit>) {
        match val {
            Value::Array(arr) => {
                for item in arr {
                    walk(item, rel, extra, units);
                }
            }
            Value::Object(map) => {
                let mut spk: Option<String> = None;
                for sk in ["speaker", "name", "chara"] {
                    if let Some(Value::String(s)) = map.get(sk) {
                        let t = s.trim();
                        if !t.is_empty() {
                            spk = Some(t.to_string());
                            break;
                        }
                    }
                }
                for tk in ["japanese", "ja", "text", "dialogue", "message", "serif"] {
                    if let Some(Value::String(v)) = map.get(tk) {
                        let cleaned = strip_unity_tags(v);
                        if !cleaned.is_empty() && has_japanese(&cleaned) {
                            let kind = classify_text_kind(&cleaned, spk.as_deref(), false);
                            units.push(
                                ScriptUnit::ja(rel, kind, cleaned)
                                    .with_speaker(spk.clone())
                                    .with_extra(extra),
                            );
                        }
                    }
                }
                for (k, v) in map {
                    if !matches!(k.as_str(), "en" | "english" | "cn" | "zh" | "ko") {
                        walk(v, rel, extra, units);
                    }
                }
            }
            _ => {}
        }
    }

    walk(&data, rel, extra, units);
}

fn parse_json_fallback(
    path: &Path,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    warnings: &mut Vec<String>,
) {
    match read_text_file(path) {
        Ok(s) => parse_json_fallback_content(&s, rel, units, warnings),
        Err(e) => warnings.push(format!("Failed reading JSON {rel}: {e}")),
    }
}

fn parse_txt_fallback_content(content: &str, rel: &str, units: &mut Vec<ScriptUnit>) {
    let extra = is_extra_script(rel);
    let mut current_speaker: Option<String> = None;
    for raw_line in content.lines() {
        let s = raw_line.trim();
        if s.is_empty() || s.starts_with("//") {
            continue;
        }
        if let Some(caps) = HASH_MESNAME_RE.captures(s) {
            let spk = caps[1].trim().to_string();
            if !spk.is_empty() {
                current_speaker = Some(spk.clone());
                if has_japanese(&spk) {
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                            .with_speaker(Some(spk))
                            .with_extra(extra),
                    );
                }
            } else {
                current_speaker = None;
            }
            continue;
        }
        if s.eq_ignore_ascii_case("#mesend()") {
            current_speaker = None;
            continue;
        }
        if HASH_CMD_RE.is_match(s) {
            continue;
        }
        if s.matches(',').count() >= 3 {
            let fields: Vec<&str> = s.split(',').map(|f| f.trim()).collect();
            let ascii_or_empty = fields
                .iter()
                .filter(|f| f.is_empty() || f.is_ascii())
                .count();
            if ascii_or_empty >= 2 {
                continue;
            }
        }

        let cleaned = UNITY_RBS_RUBY_RE.replace_all(s, "$1");
        let cleaned = UNITY_PCT_CODE_RE.replace_all(&cleaned, "");
        let cleaned = strip_unity_tags(&cleaned);
        if !cleaned.is_empty() && has_japanese(&cleaned) {
            let kind = classify_text_kind(&cleaned, current_speaker.as_deref(), false);
            units.push(
                ScriptUnit::ja(rel, kind, cleaned)
                    .with_speaker(current_speaker.clone())
                    .with_extra(extra),
            );
        }
    }
}

fn parse_txt_fallback(
    path: &Path,
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    warnings: &mut Vec<String>,
) {
    match read_text_file(path) {
        Ok(c) => parse_txt_fallback_content(&c, rel, units),
        Err(e) => warnings.push(format!("Failed reading {rel}: {e}")),
    }
}

pub struct UnityPlugin;

impl EnginePlugin for UnityPlugin {
    fn engine_id(&self) -> &'static str {
        "unity"
    }

    fn display_name(&self) -> &'static str {
        "Unity (Naninovel / Utage / TextAssets)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let has_player = ctx.has_name("UnityPlayer.dll");
        let data_dirs: Vec<&String> = ctx
            .top_dirs
            .iter()
            .filter(|d| d.ends_with("_data"))
            .collect();
        if !has_player && data_dirs.is_empty() {
            return None;
        }

        let mut warnings = Vec::new();
        if ctx.has_name("GameAssembly.dll") {
            warnings.push(
                "IL2CPP build (GameAssembly.dll) detected; TextAssets (Naninovel/Utage) extract normally, while custom MonoBehaviour tables may require Il2CppDumper + --from-extracted."
                    .to_string(),
            );
        }

        if has_player && !data_dirs.is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.96,
                reason: "Found UnityPlayer.dll and *_Data directory".to_string(),
                warnings,
            });
        }

        Some(DetectResult {
            engine_id: self.engine_id().to_string(),
            display_name: self.display_name().to_string(),
            confidence: 0.88,
            reason: "Found Unity runtime directory (*_Data / UnityPlayer.dll)".to_string(),
            warnings,
        })
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let nani = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("nani"))
        });
        if !nani.is_empty() {
            return true;
        }
        let csv_tsv = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| {
                let s = e.to_string_lossy();
                s.eq_ignore_ascii_case("csv") || s.eq_ignore_ascii_case("tsv")
            })
        });
        for p in csv_tsv.into_iter().take(30) {
            if is_utage_csv(&p) {
                return true;
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut seen_targets = HashSet::new();
        let mut targets = Vec::new();
        for rel in &ctx.rel_files {
            let low = rel.to_ascii_lowercase();
            let fname = Path::new(&low)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            let matches_ext = low.ends_with(".assets")
                || low.ends_with(".bundle")
                || low.ends_with(".unity3d")
                || low.ends_with(".resource");
            let matches_name = fname.starts_with("globalgamemanagers")
                || fname.starts_with("level")
                || fname.starts_with("sharedassets");
            if (matches_ext || matches_name) && !low.ends_with(".ress") && !low.ends_with(".resource")
            {
                let full = ctx.root.join(rel);
                if seen_targets.insert(full.clone()) {
                    targets.push(full);
                }
            }
        }

        if targets.is_empty() {
            return Err(VnccError::Extraction(format!(
                "No Unity asset files found in {}.",
                game_dir.display()
            )));
        }

        let mut extracted = 0usize;
        let mut written_kana_scores: HashMap<PathBuf, usize> = HashMap::new();

        for asset_path in targets {
            for asset in load_unity_text_assets_from_file(&asset_path) {
                let full_text = decode_bytes(&asset.script);
                let mut name = asset.name;
                let low_name = name.to_ascii_lowercase();
                let is_known_ext = low_name.ends_with(".nani")
                    || low_name.ends_with(".csv")
                    || low_name.ends_with(".tsv")
                    || low_name.ends_with(".json");
                let kana_count = full_text.chars().filter(|&c| is_kana(c)).count();
                if !is_known_ext && kana_count == 0 {
                    continue;
                }
                let has_ext = Path::new(&name).extension().is_some();
                if !has_ext {
                    name.push_str(".txt");
                }
                let safe_name = sanitize_filename(&name);
                let out_path = work_dir.join(safe_name);
                if let Some(&prev_score) = written_kana_scores.get(&out_path) {
                    if kana_count <= prev_score {
                        continue;
                    }
                } else {
                    extracted += 1;
                }
                written_kana_scores.insert(out_path.clone(), kana_count);
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &asset.script)?;
            }
        }

        if extracted == 0 {
            return Err(VnccError::Extraction(
                "No Japanese TextAsset scripts found inside Unity assets. If dialogue is stored in custom MonoBehaviours/IL2CPP assemblies, dump scripts manually and pass --from-extracted."
                    .to_string(),
            ));
        }

        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();

        let nani_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("nani"))
        });
        let csv_files = collect_sorted_files(script_dir, is_utage_csv);
        let json_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("json"))
        });
        let txt_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"))
        });

        for p in &nani_files {
            let rel = rel_posix(script_dir, p);
            parse_nani(p, &rel, &mut units, &mut skipped, &mut warnings);
        }
        for p in &csv_files {
            let rel = rel_posix(script_dir, p);
            parse_utage_csv(p, &rel, &mut units, &mut skipped, &mut warnings);
        }

        if nani_files.is_empty() && csv_files.is_empty() {
            for p in &json_files {
                let rel = rel_posix(script_dir, p);
                parse_json_fallback(p, &rel, &mut units, &mut warnings);
            }
            for p in &txt_files {
                let rel = rel_posix(script_dir, p);
                parse_txt_fallback(p, &rel, &mut units, &mut warnings);
            }
        }

        if nani_files.is_empty()
            && csv_files.is_empty()
            && json_files.is_empty()
            && txt_files.is_empty()
        {
            warnings.push(format!(
                "No supported Unity scenario files found in {}",
                script_dir.display()
            ));
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        use rayon::prelude::*;

        let ctx = ScanContext::new(game_dir);
        let mut seen_targets = HashSet::new();
        let mut targets = Vec::new();
        for rel in &ctx.rel_files {
            let low = rel.to_ascii_lowercase();
            let fname = Path::new(&low)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            let matches_ext = low.ends_with(".assets")
                || low.ends_with(".bundle")
                || low.ends_with(".unity3d")
                || low.ends_with(".resource");
            let matches_name = fname.starts_with("globalgamemanagers")
                || fname.starts_with("level")
                || fname.starts_with("sharedassets");
            if (matches_ext || matches_name) && !low.ends_with(".ress") && !low.ends_with(".resource")
            {
                let full = ctx.root.join(rel);
                if seen_targets.insert(full.clone()) {
                    targets.push(full);
                }
            }
        }

        if targets.is_empty() {
            return None;
        }

        let per_target: Vec<Vec<_>> = if targets.len() >= 4 {
            targets
                .par_iter()
                .map(|p| load_unity_text_assets_from_file(p))
                .collect()
        } else {
            targets
                .iter()
                .map(|p| load_unity_text_assets_from_file(p))
                .collect()
        };

        let mut extracted = 0usize;
        let mut by_name: HashMap<String, (usize, String)> = HashMap::new();
        for assets in per_target {
            for asset in assets {
                let full_text = decode_bytes(&asset.script);
                let mut name = asset.name;
                let low_name = name.to_ascii_lowercase();
                let is_known_ext = low_name.ends_with(".nani")
                    || low_name.ends_with(".csv")
                    || low_name.ends_with(".tsv")
                    || low_name.ends_with(".json");
                let kana_count = full_text.chars().filter(|&c| is_kana(c)).count();
                if !is_known_ext && kana_count == 0 {
                    continue;
                }
                if Path::new(&name).extension().is_none() {
                    name.push_str(".txt");
                }
                let safe_name = sanitize_filename(&name);
                if let Some((prev_score, _)) = by_name.get(&safe_name) {
                    if kana_count <= *prev_score {
                        continue;
                    }
                } else {
                    extracted += 1;
                }
                by_name.insert(safe_name, (kana_count, full_text));
            }
        }

        if extracted == 0 {
            return None;
        }

        let mut entries: Vec<(String, String)> = by_name
            .into_iter()
            .map(|(name, (_, text))| (name, text))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut nani_entries = Vec::new();
        let mut utage_entries = Vec::new();
        let mut json_entries = Vec::new();
        let mut txt_entries = Vec::new();

        for (rel, content) in entries {
            let low = rel.to_ascii_lowercase();
            if low.ends_with(".nani") {
                nani_entries.push((rel, content));
            } else if low.ends_with(".csv") || low.ends_with(".tsv") {
                let sample: String = content.chars().take(2048).collect();
                let first_lines: String = sample
                    .lines()
                    .take(6)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();
                if first_lines.contains("command")
                    && (first_lines.contains("text")
                        || first_lines.contains("japanese")
                        || first_lines.contains("arg1"))
                {
                    utage_entries.push((rel, content));
                }
            } else if low.ends_with(".json") {
                json_entries.push((rel, content));
            } else if low.ends_with(".txt") {
                txt_entries.push((rel, content));
            }
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();

        for (rel, content) in &nani_entries {
            parse_nani_content(content, rel, &mut units, &mut skipped);
        }
        for (rel, content) in &utage_entries {
            let delim = if rel.to_ascii_lowercase().ends_with(".tsv") {
                b'\t'
            } else {
                b','
            };
            parse_utage_csv_content(content, delim, rel, &mut units, &mut skipped, &mut warnings);
        }

        if nani_entries.is_empty() && utage_entries.is_empty() {
            for (rel, content) in &json_entries {
                parse_json_fallback_content(content, rel, &mut units, &mut warnings);
            }
            for (rel, content) in &txt_entries {
                parse_txt_fallback_content(content, rel, &mut units);
            }
        }

        if nani_entries.is_empty()
            && utage_entries.is_empty()
            && json_entries.is_empty()
            && txt_entries.is_empty()
        {
            warnings.push(format!(
                "No supported Unity scenario files found in {}",
                game_dir.display()
            ));
        }

        Some(Ok(ParseResult {
            units,
            skipped,
            warnings,
        }))
    }
}

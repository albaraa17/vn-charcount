use flate2::read::ZlibDecoder;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::error::{Result, VnccError};
use crate::utils::encoding::decode_bytes;
use crate::utils::scan::ScanContext;

const XP3_MAGIC: &[u8; 11] = b"XP3\r\n \n\x1a\x8b\x67\x01";

static PATCH_NUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^patch\d*\.xp3$").unwrap());
static MEDIA_XP3_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:voice\d*|bgm\d*|se\d*|bgimage\d*|evimage\d*|fgimage\d*|movie\d*|video\d*|sound\d*|cg\d*)(?:[_\-.\d].*)?$",
    )
    .unwrap()
});

pub fn is_media_xp3(xp3_path: &Path) -> bool {
    let stem = xp3_path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy();
    MEDIA_XP3_RE.is_match(&stem)
}

#[derive(Debug, Clone)]
pub struct Xp3Segment {
    pub compressed: bool,
    pub start: u64,
    pub orig_size: u64,
    pub arch_size: u64,
}

#[derive(Debug, Clone)]
pub struct Xp3Entry {
    pub name: String,
    pub flags: u32,
    pub orig_size: u64,
    pub arch_size: u64,
    pub segments: Vec<Xp3Segment>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn zlib_decompress(data: &[u8]) -> std::result::Result<Vec<u8>, std::io::Error> {
    let mut dec = ZlibDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

fn xp3_err(xp3_path: &Path, msg: impl std::fmt::Display) -> VnccError {
    let name = xp3_path.file_name().unwrap_or_default().to_string_lossy();
    VnccError::Extraction(format!(
        "Failed reading XP3 index in {name}: {msg}. Use GARbro or KrkrExtract and pass --from-extracted."
    ))
}

fn read_xp3_entries(xp3_path: &Path, need_segments: bool) -> Result<Vec<Xp3Entry>> {
    let name_disp = xp3_path.file_name().unwrap_or_default().to_string_lossy();
    let mut fh = File::open(xp3_path).map_err(|e| xp3_err(xp3_path, e))?;
    let file_size = fh.metadata().map_err(|e| xp3_err(xp3_path, e))?.len();

    let mut head = [0u8; 19];
    fh.read_exact(&mut head).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VnccError::Extraction(format!("Not a valid XP3 archive: {name_disp}"))
        } else {
            xp3_err(xp3_path, e)
        }
    })?;

    if &head[..11] != XP3_MAGIC {
        return Err(VnccError::Extraction(format!("Not a valid XP3 archive: {name_disp}")));
    }

    let mut index_offset = read_u64_le(&head, 11);
    let mut index_bytes: Option<Vec<u8>> = None;

    for _ in 0..4 {
        if index_offset >= file_size {
            return Err(VnccError::Extraction(format!(
                "XP3 index offset out of bounds in {name_disp}"
            )));
        }
        fh.seek(SeekFrom::Start(index_offset))
            .map_err(|e| xp3_err(xp3_path, e))?;
        let mut flag_b = [0u8; 1];
        if fh.read(&mut flag_b).map_err(|e| xp3_err(xp3_path, e))? == 0 {
            return Err(VnccError::Extraction(format!(
                "Unexpected EOF reading XP3 index in {name_disp}"
            )));
        }
        let flag = flag_b[0];
        if flag == 0x80 {
            let mut cont = [0u8; 16];
            fh.read_exact(&mut cont).map_err(|e| xp3_err(xp3_path, e))?;
            index_offset = read_u64_le(&cont, 8);
            continue;
        }
        if flag == 0x00 {
            let mut sz_b = [0u8; 8];
            fh.read_exact(&mut sz_b).map_err(|e| xp3_err(xp3_path, e))?;
            let raw_size = read_u64_le(&sz_b, 0) as usize;
            let mut raw = vec![0u8; raw_size];
            fh.read_exact(&mut raw).map_err(|e| xp3_err(xp3_path, e))?;
            index_bytes = Some(raw);
            break;
        }
        if flag == 0x01 {
            let mut sizes = [0u8; 16];
            fh.read_exact(&mut sizes).map_err(|e| xp3_err(xp3_path, e))?;
            let comp_size = read_u64_le(&sizes, 0) as usize;
            let mut comp = vec![0u8; comp_size];
            fh.read_exact(&mut comp).map_err(|e| xp3_err(xp3_path, e))?;
            let dec = zlib_decompress(&comp).map_err(|e| xp3_err(xp3_path, e))?;
            index_bytes = Some(dec);
            break;
        }
        return Err(VnccError::Extraction(format!(
            "Unsupported XP3 index flag {flag:#x} in {name_disp}; archive header may be obfuscated (extract with GARbro/KrkrExtract and use --from-extracted)."
        )));
    }

    let Some(idx_buf) = index_bytes else {
        return Err(VnccError::Extraction(format!("XP3 index chain too deep in {name_disp}")));
    };

    let mut entries = Vec::new();
    let mut pos = 0usize;
    let total_len = idx_buf.len();

    while pos + 12 <= total_len {
        let chunk_id = &idx_buf[pos..pos + 4];
        let chunk_size = read_u64_le(&idx_buf, pos + 4) as usize;
        pos += 12;
        let Some(chunk_end) = pos.checked_add(chunk_size) else {
            break;
        };
        if chunk_end > total_len {
            break;
        }

        if chunk_id == b"File" {
            let mut sub_pos = pos;
            let mut name = String::new();
            let mut flags = 0u32;
            let mut orig_size = 0u64;
            let mut arch_size = 0u64;
            let mut segments = Vec::new();

            while sub_pos + 12 <= chunk_end {
                let sub_id = &idx_buf[sub_pos..sub_pos + 4];
                let sub_size = read_u64_le(&idx_buf, sub_pos + 4) as usize;
                sub_pos += 12;
                let Some(sub_end) = sub_pos.checked_add(sub_size) else {
                    break;
                };
                if sub_end > chunk_end {
                    break;
                }
                let sub_data = &idx_buf[sub_pos..sub_end];

                if sub_id == b"info" && sub_data.len() >= 22 {
                    flags = read_u32_le(sub_data, 0);
                    orig_size = read_u64_le(sub_data, 4);
                    arch_size = read_u64_le(sub_data, 12);
                    let name_len = read_u16_le(sub_data, 20) as usize;
                    let raw_end = (22 + name_len * 2).min(sub_data.len());
                    if raw_end >= 22 {
                        let units: Vec<u16> = sub_data[22..raw_end]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        name = String::from_utf16_lossy(&units).replace('\\', "/");
                    }
                } else if need_segments && sub_id == b"segm" {
                    let mut off = 0usize;
                    while off + 28 <= sub_data.len() {
                        let s_flags = read_u32_le(sub_data, off);
                        let start = read_u64_le(sub_data, off + 4);
                        let s_orig = read_u64_le(sub_data, off + 12);
                        let s_arch = read_u64_le(sub_data, off + 20);
                        segments.push(Xp3Segment {
                            compressed: (s_flags & 1) != 0,
                            start,
                            orig_size: s_orig,
                            arch_size: s_arch,
                        });
                        off += 28;
                    }
                }
                sub_pos = sub_end;
            }

            if !name.is_empty() {
                entries.push(Xp3Entry {
                    name: name.trim_start_matches('/').to_string(),
                    flags,
                    orig_size,
                    arch_size,
                    segments,
                });
            }
        }
        pos = chunk_end;
    }

    Ok(entries)
}

pub fn xp3_list_names(xp3_path: &Path) -> Vec<String> {
    match read_xp3_entries(xp3_path, false) {
        Ok(entries) => entries.into_iter().map(|e| e.name).collect(),
        Err(_) => Vec::new(),
    }
}

pub fn sort_xp3_archives(mut xp3s: Vec<PathBuf>) -> Vec<PathBuf> {
    xp3s.sort_by_key(|p| {
        let low = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let rank = if PATCH_NUM_RE.is_match(&low) {
            1usize
        } else if low.starts_with("patch") {
            2usize
        } else {
            0usize
        };
        (rank, low)
    });
    xp3s
}

fn looks_like_valid_script(name: &str, payload: &[u8]) -> bool {
    let low = name.to_ascii_lowercase();
    if low.ends_with(".scn") {
        return payload.starts_with(b"PSB\0") || payload.starts_with(b"mdf\0");
    }
    if low.ends_with(".ks")
        || low.ends_with(".tjs")
        || low.ends_with(".txt")
        || low.ends_with(".json")
    {
        if payload.is_empty() {
            return true;
        }
        let sample = decode_bytes(&payload[..payload.len().min(4096)]);
        if sample.is_empty() {
            return true;
        }
        let mut total = 0usize;
        let mut bad = 0usize;
        for ch in sample.chars() {
            total += 1;
            let cp = ch as u32;
            if (cp < 32 && !matches!(ch, '\t' | '\r' | '\n' | '\x0c')) || ch == '\u{FFFD}' {
                bad += 1;
            }
        }
        return total == 0 || (bad as f64 / total as f64) < 0.05;
    }
    true
}

enum DecodedXp3Entry {
    Ok {
        rel_path: String,
        payload: Vec<u8>,
    },
    Encrypted,
}

fn decompress_xp3_matching_entries(
    xp3_path: &Path,
    extensions: &[&str],
) -> Result<(Vec<(String, Vec<u8>)>, usize)> {
    let entries = read_xp3_entries(xp3_path, true)?;
    let xp3_name = xp3_path.file_name().unwrap_or_default().to_string_lossy();

    let matching: Vec<(String, u32, Vec<Xp3Segment>)> = entries
        .into_iter()
        .filter_map(|entry| {
            let low = entry.name.to_ascii_lowercase();
            if !extensions.iter().any(|ext| low.ends_with(ext)) {
                return None;
            }
            let base_name_len = Path::new(&entry.name)
                .file_name()
                .map_or(0, |n| n.to_string_lossy().chars().count());
            if entry.name.contains("$$$") || base_name_len > 180 {
                return None;
            }
            let safe_parts: Vec<&str> = entry
                .name
                .split('/')
                .filter(|p| !p.is_empty() && *p != "." && *p != "..")
                .collect();
            if safe_parts.is_empty() {
                return None;
            }
            Some((safe_parts.join("/"), entry.flags, entry.segments))
        })
        .collect();

    if matching.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let mut fh = File::open(xp3_path)?;
    let mut raw_jobs: Vec<(String, u32, Vec<(bool, Vec<u8>)>)> = Vec::with_capacity(matching.len());
    for (rel_path, flags, segments) in matching {
        let mut seg_bufs = Vec::with_capacity(segments.len());
        for seg in segments {
            fh.seek(SeekFrom::Start(seg.start)).map_err(|e| {
                VnccError::Extraction(format!("Failed reading {rel_path} in {xp3_name}: {e}."))
            })?;
            let mut raw = vec![0u8; seg.arch_size as usize];
            fh.read_exact(&mut raw).map_err(|e| {
                VnccError::Extraction(format!("Failed reading {rel_path} in {xp3_name}: {e}."))
            })?;
            seg_bufs.push((seg.compressed, raw));
        }
        raw_jobs.push((rel_path, flags, seg_bufs));
    }
    drop(fh);

    let decode_one = |(rel_path, flags, segs): &(String, u32, Vec<(bool, Vec<u8>)>)| -> Result<DecodedXp3Entry> {
        let mut payload = Vec::new();
        for (compressed, raw) in segs {
            if *compressed {
                match zlib_decompress(raw) {
                    Ok(dec) => payload.extend_from_slice(&dec),
                    Err(exc) => {
                        if (*flags & 0x8000_0000) != 0 {
                            return Ok(DecodedXp3Entry::Encrypted);
                        }
                        return Err(VnccError::Extraction(format!(
                            "Failed decompressing {rel_path} in {xp3_name}: {exc}. This XP3 may use cxdec/custom encryption—unpack with GARbro or KrkrExtract and use --from-extracted."
                        )));
                    }
                }
            } else {
                payload.extend_from_slice(raw);
            }
        }
        if !looks_like_valid_script(rel_path, &payload) {
            return Ok(DecodedXp3Entry::Encrypted);
        }
        Ok(DecodedXp3Entry::Ok {
            rel_path: rel_path.clone(),
            payload,
        })
    };

    let decoded: Vec<Result<DecodedXp3Entry>> = if raw_jobs.len() >= 4 {
        raw_jobs.par_iter().map(decode_one).collect()
    } else {
        raw_jobs.iter().map(decode_one).collect()
    };

    let mut out = Vec::with_capacity(raw_jobs.len());
    let mut encrypted = 0usize;
    for item in decoded {
        match item? {
            DecodedXp3Entry::Ok { rel_path, payload } => out.push((rel_path, payload)),
            DecodedXp3Entry::Encrypted => encrypted += 1,
        }
    }
    Ok((out, encrypted))
}

/// Extract matching script entries from an XP3 archive directly into memory using
/// parallel decompression.
pub fn extract_xp3_entries_in_memory(
    xp3_path: &Path,
    extensions: &[&str],
) -> Result<(Vec<(String, Vec<u8>)>, usize)> {
    decompress_xp3_matching_entries(xp3_path, extensions)
}

pub fn extract_xp3_scripts(
    xp3_path: &Path,
    dest_dir: &Path,
    extensions: &[&str],
    seen_by_basename: &mut HashMap<String, PathBuf>,
) -> Result<(usize, usize)> {
    let (items, encrypted) = decompress_xp3_matching_entries(xp3_path, extensions)?;
    let mut extracted = 0usize;

    for (rel_path, payload) in items {
        let mut out_path = dest_dir.to_path_buf();
        for part in rel_path.split('/') {
            out_path.push(part);
        }

        let base_key = Path::new(&rel_path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if let Some(prev) = seen_by_basename.get(&base_key) {
            if prev != &out_path && prev.exists() {
                let _ = std::fs::remove_file(prev);
            }
        }
        seen_by_basename.insert(base_key, out_path.clone());

        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, &payload)?;
        extracted += 1;
    }

    Ok((extracted, encrypted))
}

pub fn find_kirikiri_warnings(ctx: &ScanContext, check_pe_cxdec: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    let tpms = ctx.find_by_ext(".tpm");
    if !tpms.is_empty() {
        let names: Vec<String> = tpms
            .iter()
            .take(4)
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned())
            .collect();
        warnings.push(format!(
            "Kirikiri plugin(s) detected ({}); archive may use custom encryption (use KrkrExtract/GARbro + --from-extracted if extraction fails).",
            names.join(", ")
        ));
    }
    if check_pe_cxdec && !ctx.find_pe_markers(&[b"cxdec"]).is_empty() {
        warnings.push(
            "cxdec encryption marker detected; if automatic XP3 extraction fails, dump scripts with KrkrExtract/GARbro and pass --from-extracted."
                .to_string(),
        );
    }
    warnings
}

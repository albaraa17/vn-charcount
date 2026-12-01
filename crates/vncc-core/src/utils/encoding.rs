use std::path::Path;

use encoding_rs::{SHIFT_JIS, UTF_16BE, UTF_16LE, UTF_8};

use crate::error::Result;

fn looks_like_utf16le(data: &[u8]) -> bool {
    if data.len() < 4 || data.len() % 2 != 0 {
        return false;
    }
    let sample_len = data.len().min(4096);
    let sample = &data[..sample_len];
    let pairs = sample.len() / 2;
    if pairs == 0 {
        return false;
    }
    let mut odd_nuls = 0usize;
    let mut even_nuls = 0usize;
    for chunk in sample.chunks_exact(2) {
        if chunk[0] == 0 {
            even_nuls += 1;
        }
        if chunk[1] == 0 {
            odd_nuls += 1;
        }
    }
    let odd_ratio = odd_nuls as f64 / pairs as f64;
    let even_ratio = even_nuls as f64 / pairs as f64;
    odd_ratio > 0.30 && even_ratio < 0.10
}

fn decode_utf16le_bytes(data: &[u8]) -> String {
    let even = &data[..data.len() - (data.len() % 2)];
    let (cow, _) = UTF_16LE.decode_without_bom_handling(even);
    cow.into_owned()
}

fn decode_utf16be_bytes(data: &[u8]) -> String {
    let even = &data[..data.len() - (data.len() % 2)];
    let (cow, _) = UTF_16BE.decode_without_bom_handling(even);
    cow.into_owned()
}

/// Decode raw script bytes using BOMs, BOM-less UTF-16LE heuristic, strict UTF-8, or CP932/Shift_JIS.
pub fn decode_bytes(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if let Some(rest) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16le_bytes(rest);
    }
    if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16be_bytes(rest);
    }

    if looks_like_utf16le(data) {
        return decode_utf16le_bytes(data);
    }

    if let Ok(s) = std::str::from_utf8(data) {
        return s.to_string();
    }

    if let Some(s) = SHIFT_JIS.decode_without_bom_handling_and_without_replacement(data) {
        return s.into_owned();
    }

    let (cow, _) = SHIFT_JIS.decode_without_bom_handling(data);
    cow.into_owned()
}

/// Decode CP932 / Shift_JIS bytes lossily with replacement characters.
pub fn decode_cp932(data: &[u8]) -> String {
    let (cow, _) = SHIFT_JIS.decode_without_bom_handling(data);
    cow.into_owned()
}

/// Decode CP932 / Shift_JIS bytes strictly (returns `None` on invalid sequences).
pub fn decode_cp932_strict(data: &[u8]) -> Option<String> {
    SHIFT_JIS
        .decode_without_bom_handling_and_without_replacement(data)
        .map(|s| s.into_owned())
}

/// Decode UTF-8 lossily (matching `decode('utf-8', errors='replace')`).
pub fn decode_utf8_lossy(data: &[u8]) -> String {
    let (cow, _) = UTF_8.decode_with_bom_removal(data);
    cow.into_owned()
}

/// Read a script file from disk using VN-aware encoding detection.
pub fn read_text_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(decode_bytes(&bytes))
}

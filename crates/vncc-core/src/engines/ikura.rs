use rayon::prelude::*;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, UnitKind};
use crate::utils::encoding::decode_cp932;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const MPX_MAGIC: &[u8; 8] = b"SM2MPX10";
const SECRETFILTER_TRAILER: &[u8; 16] = b"SECRETFILTER100a";

const SKIP_DETECT_EXTS: &[&str] = &[
    ".mpg", ".mpeg", ".mp4", ".avi", ".wmv", ".mkv", ".png", ".jpg", ".jpeg", ".bmp", ".gif",
    ".webp", ".ggd", ".ogg", ".wav", ".mp3", ".wma", ".exe", ".dll", ".txt", ".ini", ".hlp",
    ".cnt", ".sav", ".suf", ".reg", ".bin", ".log",
];

const SYSTEM_ISF_STEMS: &[&str] = &[
    "bgmload", "bgmmode", "cglib", "cgmode", "init", "load", "seload", "sexmode", "staff",
    "start", "tcg", "title",
];

pub const ROR2_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = (b >> 2) | (b << 6);
        i += 1;
    }
    t
};

#[inline]
fn is_alnum36(b: u8) -> bool {
    b.is_ascii_digit() || b.is_ascii_uppercase()
}

fn is_complete_alpha36(slice: &[u8]) -> bool {
    if slice.len() != 36 {
        return false;
    }
    let mut seen = [false; 36];
    for &b in slice {
        let idx = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'A'..=b'Z' => 10 + (b - b'A') as usize,
            _ => return false,
        };
        if seen[idx] {
            return false;
        }
        seen[idx] = true;
    }
    true
}

/// Locate the 2048-byte `SECRETFILTER100a` key table and 36-char permutation in a game EXE.
pub fn extract_secretfilter_key_from_exe(exe_path: &Path) -> Option<(Vec<u8>, Vec<u8>)> {
    let blob = std::fs::read(exe_path).ok()?;
    let mut i = 0usize;
    while i + 2048 <= blob.len() {
        if let Some(bad) = blob[i..i + 2048].iter().rposition(|&b| !is_alnum36(b)) {
            i += bad + 1;
            continue;
        }
        let end = i + 2048;
        let tail = &blob[end..(end + 48).min(blob.len())];
        let mut idx = 0usize;
        while idx < tail.len() && tail[idx] == 0 {
            idx += 1;
        }
        if idx + 36 <= tail.len() {
            let alpha36 = &tail[idx..idx + 36];
            if is_complete_alpha36(alpha36) {
                return Some((blob[i..end].to_vec(), alpha36.to_vec()));
            }
        }
        i += 2048;
    }
    None
}

fn parse_hex_ascii(bs: &[u8]) -> usize {
    let mut val = 0usize;
    for &c in bs {
        match c {
            b'0'..=b'9' => val = (val << 4) + (c - b'0') as usize,
            b'A'..=b'F' | b'a'..=b'f' => {
                val = (val << 4) + ((c.to_ascii_uppercase() - b'A') + 10) as usize;
            }
            b'G'..=b'Z' | b'g'..=b'z' => {
                val = (val << 4) + ((c.to_ascii_uppercase() - b'A') + 10) as usize;
            }
            _ => {}
        }
    }
    val
}

/// Decrypt a `SECRETFILTER100a` IKURA payload using `(tbl, alpha36)` from the game EXE.
pub fn decrypt_secretfilter100a(raw: &[u8], tbl: &[u8], alpha36: &[u8]) -> Result<Vec<u8>> {
    if !raw.ends_with(SECRETFILTER_TRAILER) {
        return Ok(raw.to_vec());
    }
    if tbl.len() < 0x520 || alpha36.len() != 36 {
        return Err(VnccError::Extraction(
            "Invalid SECRETFILTER100a key table or alphabet.".to_string(),
        ));
    }

    let mut inv36 = [0usize; 256];
    for (i, &b) in alpha36.iter().enumerate() {
        inv36[b as usize] = i;
        if b.is_ascii_uppercase() {
            inv36[(b + 32) as usize] = i;
        }
    }

    let len_bytes = [
        alpha36[(inv36[tbl[0x500] as usize] + 36 - inv36[tbl[0x100] as usize]) % 36],
        alpha36[(inv36[tbl[0x501] as usize] + 36 - inv36[tbl[0x101] as usize]) % 36],
    ];
    let seed_len = parse_hex_ascii(&len_bytes);
    if !(1..=16).contains(&seed_len) {
        return Err(VnccError::Extraction(format!(
            "Invalid SECRETFILTER100a seed length: {seed_len}"
        )));
    }

    let mut kb = vec![0u8; seed_len];
    for i in 0..seed_len {
        let s_i = alpha36[(inv36[tbl[0x510 + i] as usize] + 36 - inv36[tbl[0x110 + i] as usize]) % 36];
        kb[i] = alpha36[(inv36[s_i as usize] + inv36[tbl[i] as usize]) % 36];
    }

    let mut body = raw[..raw.len() - SECRETFILTER_TRAILER.len()].to_vec();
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
    Ok(body)
}

pub fn unpack_sm2mpx10_isf(
    arc_path: &Path,
    dest_dir: &Path,
    key_info: Option<&(Vec<u8>, Vec<u8>)>,
) -> Result<usize> {
    let file_size = arc_path.metadata()?.len() as usize;
    if file_size < 32 {
        return Ok(0);
    }

    let mut fh = File::open(arc_path)?;
    let mut hdr = [0u8; 32];
    fh.read_exact(&mut hdr)?;
    if !hdr.starts_with(MPX_MAGIC) {
        return Ok(0);
    }

    let count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if count == 0 || 32usize.saturating_add(count.saturating_mul(20)) > file_size {
        return Ok(0);
    }

    let mut table = vec![0u8; count * 20];
    fh.read_exact(&mut table)?;

    let mut extracted = 0usize;
    for i in 0..count {
        let pos = i * 20;
        let raw_name = table[pos..pos + 12].split(|&b| b == 0).next().unwrap_or(&[]);
        let name = decode_cp932(raw_name)
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if name.is_empty() || !name.to_ascii_lowercase().ends_with(".isf") {
            continue;
        }
        let rel_off =
            u32::from_le_bytes([table[pos + 12], table[pos + 13], table[pos + 14], table[pos + 15]])
                as usize;
        let size =
            u32::from_le_bytes([table[pos + 16], table[pos + 17], table[pos + 18], table[pos + 19]])
                as usize;
        if size == 0 || rel_off.checked_add(size).is_none_or(|end| end > file_size) {
            continue;
        }
        let safe_parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }

        fh.seek(SeekFrom::Start(rel_off as u64))?;
        let mut payload = vec![0u8; size];
        fh.read_exact(&mut payload)?;
        if let Some((tbl, alpha36)) = key_info {
            if payload.ends_with(SECRETFILTER_TRAILER) {
                payload = decrypt_secretfilter100a(&payload, tbl, alpha36)?;
            }
        }

        let mut out_path = dest_dir.to_path_buf();
        for p in safe_parts {
            out_path.push(p);
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, payload)?;
        extracted += 1;
    }

    Ok(extracted)
}

fn count_pairs(buf: &[u8], pat: &[u8; 2]) -> usize {
    buf.windows(2).filter(|w| *w == pat).count()
}

fn decode_isf_code(data: &[u8]) -> Vec<u8> {
    let hdr_off = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let ver = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let code_raw = if (8..data.len()).contains(&hdr_off) {
        &data[hdr_off..]
    } else {
        data
    };
    let rotated: Vec<u8> = code_raw.iter().map(|&b| ROR2_TABLE[b as usize]).collect();
    if ver == 0x9795 {
        return rotated;
    }
    let rot_hits = count_pairs(&rotated, b"\x03\xff") + count_pairs(&rotated, b"\x06\xff");
    let raw_hits = count_pairs(code_raw, b"\x03\xff") + count_pairs(code_raw, b"\x06\xff");
    if rot_hits > raw_hits {
        rotated
    } else {
        code_raw.to_vec()
    }
}

pub fn parse_isf_bytes(
    data: &[u8],
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    warnings: &mut Vec<String>,
) -> bool {
    if data.ends_with(SECRETFILTER_TRAILER) {
        warnings.push(format!(
            "{rel}: encrypted with SECRETFILTER100a; provide the matching game .exe to extract key table."
        ));
        return false;
    }
    if data.len() < 12 {
        return false;
    }

    let code = decode_isf_code(data);
    let stem_low = Path::new(rel)
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let extra = is_extra_script(rel) || SYSTEM_ISF_STEMS.contains(&stem_low.as_str());
    let n = code.len();
    let mut pos = 0usize;

    while pos + 5 < n {
        let op = code[pos];
        if op == 0x2B || op == 0xD6 {
            let b1 = code[pos + 1];
            let (blen, hdr_sz) = if (b1 & 0x80) != 0 {
                if pos + 6 > n || code[pos + 3] != 0x00 {
                    pos += 1;
                    continue;
                }
                ((((b1 & 0x7F) as usize) << 8) | (code[pos + 2] as usize), 4usize)
            } else {
                if code[pos + 2] != 0x00 {
                    pos += 1;
                    continue;
                }
                (b1 as usize, 3usize)
            };

            if (hdr_sz + 3..=4096).contains(&blen)
                && pos + blen <= n
                && code[pos + blen - 1] == 0x00
            {
                let inner = &code[pos + hdr_sz..pos + blen - 1];
                if !inner.is_empty()
                    && (inner[0] <= 0x10 || inner[0] == 0xFF)
                    && inner.contains(&0xFF)
                {
                    let mut seg_pos = 0usize;
                    let mut parts = Vec::new();
                    let mut has_speaker = false;
                    let mut ok = true;
                    while seg_pos < inner.len() {
                        let b = inner[seg_pos];
                        if b == 0xFF {
                            let Some(rel_end) = inner[seg_pos + 1..].iter().position(|&x| x == 0)
                            else {
                                ok = false;
                                break;
                            };
                            let end = seg_pos + 1 + rel_end;
                            parts.push(decode_cp932(&inner[seg_pos + 1..end]));
                            seg_pos = end + 1;
                        } else if b == 0x04 {
                            has_speaker = true;
                            seg_pos += 2;
                        } else if b == 0x0A {
                            seg_pos += 3;
                        } else {
                            seg_pos += 1;
                        }
                    }

                    if ok && !parts.is_empty() {
                        let txt = parts.concat();
                        if !txt.is_empty() && has_japanese(&txt) {
                            let kind = classify_text_kind(&txt, None, has_speaker);
                            units.push(ScriptUnit::ja(rel, kind, txt).with_extra(extra));
                        }
                        pos += blen;
                        continue;
                    }
                }
            }
        } else if op == 0x15 && pos + 20 < n {
            let blen = u16::from_le_bytes([code[pos + 1], code[pos + 2]]) as usize;
            let idx_b = code[pos + 3];
            if (22..=256).contains(&blen) && idx_b <= 32 && pos + blen <= n {
                let x = u32::from_le_bytes([code[pos + 4], code[pos + 5], code[pos + 6], code[pos + 7]]);
                let y = u32::from_le_bytes([code[pos + 8], code[pos + 9], code[pos + 10], code[pos + 11]]);
                let w = u32::from_le_bytes([code[pos + 12], code[pos + 13], code[pos + 14], code[pos + 15]]);
                let h = u32::from_le_bytes([code[pos + 16], code[pos + 17], code[pos + 18], code[pos + 19]]);
                if x <= 1024 && y <= 1024 && (16..=1024).contains(&w) && (8..=200).contains(&h) {
                    let raw_txt = &code[pos + 20..pos + blen];
                    if !raw_txt.contains(&0) {
                        if let Some(txt) = crate::utils::encoding::decode_cp932_strict(raw_txt) {
                            let has_fullwidth = txt
                                .chars()
                                .any(|ch| ('\u{FF10}'..='\u{FF5A}').contains(&ch));
                            if !txt.is_empty() && (has_japanese(&txt) || has_fullwidth) {
                                units.push(
                                    ScriptUnit::ja(rel, UnitKind::Choice, txt).with_extra(extra),
                                );
                                pos += blen;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }

    true
}

fn archive_sort_key(path: &Path) -> (usize, String) {
    let low_name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if low_name == "isf" {
        return (0, low_name);
    }
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    if matches!(ext.as_str(), "" | ".mpx" | ".isf" | ".pak" | ".dat" | ".arc") {
        (1, low_name)
    } else {
        (2, low_name)
    }
}

fn find_game_key_info(ctx: &ScanContext) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut exes: Vec<PathBuf> = ctx
        .exe_files
        .iter()
        .filter(|rel| rel.to_ascii_lowercase().ends_with(".exe"))
        .map(|rel| ctx.root.join(rel))
        .collect();
    exes.sort_by_key(|p| {
        let not_top = usize::from(p.parent() != Some(ctx.root.as_path()));
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        (not_top, name)
    });
    for exe in exes {
        if let Some(info) = extract_secretfilter_key_from_exe(&exe) {
            return Some(info);
        }
    }
    None
}

pub struct IkuraPlugin;

impl EnginePlugin for IkuraPlugin {
    fn engine_id(&self) -> &'static str {
        "ikura"
    }

    fn display_name(&self) -> &'static str {
        "IKURA GDL (D.O. / SM2MPX10)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let mut top_candidates: Vec<PathBuf> = ctx
            .rel_files
            .iter()
            .filter(|rel| {
                if rel.contains('/') {
                    return false;
                }
                let ext = Path::new(rel)
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
                    .unwrap_or_default();
                !SKIP_DETECT_EXTS.contains(&ext.as_str())
            })
            .map(|rel| ctx.root.join(rel))
            .collect();
        top_candidates.sort_by_key(|p| archive_sort_key(p));

        for cand in top_candidates {
            if ctx.peek_magic(&cand, MPX_MAGIC.len()).as_slice() == MPX_MAGIC {
                let name = cand.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.97,
                    reason: format!("Found IKURA SM2MPX10 archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }

        if !ctx.find_by_ext(".isf").is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.88,
                reason: "Found IKURA .isf script files".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("isf"))
        })
        .is_empty()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let key_info = find_game_key_info(&ctx);

        let mut top_candidates: Vec<PathBuf> = ctx
            .rel_files
            .iter()
            .filter(|rel| {
                if rel.contains('/') {
                    return false;
                }
                let ext = Path::new(rel)
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
                    .unwrap_or_default();
                !SKIP_DETECT_EXTS.contains(&ext.as_str())
            })
            .map(|rel| ctx.root.join(rel))
            .collect();
        top_candidates.sort_by_key(|p| archive_sort_key(p));

        let mut extracted = 0usize;
        for cand in top_candidates {
            if ctx.peek_magic(&cand, MPX_MAGIC.len()).as_slice() == MPX_MAGIC {
                extracted += unpack_sm2mpx10_isf(&cand, work_dir, key_info.as_ref())?;
            }
        }

        if extracted == 0 {
            let mut nested_mpx: Vec<PathBuf> = ctx
                .rel_files
                .iter()
                .filter(|rel| {
                    rel.contains('/') && rel.to_ascii_lowercase().ends_with(".mpx")
                })
                .map(|rel| ctx.root.join(rel))
                .collect();
            nested_mpx.sort_by_key(|p| archive_sort_key(p));
            for cand in nested_mpx {
                if ctx.peek_magic(&cand, MPX_MAGIC.len()).as_slice() == MPX_MAGIC {
                    extracted += unpack_sm2mpx10_isf(&cand, work_dir, key_info.as_ref())?;
                }
            }
        }

        if extracted > 0 {
            return Ok(work_dir.to_path_buf());
        }

        let mut loose_isfs = ctx.find_by_ext(".isf");
        loose_isfs.sort();
        if !loose_isfs.is_empty() {
            for isf in loose_isfs {
                let mut raw = std::fs::read(&isf)?;
                if let Some((tbl, alpha36)) = key_info.as_ref() {
                    if raw.ends_with(SECRETFILTER_TRAILER) {
                        raw = decrypt_secretfilter100a(&raw, tbl, alpha36)?;
                    }
                }
                let rel = isf.strip_prefix(&ctx.root).unwrap_or(&isf);
                let out_path = work_dir.join(rel);
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, raw)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        Err(VnccError::Extraction(format!(
            "No .isf scripts extracted from SM2MPX10 archives in {}.",
            game_dir.display()
        )))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let isf_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("isf"))
        });
        if isf_files.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No .isf files found in {}",
                script_dir.display()
            )));
        }

        let jobs: Vec<(PathBuf, String)> = isf_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(isf, rel): &(PathBuf, String)| -> std::result::Result<(bool, Vec<ScriptUnit>, Vec<String>), String> {
            let raw = std::fs::read(isf).map_err(|e| format!("Failed reading {rel}: {e}"))?;
            let mut u = Vec::new();
            let mut w = Vec::new();
            let ok = parse_isf_bytes(&raw, rel, &mut u, &mut w);
            Ok((ok, u, w))
        };

        let results: Vec<_> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        let skipped = Vec::new();
        let mut warnings = Vec::new();
        let mut parsed_any = false;
        for res in results {
            match res {
                Ok((ok, u, w)) => {
                    if ok {
                        parsed_any = true;
                    }
                    units.extend(u);
                    warnings.extend(w);
                }
                Err(msg) => warnings.push(msg),
            }
        }

        if !parsed_any && !warnings.is_empty() {
            return Err(VnccError::Extraction(warnings[0].clone()));
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }
}

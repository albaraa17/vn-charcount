use rayon::prelude::*;
use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const ARC_V2_MAGIC: &[u8; 16] = b"MajiroArcV2.000\0";
const ARC_V3_MAGIC: &[u8; 16] = b"MajiroArcV3.000\0";
const MJO_PLAIN_MAGIC: &[u8; 16] = b"MajiroObjV1.000\0";
const MJO_XOR_MAGIC: &[u8; 16] = b"MajiroObjX1.000\0";

static SPEAKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static INLINE_SPEAKER_QUOTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^([^\s「」『』（）()【】]{1,12})([「『（].*)$").unwrap());

static MAJIRO_XOR_KEY: LazyLock<[u8; 1024]> = LazyLock::new(|| {
    let mut key = [0u8; 1024];
    for i in 0..256usize {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
        key[i * 4..i * 4 + 4].copy_from_slice(&c.to_le_bytes());
    }
    key
});

/// Expose the deterministic 1024-byte Majiro CRC32 XOR key (also used by tests).
pub fn majiro_xor_key() -> &'static [u8; 1024] {
    &MAJIRO_XOR_KEY
}

fn is_non_speaker_char(ch: char) -> bool {
    matches!(
        ch,
        '_' | '/' | '\\' | '=' | ';' | ':' | '、' | '。' | '「' | '」' | '『' | '』' | '\n' | '\r' | '\t'
    )
}

fn is_non_speaker_start(s: &str) -> bool {
    matches!(
        s.chars().next(),
        Some('「' | '『' | '（' | '(' | '[' | '@' | '#' | '/' | '\\')
    )
}

fn ends_like_sentence(s: &str) -> bool {
    matches!(
        s.chars().last(),
        Some('。' | '！' | '？' | '…' | '」' | '』' | '）' | ')')
    )
}

fn is_plausible_majiro_speaker(s: &str) -> bool {
    if s.is_empty() || s.chars().count() > 20 {
        return false;
    }
    if is_non_speaker_start(s) {
        return false;
    }
    if s.chars().any(is_non_speaker_char) {
        return false;
    }
    if ends_like_sentence(s) && !s.chars().all(|ch| matches!(ch, '？' | '?')) {
        return false;
    }
    true
}

fn read_majiro_arc_entries_in_memory(arc_path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let arc_name = arc_path.file_name().unwrap_or_default().to_string_lossy();
    let file_size = arc_path.metadata()?.len() as usize;
    if file_size < 28 {
        return Err(VnccError::Extraction(format!(
            "Truncated Majiro archive: {arc_name}"
        )));
    }

    let mut fh = File::open(arc_path)?;
    let mut hdr = [0u8; 28];
    fh.read_exact(&mut hdr)?;

    let (is_v3, entry_size) = if &hdr[..16] == ARC_V3_MAGIC {
        (true, 16usize)
    } else if &hdr[..16] == ARC_V2_MAGIC {
        (false, 12usize)
    } else {
        return Err(VnccError::Extraction(format!(
            "Unsupported Majiro archive header in {arc_name}"
        )));
    };

    let count = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
    let names_off = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
    let data_off = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as usize;
    if count > 200_000 || data_off > file_size || names_off > data_off {
        return Err(VnccError::Extraction(format!(
            "Corrupt Majiro archive table in {arc_name}"
        )));
    }

    let table_len = count.saturating_mul(entry_size);
    if 28 + table_len > file_size {
        return Err(VnccError::Extraction(format!(
            "Truncated Majiro archive table in {arc_name}"
        )));
    }
    let mut table_bytes = vec![0u8; table_len];
    fh.read_exact(&mut table_bytes)?;

    fh.seek(SeekFrom::Start(names_off as u64))?;
    let mut names_bytes = vec![0u8; data_off - names_off];
    fh.read_exact(&mut names_bytes)?;

    let raw_names: Vec<&[u8]> = names_bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .collect();

    let mut out = Vec::new();
    for i in 0..count.min(raw_names.len()) {
        let name = decode_bytes(raw_names[i])
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if !name.to_ascii_lowercase().ends_with(".mjo") {
            continue;
        }
        let epos = i * entry_size;
        let (off, sz) = if is_v3 {
            let off = u32::from_le_bytes([
                table_bytes[epos + 8],
                table_bytes[epos + 9],
                table_bytes[epos + 10],
                table_bytes[epos + 11],
            ]) as usize;
            let sz = u32::from_le_bytes([
                table_bytes[epos + 12],
                table_bytes[epos + 13],
                table_bytes[epos + 14],
                table_bytes[epos + 15],
            ]) as usize;
            (off, sz)
        } else {
            let off = u32::from_le_bytes([
                table_bytes[epos + 4],
                table_bytes[epos + 5],
                table_bytes[epos + 6],
                table_bytes[epos + 7],
            ]) as usize;
            let sz = u32::from_le_bytes([
                table_bytes[epos + 8],
                table_bytes[epos + 9],
                table_bytes[epos + 10],
                table_bytes[epos + 11],
            ]) as usize;
            (off, sz)
        };

        if off.checked_add(sz).is_none_or(|end| end > file_size) {
            continue;
        }
        let safe_parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }

        fh.seek(SeekFrom::Start(off as u64))?;
        let mut payload = vec![0u8; sz];
        fh.read_exact(&mut payload)?;
        out.push((safe_parts.join("/"), payload));
    }

    Ok(out)
}

fn unpack_majiro_arc(arc_path: &Path, dest_dir: &Path) -> Result<usize> {
    let entries = read_majiro_arc_entries_in_memory(arc_path)?;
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

fn parse_mjo_bytes(
    data: &[u8],
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    if data.len() < 32 {
        return;
    }
    let magic = &data[..16];
    if magic != MJO_PLAIN_MAGIC && magic != MJO_XOR_MAGIC {
        return;
    }

    let extra = is_extra_script(rel);
    let ent_cnt = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
    let pos = 28usize.saturating_add(ent_cnt.saturating_mul(8));
    if pos + 4 > data.len() {
        return;
    }
    let bc_size = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
    let bc_end = (pos + 4).saturating_add(bc_size).min(data.len());
    let bc_raw = &data[pos + 4..bc_end];

    let decrypted: Vec<u8>;
    let bc: &[u8] = if magic == MJO_XOR_MAGIC {
        let key = majiro_xor_key();
        decrypted = bc_raw
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i & 1023])
            .collect();
        &decrypted
    } else {
        bc_raw
    };

    let mut text_buf: Vec<String> = Vec::new();
    let mut candidate_speaker: Option<String> = None;
    let mut last_unused_jp: Option<String> = None;
    let mut active_quote: Option<char> = None;
    let mut active_quote_speaker: Option<String> = None;
    let mut active_quote_lines: usize = 0;

    let emit_speaker = |spk: &str, units: &mut Vec<ScriptUnit>| {
        if !spk.is_empty() {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, spk.to_string())
                    .with_speaker(Some(spk.to_string()))
                    .with_extra(extra),
            );
        }
    };

    let flush_text = |text_buf: &mut Vec<String>,
                          candidate_speaker: &mut Option<String>,
                          last_unused_jp: &mut Option<String>,
                          active_quote: &mut Option<char>,
                          active_quote_speaker: &mut Option<String>,
                          active_quote_lines: &mut usize,
                          units: &mut Vec<ScriptUnit>| {
        let joined = text_buf.join("").replace("\\n", "\n");
        let joined = joined.trim().to_string();
        text_buf.clear();
        if joined.is_empty() || !has_japanese(&joined) {
            return;
        }

        if let Some(caps) = SPEAKER_RE.captures(&joined) {
            let spk = caps[1].trim().to_string();
            let rest = caps[2].trim().to_string();
            emit_speaker(&spk, units);
            if !rest.is_empty() && has_japanese(&rest) {
                let spk_opt = if spk.is_empty() { None } else { Some(spk.clone()) };
                let opens_multiline = rest.starts_with('「') && !rest.contains('」');
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                        .with_speaker(spk_opt.clone())
                        .with_extra(extra),
                );
                if opens_multiline {
                    *active_quote = Some('」');
                    *active_quote_speaker = spk_opt;
                    *active_quote_lines = 1;
                } else {
                    *active_quote = None;
                    *active_quote_speaker = None;
                    *active_quote_lines = 0;
                }
            } else {
                *active_quote = None;
                *active_quote_speaker = None;
                *active_quote_lines = 0;
            }
            *candidate_speaker = None;
            *last_unused_jp = None;
            return;
        }

        if let Some(caps) = INLINE_SPEAKER_QUOTE_RE.captures(&joined) {
            let spk = caps[1].trim().to_string();
            let rest = caps[2].trim().to_string();
            if is_plausible_majiro_speaker(&spk) && classify_text_kind(&rest, None, false) == UnitKind::Dialogue {
                emit_speaker(&spk, units);
                let opens_multiline = rest.starts_with('「') && !rest.contains('」');
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
                *candidate_speaker = None;
                *last_unused_jp = None;
                if opens_multiline {
                    *active_quote = Some('」');
                    *active_quote_speaker = Some(spk);
                    *active_quote_lines = 1;
                } else {
                    *active_quote = None;
                    *active_quote_speaker = None;
                    *active_quote_lines = 0;
                }
                return;
            }
        }

        if let Some(qch) = *active_quote {
            if candidate_speaker.is_some() || *active_quote_lines >= 6 {
                *active_quote = None;
                *active_quote_speaker = None;
                *active_quote_lines = 0;
            } else {
                let closes = joined.contains(qch);
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, joined)
                        .with_speaker(active_quote_speaker.clone())
                        .with_extra(extra),
                );
                *active_quote_lines += 1;
                if closes {
                    *active_quote = None;
                    *active_quote_speaker = None;
                    *active_quote_lines = 0;
                }
                return;
            }
        }

        let spk = candidate_speaker.take();
        if let Some(ref s) = spk {
            emit_speaker(s, units);
            *last_unused_jp = None;
        }
        let kind = classify_text_kind(&joined, spk.as_deref(), false);
        let opens_multiline = joined.starts_with('「') && !joined.contains('」');
        units.push(
            ScriptUnit::ja(rel, kind, joined)
                .with_speaker(spk.clone())
                .with_extra(extra),
        );
        if opens_multiline {
            *active_quote = Some('」');
            *active_quote_speaker = spk;
            *active_quote_lines = 1;
        }
    };

    let mut i = 0usize;
    let n = bc.len();
    while i + 2 <= n {
        let op = u16::from_le_bytes([bc[i], bc[i + 1]]);
        i += 2;

        match op {
            0x0840 => {
                if i + 2 > n {
                    break;
                }
                let slen = u16::from_le_bytes([bc[i], bc[i + 1]]) as usize;
                i += 2;
                let end = i.saturating_add(slen).min(n);
                let slice = &bc[i..end];
                let raw_s = slice.split(|&b| b == 0).next().unwrap_or(&[]);
                i = end;
                text_buf.push(decode_cp932(raw_s));
            }
            0x0841 => {
                flush_text(
                    &mut text_buf,
                    &mut candidate_speaker,
                    &mut last_unused_jp,
                    &mut active_quote,
                    &mut active_quote_speaker,
                    &mut active_quote_lines,
                    units,
                );
            }
            0x0842 => {
                if i + 2 > n {
                    break;
                }
                let slen = u16::from_le_bytes([bc[i], bc[i + 1]]) as usize;
                i = (i + 2).saturating_add(slen);
                flush_text(
                    &mut text_buf,
                    &mut candidate_speaker,
                    &mut last_unused_jp,
                    &mut active_quote,
                    &mut active_quote_speaker,
                    &mut active_quote_lines,
                    units,
                );
            }
            0x0801 => {
                if i + 2 > n {
                    break;
                }
                let slen = u16::from_le_bytes([bc[i], bc[i + 1]]) as usize;
                i += 2;
                let end = i.saturating_add(slen).min(n);
                let slice = &bc[i..end];
                let raw_s = slice.split(|&b| b == 0).next().unwrap_or(&[]);
                i = end;
                let s = decode_cp932(raw_s).trim().to_string();
                if !s.is_empty() && has_japanese(&s) {
                    if let Some(unused) = last_unused_jp.take() {
                        skipped.push(SkippedUnit {
                            source_file: rel.to_string(),
                            text: unused,
                            reason: "majiro_ldstr".to_string(),
                        });
                    }
                    if is_plausible_majiro_speaker(&s) {
                        candidate_speaker = Some(s);
                        last_unused_jp = None;
                    } else {
                        candidate_speaker = None;
                        last_unused_jp = Some(s);
                    }
                }
            }
            0x0800 | 0x0803 | 0x082C..=0x0833 | 0x0837..=0x0839 | 0x083B => i += 4,
            0x080F | 0x0810 => i += 10,
            0x0802 | 0x0834 | 0x0835 => i += 6,
            0x0829 | 0x0836 | 0x083A => i += 2,
            0x0850 => {
                if i + 2 > n {
                    break;
                }
                let cnt_sw = u16::from_le_bytes([bc[i], bc[i + 1]]) as usize;
                i = (i + 2).saturating_add(cnt_sw * 4);
            }
            _ => {}
        }
    }

    flush_text(
        &mut text_buf,
        &mut candidate_speaker,
        &mut last_unused_jp,
        &mut active_quote,
        &mut active_quote_speaker,
        &mut active_quote_lines,
        units,
    );
    if let Some(unused) = last_unused_jp {
        skipped.push(SkippedUnit {
            source_file: rel.to_string(),
            text: unused,
            reason: "majiro_ldstr".to_string(),
        });
    }
}

pub struct MajiroPlugin;

impl EnginePlugin for MajiroPlugin {
    fn engine_id(&self) -> &'static str {
        "majiro"
    }

    fn display_name(&self) -> &'static str {
        "Majiro Script Engine"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for arc in ctx.find_by_ext(".arc") {
            let magic = ctx.peek_magic(&arc, 16);
            if magic.as_slice() == ARC_V2_MAGIC || magic.as_slice() == ARC_V3_MAGIC {
                let name = arc.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.96,
                    reason: format!("Found Majiro archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        for mss in ctx.find_by_ext(".mss") {
            if ctx.peek_magic(&mss, 10).starts_with(b"MajiroSysV") {
                let name = mss.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.92,
                    reason: format!("Found Majiro system file ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let mjos = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("mjo"))
        });
        for mjo in mjos.into_iter().take(15) {
            if let Ok(mut fh) = File::open(&mjo) {
                let mut magic = [0u8; 16];
                if fh.read_exact(&mut magic).is_ok()
                    && (&magic == MJO_PLAIN_MAGIC || &magic == MJO_XOR_MAGIC)
                {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut extracted_total = 0usize;
        let mut arcs = ctx.find_by_ext(".arc");
        arcs.sort();
        for arc in arcs {
            let magic = ctx.peek_magic(&arc, 16);
            if magic.as_slice() == ARC_V2_MAGIC || magic.as_slice() == ARC_V3_MAGIC {
                let rel_parent = arc
                    .strip_prefix(&ctx.root)
                    .ok()
                    .and_then(|r| r.parent())
                    .unwrap_or_else(|| Path::new(""));
                let sub_dest = if rel_parent.as_os_str().is_empty() {
                    work_dir.to_path_buf()
                } else {
                    work_dir.join(rel_parent)
                };
                extracted_total += unpack_majiro_arc(&arc, &sub_dest)?;
            }
        }

        for mjo in ctx.find_by_ext(".mjo") {
            let rel = mjo.strip_prefix(&ctx.root).unwrap_or(&mjo);
            let dst = work_dir.join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&mjo, &dst)?;
            extracted_total += 1;
        }

        if extracted_total == 0 {
            return Err(VnccError::Extraction(format!(
                "No Majiro .mjo scripts extracted from {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let mjos = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("mjo"))
        });
        if mjos.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No .mjo files found in {}",
                script_dir.display()
            )));
        }

        let jobs: Vec<(PathBuf, String)> = mjos
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(mjo, rel): &(PathBuf, String)| -> Result<(Vec<ScriptUnit>, Vec<SkippedUnit>)> {
            let bytes = std::fs::read(mjo)?;
            let mut u = Vec::new();
            let mut s = Vec::new();
            parse_mjo_bytes(&bytes, rel, &mut u, &mut s);
            Ok((u, s))
        };

        let results: Vec<Result<_>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for res in results {
            let (u, s) = res?;
            units.extend(u);
            skipped.extend(s);
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let mut extracted_total = 0usize;
        let mut entries_map: std::collections::HashMap<String, (String, Vec<u8>)> =
            std::collections::HashMap::new();

        let mut arcs = ctx.find_by_ext(".arc");
        arcs.sort();
        for arc in arcs {
            let magic = ctx.peek_magic(&arc, 16);
            if magic.as_slice() == ARC_V2_MAGIC || magic.as_slice() == ARC_V3_MAGIC {
                let rel_parent = arc
                    .strip_prefix(&ctx.root)
                    .ok()
                    .and_then(|r| r.parent())
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                let Ok(items) = read_majiro_arc_entries_in_memory(&arc) else {
                    return None;
                };
                for (entry_rel, payload) in items {
                    let full_rel = if rel_parent.is_empty() {
                        entry_rel
                    } else {
                        format!("{rel_parent}/{entry_rel}")
                    };
                    extracted_total += 1;
                    entries_map.insert(full_rel.to_ascii_lowercase(), (full_rel, payload));
                }
            }
        }

        for mjo in ctx.find_by_ext(".mjo") {
            let Ok(payload) = std::fs::read(&mjo) else {
                return None;
            };
            let rel = rel_posix(&ctx.root, &mjo);
            extracted_total += 1;
            entries_map.insert(rel.to_ascii_lowercase(), (rel, payload));
        }

        if extracted_total == 0 {
            return None;
        }

        let mut mjo_jobs: Vec<(String, Vec<u8>)> = entries_map
            .into_values()
            .filter(|(rel, _)| rel.to_ascii_lowercase().ends_with(".mjo"))
            .collect();
        mjo_jobs.sort_by(|a, b| a.0.cmp(&b.0));

        if mjo_jobs.is_empty() {
            return Some(Ok(ParseResult::with_warning(format!(
                "No .mjo files found in {}",
                game_dir.display()
            ))));
        }

        let parse_one = |(rel, bytes): &(String, Vec<u8>)| -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
            let mut u = Vec::new();
            let mut s = Vec::new();
            parse_mjo_bytes(bytes, rel, &mut u, &mut s);
            (u, s)
        };

        let results: Vec<_> = if mjo_jobs.len() >= 4 {
            mjo_jobs.par_iter().map(parse_one).collect()
        } else {
            mjo_jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for (u, s) in results {
            units.extend(u);
            skipped.extend(s);
        }

        Some(Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        }))
    }
}

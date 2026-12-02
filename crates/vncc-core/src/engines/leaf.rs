use rayon::prelude::*;
use regex::Regex;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const KCAP_MAGIC: &[u8; 4] = b"KCAP";

static LEAF_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<R([^|>]+)\|[^>]+>").unwrap());
static LEAF_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>\r\n]+>").unwrap());
static LEAF_CTRL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\[knpw]").unwrap());
static SPEAKER_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static DIGIT_TXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\d{3,5}\.txt$").unwrap());

fn is_sentence_punct(ch: char) -> bool {
    matches!(ch, '。' | '！' | '？' | '…' | '、' | '「' | '」' | '『' | '』' | '（' | '）')
}

/// Decompress a Leaf/Aquaplus 4096-byte ring-buffer LZSS payload (`comp_sz, orig_sz` prefix).
pub fn decompress_leaf_lzss(blob: &[u8]) -> Vec<u8> {
    if blob.len() < 8 {
        return blob.to_vec();
    }
    let orig_sz = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    let src = &blob[8..];
    let mut ring = [0u8; 4096];
    let mut r = 0xFEEusize;
    let mut sp = 0usize;
    let src_len = src.len();
    let mut out = Vec::with_capacity(orig_sz.min(4 * 1024 * 1024));
    let mut flags = 0u16;

    while sp < src_len && out.len() < orig_sz {
        flags >>= 1;
        if (flags & 0x100) == 0 {
            flags = (src[sp] as u16) | 0xFF00;
            sp += 1;
        }
        if (flags & 1) != 0 {
            if sp >= src_len {
                break;
            }
            let b = src[sp];
            sp += 1;
            out.push(b);
            ring[r] = b;
            r = (r + 1) & 0xFFF;
        } else {
            if sp + 1 >= src_len {
                break;
            }
            let b0 = src[sp] as usize;
            let b1 = src[sp + 1] as usize;
            sp += 2;
            let idx = b0 | ((b1 & 0xF0) << 4);
            let ln = (b1 & 0x0F) + 3;
            for k in 0..ln {
                if out.len() >= orig_sz {
                    break;
                }
                let b = ring[(idx + k) & 0xFFF];
                out.push(b);
                ring[r] = b;
                r = (r + 1) & 0xFFF;
            }
        }
    }
    out
}

fn read_kcap_scripts_in_memory(
    pak_path: &Path,
    seen_names: &mut HashSet<String>,
) -> Result<Vec<(String, Vec<u8>)>> {
    let pak_name = pak_path.file_name().unwrap_or_default().to_string_lossy();
    let file_size = pak_path.metadata()?.len() as usize;
    if file_size < 16 {
        return Err(VnccError::Extraction(format!(
            "Truncated KCAP archive: {pak_name}"
        )));
    }

    let mut fh = File::open(pak_path)?;
    let mut hdr = [0u8; 16];
    fh.read_exact(&mut hdr)?;
    if &hdr[..4] != KCAP_MAGIC {
        return Ok(Vec::new());
    }
    let count = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if count > 200_000 || 16 + count * 44 > file_size {
        return Err(VnccError::Extraction(format!(
            "Corrupt KCAP entry table in {pak_name}"
        )));
    }

    let mut table = vec![0u8; count * 44];
    fh.read_exact(&mut table)?;

    struct KcapJob {
        rel_path: String,
        flag: u32,
        raw: Vec<u8>,
    }

    let mut jobs = Vec::new();
    for i in 0..count {
        let pos = i * 44;
        let flag = u32::from_le_bytes([table[pos], table[pos + 1], table[pos + 2], table[pos + 3]]);
        let name_slice = &table[pos + 4..pos + 28];
        let name_end = name_slice.iter().position(|&b| b == 0).unwrap_or(24);
        let name = decode_bytes(&name_slice[..name_end])
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        if !name.to_ascii_lowercase().ends_with(".txt") {
            continue;
        }
        let base_key = Path::new(&name)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if seen_names.contains(&base_key) {
            continue;
        }
        let offset = u32::from_le_bytes([
            table[pos + 36],
            table[pos + 37],
            table[pos + 38],
            table[pos + 39],
        ]) as usize;
        let size = u32::from_le_bytes([
            table[pos + 40],
            table[pos + 41],
            table[pos + 42],
            table[pos + 43],
        ]) as usize;
        if offset.checked_add(size).is_none_or(|end| end > file_size) {
            continue;
        }

        let safe_parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }

        fh.seek(SeekFrom::Start(offset as u64))?;
        let mut raw = vec![0u8; size];
        fh.read_exact(&mut raw)?;
        seen_names.insert(base_key);
        jobs.push(KcapJob {
            rel_path: safe_parts.join("/"),
            flag,
            raw,
        });
    }

    let decode_one = |job: &KcapJob| -> (String, Vec<u8>) {
        let payload = if job.flag == 1 {
            decompress_leaf_lzss(&job.raw)
        } else {
            job.raw.clone()
        };
        (job.rel_path.clone(), payload)
    };

    if jobs.len() >= 8 {
        Ok(jobs.par_iter().map(decode_one).collect())
    } else {
        Ok(jobs.iter().map(decode_one).collect())
    }
}

fn unpack_kcap_scripts(
    pak_path: &Path,
    dest_dir: &Path,
    seen_names: &mut HashSet<String>,
) -> Result<usize> {
    let entries = read_kcap_scripts_in_memory(pak_path, seen_names)?;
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

fn clean_leaf_token(tok: &str) -> String {
    let s = LEAF_RUBY_RE.replace_all(tok, "$1");
    let s = LEAF_TAG_RE.replace_all(&s, "");
    let s = LEAF_CTRL_RE.replace_all(&s, "");
    s.trim().to_string()
}

fn is_speaker_candidate(tok: &str) -> bool {
    !tok.is_empty() && tok.chars().count() <= 15 && !tok.chars().any(is_sentence_punct)
}

pub struct LeafPlugin;

impl EnginePlugin for LeafPlugin {
    fn engine_id(&self) -> &'static str {
        "leaf"
    }

    fn display_name(&self) -> &'static str {
        "Leaf / Aquaplus"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for p in ctx.find_by_ext(".pak") {
            if ctx.peek_magic(&p, 4).as_slice() == KCAP_MAGIC {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found Leaf/Aquaplus KCAP archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let txts = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"))
        });
        for p in txts.into_iter().take(15) {
            let fname = p.file_name().unwrap_or_default().to_string_lossy();
            if DIGIT_TXT_RE.is_match(&fname) {
                if let Ok(content) = read_text_file(&p) {
                    let sample: String = content.chars().take(2048).collect();
                    if (sample.contains("MESSAGE ") || sample.contains("$[")) && !sample.contains("<R") {
                        continue;
                    }
                    if sample.contains(',') || sample.contains("<R") {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut paks = ctx.find_by_ext(".pak");
        paks.sort_by_key(|p| {
            let rel = p.strip_prefix(&ctx.root).unwrap_or(p);
            let depth = rel.components().count();
            let low = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            let is_not_script = usize::from(!low.contains("script"));
            (depth, is_not_script, low)
        });

        let mut extracted_total = 0usize;
        let mut seen_names = HashSet::new();
        for pak in paks {
            if ctx.peek_magic(&pak, 4).as_slice() != KCAP_MAGIC {
                continue;
            }
            let rel_parent = pak
                .strip_prefix(&ctx.root)
                .ok()
                .and_then(|r| r.parent())
                .unwrap_or_else(|| Path::new(""));
            let dest = if rel_parent.as_os_str().is_empty() {
                work_dir.to_path_buf()
            } else {
                work_dir.join(rel_parent)
            };
            extracted_total += unpack_kcap_scripts(&pak, &dest, &mut seen_names)?;
        }

        if extracted_total == 0 {
            return Err(VnccError::Extraction(format!(
                "No scenario .txt files extracted from KCAP archives in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let txt_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"))
        });
        if txt_files.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No Leaf .txt scripts found in {}",
                script_dir.display()
            )));
        }

        let jobs: Vec<(PathBuf, String)> = txt_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(p, rel): &(PathBuf, String)| -> Result<Vec<ScriptUnit>> {
            let content = read_text_file(p)?.replace('\0', "");
            Ok(parse_leaf_content(&content, rel))
        };

        let results: Vec<Result<Vec<ScriptUnit>>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units: Vec<ScriptUnit> = Vec::new();
        let skipped: Vec<SkippedUnit> = Vec::new();
        for res in results {
            units.extend(res?);
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let mut paks = ctx.find_by_ext(".pak");
        paks.sort_by_key(|p| {
            let rel = p.strip_prefix(&ctx.root).unwrap_or(p);
            let depth = rel.components().count();
            let low = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            let is_not_script = usize::from(!low.contains("script"));
            (depth, is_not_script, low)
        });

        let mut seen_names = HashSet::new();
        let mut jobs: Vec<(String, Vec<u8>)> = Vec::new();
        for pak in paks {
            if ctx.peek_magic(&pak, 4).as_slice() != KCAP_MAGIC {
                continue;
            }
            let rel_parent = pak
                .strip_prefix(&ctx.root)
                .ok()
                .and_then(|r| r.parent())
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let Ok(items) = read_kcap_scripts_in_memory(&pak, &mut seen_names) else {
                return None;
            };
            for (entry_rel, payload) in items {
                let full_rel = if rel_parent.is_empty() {
                    entry_rel
                } else {
                    format!("{rel_parent}/{entry_rel}")
                };
                jobs.push((full_rel, payload));
            }
        }

        if jobs.is_empty() {
            return None;
        }
        jobs.sort_by(|a, b| a.0.cmp(&b.0));

        let parse_one = |(rel, bytes): &(String, Vec<u8>)| -> Vec<ScriptUnit> {
            let content = decode_bytes(bytes).replace('\0', "");
            parse_leaf_content(&content, rel)
        };

        let results: Vec<Vec<ScriptUnit>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        for u in results {
            units.extend(u);
        }

        Some(Ok(ParseResult {
            units,
            skipped: Vec::new(),
            warnings: Vec::new(),
        }))
    }
}

pub(crate) fn parse_leaf_content(content: &str, rel: &str) -> Vec<ScriptUnit> {
    let extra = is_extra_script(rel);
    let mut tokens: Vec<String> = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        for part in line.split(',') {
            let cleaned = clean_leaf_token(part);
            if !cleaned.is_empty() {
                tokens.push(cleaned);
            }
        }
    }

    let mut units = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !has_japanese(tok) {
            i += 1;
            continue;
        }

        if let Some(caps) = SPEAKER_BRACKET_RE.captures(tok) {
            let spk = caps[1].trim().to_string();
            let rest = caps[2].trim().to_string();
            if !spk.is_empty() {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
            }
            if !rest.is_empty() && has_japanese(&rest) {
                let spk_opt = if spk.is_empty() { None } else { Some(spk) };
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                        .with_speaker(spk_opt)
                        .with_extra(extra),
                );
            }
            i += 1;
            continue;
        }

        if is_speaker_candidate(tok)
            && i + 1 < tokens.len()
            && (tokens[i + 1].starts_with('「')
                || tokens[i + 1].starts_with('『')
                || tokens[i + 1].starts_with('（'))
        {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, tok.clone())
                    .with_speaker(Some(tok.clone()))
                    .with_extra(extra),
            );
            units.push(
                ScriptUnit::ja(rel, UnitKind::Dialogue, tokens[i + 1].clone())
                    .with_speaker(Some(tok.clone()))
                    .with_extra(extra),
            );
            i += 2;
            continue;
        }

        let kind = if tok.starts_with('「') || tok.starts_with('『') {
            UnitKind::Dialogue
        } else {
            UnitKind::Narration
        };
        units.push(ScriptUnit::ja(rel, kind, tok.clone()).with_extra(extra));
        i += 1;
    }
    units
}

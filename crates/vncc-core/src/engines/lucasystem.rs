use rayon::prelude::*;
use regex::Regex;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_cp932, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static LUCA_RUBY_FHD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\[([^$\]]+)\$/[^$\]]+\$\]").unwrap());
static LUCA_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\[([^/\]]+)/([^\]]+)\]").unwrap());
static LUCA_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$I\d*(?:\{[^}]*\})?|\$S\([^)]*\)|\$[A-Za-z@]|\$\[[^\]]+\]").unwrap()
});
static LUCA_SELECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:\[?SELECT\]?|SELECT)\s+(.*)$").unwrap());
static LUCA_SPEAKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^(?:【([^】\r\n]+)】|\$([^\s]+)\s*)(.*)$").unwrap());
static LUCA_AT_SPEAKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^@([^@\r\n]{1,40})@(.*)$").unwrap());
static SELECT_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[,|]").unwrap());

const VALID_PAK_BLOCK_SIZES: &[u32] = &[
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096,
];

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn clean_luca_text(text: &str) -> String {
    let s = LUCA_RUBY_FHD_RE.replace_all(text, "$1");
    let s = LUCA_RUBY_RE.replace_all(&s, "$1");
    let s = s.replace("$d", "\n").replace("$n", "\n");
    LUCA_CODE_RE.replace_all(&s, "").trim().to_string()
}

fn sanitize_pak_name(raw_name: &str, fallback_idx: usize) -> String {
    let mut cleaned: String = raw_name
        .chars()
        .map(|ch| {
            let cp = ch as u32;
            if matches!(
                ch,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
            ) || cp < 0x20
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    cleaned = cleaned.trim_matches(['.', ' ']).to_string();
    if cleaned.is_empty() {
        cleaned = format!("{fallback_idx:04}");
    }
    if !cleaned.to_ascii_lowercase().ends_with(".lsc") {
        cleaned.push_str(".lsc");
    }
    cleaned
}

fn read_luca_pak_in_memory(pak_path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let pak_name = pak_path.file_name().unwrap_or_default().to_string_lossy();
    let data = std::fs::read(pak_path)?;
    if data.len() < 0x28 {
        return Err(VnccError::Extraction(format!(
            "{pak_name} is too small to be a valid LucaSystem PAK archive."
        )));
    }

    let data_off = read_u32_le(&data, 0) as usize;
    let count = read_u32_le(&data, 4) as usize;
    let block_size = read_u32_le(&data, 12);

    if count == 0
        || count > 100_000
        || !VALID_PAK_BLOCK_SIZES.contains(&block_size)
        || data_off < 0x28
        || data_off >= data.len()
    {
        return Err(VnccError::Extraction(format!(
            "Unsupported or encrypted LucaSystem PAK header in {pak_name} (count={count}, block_size={block_size}, data_off={data_off:#x})."
        )));
    }

    let flags = read_u32_le(&data, 0x20);
    let name_off = read_u32_le(&data, 0x24) as usize;
    let mut names: Vec<String> = Vec::new();
    let table_off: usize;

    if 0x28 + count * 8 <= data_off
        && ((flags & 0x200) != 0 || name_off == 0x28 + count * 8)
        && (0x28 + count * 8) <= name_off
        && name_off < data_off
    {
        table_off = 0x28;
        for chunk in data[name_off..data_off].split(|&b| b == 0) {
            if !chunk.is_empty() {
                names.push(decode_cp932(chunk));
            }
        }
    } else if flags == 0 && 0x20 + count * 8 <= data_off {
        table_off = 0x20;
    } else {
        return Err(VnccError::Extraction(format!(
            "Unsupported LucaSystem PAK entry table layout in {pak_name} (flags={flags:#x}, name_off={name_off:#x})."
        )));
    }

    let mut out = Vec::new();
    let mut used_names: HashSet<String> = HashSet::new();

    for idx in 0..count {
        let off_sec = read_u32_le(&data, table_off + idx * 8) as usize;
        let length = read_u32_le(&data, table_off + idx * 8 + 4) as usize;
        let byte_off = off_sec.saturating_mul(block_size as usize);
        if length == 0 || byte_off < data_off || byte_off + length > data.len() {
            continue;
        }
        let raw_name = names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("{idx:04}"));
        let mut safe_name = sanitize_pak_name(&raw_name, idx);
        if used_names.contains(&safe_name.to_ascii_lowercase()) {
            let stem = safe_name
                .strip_suffix(".lsc")
                .or_else(|| safe_name.strip_suffix(".LSC"))
                .unwrap_or(&safe_name);
            safe_name = format!("{stem}_{idx:04}.lsc");
        }
        used_names.insert(safe_name.to_ascii_lowercase());
        out.push((safe_name, data[byte_off..byte_off + length].to_vec()));
    }

    if out.is_empty() {
        return Err(VnccError::Extraction(format!(
            "No valid script entries found in LucaSystem archive {pak_name}. Extract externally and pass --from-extracted."
        )));
    }
    Ok(out)
}

fn unpack_luca_pak(pak_path: &Path, out_dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = read_luca_pak_in_memory(pak_path)?;
    std::fs::create_dir_all(out_dir)?;
    let mut written = Vec::with_capacity(entries.len());
    for (safe_name, payload) in entries {
        let dst = out_dir.join(&safe_name);
        std::fs::write(&dst, payload)?;
        written.push(dst);
    }
    Ok(written)
}

fn emit_luca_line(
    raw: &str,
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    current_speaker: Option<String>,
) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() {
        return current_speaker;
    }

    if let Some(caps) = LUCA_AT_SPEAKER_RE.captures(text) {
        let spk = caps[1].trim().to_string();
        let rest = clean_luca_text(&caps[2]);
        let next_spk = if !spk.is_empty() {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                    .with_speaker(Some(spk.clone()))
                    .with_extra(extra),
            );
            Some(spk)
        } else {
            current_speaker
        };
        if !rest.is_empty() && has_japanese(&rest) {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                    .with_speaker(next_spk)
                    .with_extra(extra),
            );
            return None;
        }
        return next_spk;
    }

    if text.starts_with('【') && text.contains('】') {
        if let Some(caps) = LUCA_SPEAKER_RE.captures(text) {
            let spk = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map_or("", |m| m.as_str())
                .trim()
                .to_string();
            let rest = clean_luca_text(&caps[3]);
            let next_spk = if !spk.is_empty() {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
                Some(spk)
            } else {
                current_speaker
            };
            if !rest.is_empty() && has_japanese(&rest) {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                        .with_speaker(next_spk)
                        .with_extra(extra),
                );
                return None;
            }
            return next_spk;
        }
    }

    let cleaned = clean_luca_text(text);
    if !cleaned.is_empty() && has_japanese(&cleaned) {
        let kind = classify_text_kind(&cleaned, current_speaker.as_deref(), false);
        units.push(
            ScriptUnit::ja(rel, kind, cleaned)
                .with_speaker(current_speaker)
                .with_extra(extra),
        );
        return None;
    }
    current_speaker
}

fn decode_len_unicode(body: &[u8], len_off: usize) -> Option<String> {
    if len_off + 2 > body.len() {
        return None;
    }
    let slen = read_u16_le(body, len_off) as usize;
    let end = len_off + 2 + slen * 2;
    if slen == 0 || end > body.len() {
        return None;
    }
    let units: Vec<u16> = body[len_off + 2..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn decode_len_unicode_strict(body: &[u8], len_off: usize) -> Option<String> {
    if len_off + 2 > body.len() {
        return None;
    }
    let slen = read_u16_le(body, len_off) as usize;
    let end = len_off + 2 + slen * 2;
    if slen == 0 || end + 2 > body.len() || &body[end..end + 2] != b"\0\0" {
        return None;
    }
    let units: Vec<u16> = body[len_off + 2..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

fn parse_luca_bytecode(blob: &[u8], rel: &str, extra: bool) -> Vec<ScriptUnit> {
    let mut instructions: Vec<(u8, u8, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= blob.len() {
        let inst_len = read_u16_le(blob, pos) as usize;
        if inst_len < 4 || pos + inst_len > blob.len() {
            break;
        }
        let op = blob[pos + 2];
        let flg = blob[pos + 3];
        instructions.push((op, flg, &blob[pos + 4..pos + inst_len]));
        pos += inst_len + (inst_len & 1);
    }
    if instructions.is_empty() {
        return Vec::new();
    }

    let mut units = Vec::new();
    for &(op, _flg, body) in &instructions {
        let off = match op {
            0x24 => Some(6usize),
            0x2B => Some(7usize),
            _ => None,
        };
        if let Some(len_off) = off {
            if let Some(raw_text) = decode_len_unicode(body, len_off) {
                emit_luca_line(&raw_text, rel, extra, &mut units, None);
            }
        } else if op == 0x28 {
            if let Some(raw_choices) = decode_len_unicode(body, 10) {
                for opt in raw_choices.split("$d") {
                    let c_txt = clean_luca_text(opt.trim().trim_matches('"'));
                    if !c_txt.is_empty() && has_japanese(&c_txt) {
                        units.push(ScriptUnit::ja(rel, UnitKind::Choice, c_txt).with_extra(extra));
                    }
                }
            }
        }
    }

    if units.is_empty() && pos == blob.len() {
        for &(_op, flg, body) in &instructions {
            if !matches!(flg, 1 | 2 | 3) || body.len() < 6 {
                continue;
            }
            for off in 0..body.len().saturating_sub(4) {
                let slen = read_u16_le(body, off) as usize;
                if !(2..=500).contains(&slen) {
                    continue;
                }
                let Some(cand) = decode_len_unicode_strict(body, off) else {
                    continue;
                };
                if cand
                    .chars()
                    .any(|ch| (ch as u32) < 0x20 && !matches!(ch, '\r' | '\n' | '\t'))
                {
                    continue;
                }
                if has_japanese(&cand) {
                    emit_luca_line(&cand, rel, extra, &mut units, None);
                    break;
                }
            }
        }
    }

    units
}

pub struct LucaSystemPlugin;

impl EnginePlugin for LucaSystemPlugin {
    fn engine_id(&self) -> &'static str {
        "lucasystem"
    }

    fn display_name(&self) -> &'static str {
        "LucaSystem"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let has_script_pak = ctx.has_name("SCRIPT.PAK");
        let has_markers = !ctx
            .find_pe_markers(&[b"LucaSystem", b"PROTOTYPE"])
            .is_empty();
        if has_script_pak && has_markers {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.93,
                reason: "Found SCRIPT.PAK and LucaSystem/PROTOTYPE executable markers".to_string(),
                warnings: Vec::new(),
            });
        }
        for pak in ctx.find_by_ext(".pak") {
            if ctx.peek_magic(&pak, 4).as_slice() == b"PAK " && has_markers {
                let name = pak.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.90,
                    reason: format!("Found LucaSystem PAK archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        if !ctx.find_pe_markers(&[b"LucaSystem"]).is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.85,
                reason: "Found LucaSystem marker in executable".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        if !collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lsc"))
        })
        .is_empty()
        {
            return true;
        }
        let txts = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt"))
        });
        for p in txts.iter().take(15) {
            if let Ok(raw) = read_text_file(p) {
                let head: String = raw.chars().take(4096).collect();
                if (head.contains("MESSAGE") || head.contains("SELECT"))
                    && (head.contains("$[") || head.contains('【'))
                {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        if self.can_parse_extracted(game_dir) {
            return Ok(game_dir.to_path_buf());
        }
        let ctx = ScanContext::new(game_dir);
        let paks = ctx.find_by_name("SCRIPT.PAK");
        if let Some(pak) = paks.first() {
            unpack_luca_pak(pak, work_dir)?;
            return Ok(work_dir.to_path_buf());
        }
        Err(VnccError::Extraction(
            "LucaSystem SCRIPT.PAK not found or could not be unpacked. Extract script dumps externally and pass --from-extracted."
                .to_string(),
        ))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let lsc_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lsc"))
        });
        if !lsc_files.is_empty() {
            let jobs: Vec<(PathBuf, String, bool)> = lsc_files
                .into_iter()
                .filter_map(|p| {
                    let stem = p.file_stem().unwrap_or_default().to_string_lossy();
                    if stem.starts_with('_') {
                        return None;
                    }
                    let rel = rel_posix(script_dir, &p);
                    let extra = is_extra_script(&rel);
                    Some((p, rel, extra))
                })
                .collect();

            let parse_one = |(p, rel, extra): &(PathBuf, String, bool)| -> Result<Vec<ScriptUnit>> {
                let bytes = std::fs::read(p)?;
                Ok(parse_luca_bytecode(&bytes, rel, *extra))
            };

            let res: Vec<Result<Vec<ScriptUnit>>> = if jobs.len() >= 4 {
                jobs.par_iter().map(parse_one).collect()
            } else {
                jobs.iter().map(parse_one).collect()
            };

            let mut units = Vec::new();
            for item in res {
                units.extend(item?);
            }
            return Ok(ParseResult {
                units,
                skipped: Vec::new(),
                warnings: Vec::new(),
            });
        }

        let txt_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("txt"))
        });
        if txt_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!(
                    "No extracted LucaSystem scripts found in {}",
                    script_dir.display()
                )],
                ..Default::default()
            });
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();

        for p in txt_files {
            let rel = rel_posix(script_dir, &p);
            let extra = is_extra_script(&rel);
            let content = read_text_file(&p)?;
            let mut current_speaker: Option<String> = None;

            for raw_line in content.lines() {
                let mut line = raw_line.trim().to_string();
                if line.is_empty() || line.starts_with(';') || line.starts_with("//") || line.starts_with('#') {
                    continue;
                }

                if let Some(caps) = LUCA_SELECT_RE.captures(&line) {
                    for opt in SELECT_SPLIT_RE.split(&caps[1]) {
                        let c_txt = clean_luca_text(opt.trim().trim_matches('"'));
                        if !c_txt.is_empty() && has_japanese(&c_txt) {
                            units.push(
                                ScriptUnit::ja(rel.clone(), UnitKind::Choice, c_txt)
                                    .with_extra(extra),
                            );
                        }
                    }
                    continue;
                }

                if line == "END"
                    || line.starts_with("GOTO ")
                    || line.starts_with("JUMP ")
                    || line.starts_with("BGM ")
                    || line.starts_with("BG ")
                {
                    if has_japanese(&line) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: line,
                            reason: "luca_cmd".to_string(),
                        });
                    }
                    continue;
                }

                if let Some(rest) = line.strip_prefix("MESSAGE ") {
                    let trimmed = rest.trim().to_string();
                    if trimmed.is_empty() {
                        continue;
                    }
                    line = trimmed;
                }

                current_speaker = emit_luca_line(&line, &rel, extra, &mut units, current_speaker);
            }
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        if self.can_parse_extracted(game_dir) {
            return Some(self.parse(game_dir));
        }
        let ctx = ScanContext::new(game_dir);
        let paks = ctx.find_by_name("SCRIPT.PAK");
        let pak = paks.first()?;
        let Ok(mut entries) = read_luca_pak_in_memory(pak) else {
            return None;
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let jobs: Vec<(String, Vec<u8>, bool)> = entries
            .into_iter()
            .filter_map(|(rel, bytes)| {
                let stem = Path::new(&rel)
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy();
                if stem.starts_with('_') {
                    return None;
                }
                let extra = is_extra_script(&rel);
                Some((rel, bytes, extra))
            })
            .collect();

        let parse_one = |(rel, bytes, extra): &(String, Vec<u8>, bool)| -> Vec<ScriptUnit> {
            parse_luca_bytecode(bytes, rel, *extra)
        };
        let res: Vec<Vec<ScriptUnit>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        for u in res {
            units.extend(u);
        }

        Some(Ok(ParseResult {
            units,
            skipped: Vec::new(),
            warnings: Vec::new(),
        }))
    }
}

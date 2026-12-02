use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::kirikiri_common::{
    extract_xp3_scripts, find_kirikiri_warnings, sort_xp3_archives,
};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::read_text_file;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static ISCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\[iscript\b.*?\].*?\[endscript\]").unwrap());
static AT_ISCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?ims)^\s*@iscript\b.*?^\s*@endscript\b[^\r\n]*").unwrap());
static MACRO_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\[macro\b[^\]]*\].*?\[endmacro\b[^\]]*\]").unwrap());
static AT_MACRO_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?ims)^\s*@macro\b.*?^\s*@endmacro\b[^\r\n]*").unwrap());
static SPEAKER_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static SPEAKER_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\[(?:nm|cn|name|speaker|chara|ch|talk|msgname|ch_name\w*)\b[^\]]*?\b(?:name|text|str|chara|fn)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))[^\]]*\]"#,
    )
    .unwrap()
});
static SPEAKER_AT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^@(?:nm|cn|name|speaker|chara|ch|talk|msgname|ch_name\w*)\s+(?:(?:name|text|str|chara|fn)\s*=\s*)?(?:"([^"]*)"|'([^']*)'|([^\s]+))"#,
    )
    .unwrap()
});
static SPEAKER_CLEAR_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^@|\[)\s*(?:ch_name_off|name_off|nm_off|cm|ct|er|hr|pg|np|pc|ps|p|system_menu_on)\b",
    )
    .unwrap()
});
static CHOICE_AT_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:text|str)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s]+))"#).unwrap());
static CHOICE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\[(?:sel|select|addselect|choice)\b[^\]]*?\b(?:text|str)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))[^\]]*\]"#,
    )
    .unwrap()
});
static LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\[link\b[^\]]*\](.*?)\[endlink\]").unwrap());
static RUBY_TEXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\[ruby\s+[^\]]*\]$").unwrap());
static INLINE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[^\[\]\r\n]+\]").unwrap());

const TYRANO_MARKERS: &[&str] = &[
    "[tb_start_text",
    "[tb_show_message_window",
    "@chara_show",
    "[glink",
];
const CLOSING_QUOTES: &[char] = &['」', '』', '）', '”'];
const OPENING_QUOTES: &[char] = &['「', '『', '（', '“'];

fn first_cap(caps: &regex::Captures<'_>, indices: &[usize]) -> String {
    for &i in indices {
        if let Some(m) = caps.get(i) {
            return m.as_str().to_string();
        }
    }
    String::new()
}

fn parse_ks_content(raw_content: &str, rel: String) -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
    let extra = is_extra_script(&rel);
    let mut content = ISCRIPT_RE.replace_all(raw_content, "").into_owned();
    content = AT_ISCRIPT_RE.replace_all(&content, "").into_owned();
    content = MACRO_BLOCK_RE.replace_all(&content, "").into_owned();
    content = AT_MACRO_BLOCK_RE.replace_all(&content, "").into_owned();

    let mut units = Vec::new();
    let mut skipped = Vec::new();
    let mut current_speaker: Option<String> = None;
    let mut in_quote: Option<char> = None;

    for raw_line in content.lines() {
        let mut line = raw_line.trim().to_string();
        if line.is_empty() || line.starts_with('*') {
            current_speaker = None;
            in_quote = None;
            continue;
        }
        if line.starts_with(';') {
            continue;
        }
        line = line.trim_end_matches('\\').trim().to_string();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('@') {
            if let Some(caps) = SPEAKER_AT_RE.captures(&line) {
                let spk = first_cap(&caps, &[1, 2, 3]).trim().to_string();
                if !spk.is_empty() {
                    current_speaker = Some(spk.clone());
                    in_quote = None;
                    units.push(
                        ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                            .with_speaker(Some(spk))
                            .with_extra(extra),
                    );
                }
                continue;
            }
            current_speaker = None;
            in_quote = None;
            let low = line.to_ascii_lowercase();
            if low.starts_with("@addselect") || low.starts_with("@sel") || low.starts_with("@select") {
                if let Some(caps) = CHOICE_AT_ATTR_RE.captures(&line) {
                    let ch_txt = first_cap(&caps, &[1, 2, 3]).trim().to_string();
                    if !ch_txt.is_empty() && has_japanese(&ch_txt) {
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Choice, ch_txt).with_extra(extra),
                        );
                        continue;
                    }
                }
            }
            if has_japanese(&line) {
                skipped.push(SkippedUnit {
                    source_file: rel.clone(),
                    text: line,
                    reason: "kag_at_cmd".to_string(),
                });
            }
            continue;
        }

        let has_page_break = SPEAKER_CLEAR_TAG_RE.is_match(&line);
        let mut line_had_speaker = false;

        for caps in SPEAKER_TAG_RE.captures_iter(&line) {
            let spk = first_cap(&caps, &[1, 2, 3]).trim().to_string();
            if !spk.is_empty() {
                current_speaker = Some(spk.clone());
                in_quote = None;
                line_had_speaker = true;
                units.push(
                    ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk))
                        .with_extra(extra),
                );
            }
        }
        line = SPEAKER_TAG_RE.replace_all(&line, "").trim().to_string();

        for caps in LINK_RE.captures_iter(&line) {
            let choice_txt = INLINE_TAG_RE.replace_all(&caps[1], "").trim().to_string();
            if !choice_txt.is_empty() && has_japanese(&choice_txt) {
                current_speaker = None;
                in_quote = None;
                units.push(
                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, choice_txt).with_extra(extra),
                );
            }
        }
        line = LINK_RE.replace_all(&line, "").trim().to_string();

        for caps in CHOICE_TAG_RE.captures_iter(&line) {
            let ch_txt = first_cap(&caps, &[1, 2, 3]).trim().to_string();
            if !ch_txt.is_empty() && has_japanese(&ch_txt) {
                current_speaker = None;
                in_quote = None;
                units.push(
                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, ch_txt).with_extra(extra),
                );
            }
        }
        line = CHOICE_TAG_RE.replace_all(&line, "").trim().to_string();

        if line.is_empty() {
            if has_page_break && !line_had_speaker {
                current_speaker = None;
                in_quote = None;
            }
            continue;
        }

        if let Some(caps) = SPEAKER_BRACKET_RE.captures(&line) {
            let spk = caps[1].trim().to_string();
            let rest = caps[2].trim().to_string();
            if !spk.is_empty() {
                current_speaker = Some(spk.clone());
                in_quote = None;
                line_had_speaker = true;
                units.push(
                    ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk))
                        .with_extra(extra),
                );
            }
            line = rest;
            if line.is_empty() {
                if has_page_break && !line_had_speaker {
                    current_speaker = None;
                    in_quote = None;
                }
                continue;
            }
        }

        for m in INLINE_TAG_RE.find_iter(&line) {
            let tag_str = m.as_str();
            if !RUBY_TEXT_RE.is_match(tag_str) && has_japanese(tag_str) {
                skipped.push(SkippedUnit {
                    source_file: rel.clone(),
                    text: tag_str.to_string(),
                    reason: "kag_tag".to_string(),
                });
            }
        }

        let dialogue_txt = INLINE_TAG_RE.replace_all(&line, "").trim().to_string();
        if !dialogue_txt.is_empty() && has_japanese(&dialogue_txt) {
            if let Some(close_q) = in_quote {
                units.push(
                    ScriptUnit::ja(rel.clone(), UnitKind::Dialogue, dialogue_txt.clone())
                        .with_speaker(current_speaker.clone())
                        .with_extra(extra),
                );
                if dialogue_txt.contains(close_q) {
                    in_quote = None;
                    current_speaker = None;
                }
            } else {
                let kind = classify_text_kind(&dialogue_txt, current_speaker.as_deref(), false);
                units.push(
                    ScriptUnit::ja(rel.clone(), kind, dialogue_txt.clone())
                        .with_speaker(current_speaker.clone())
                        .with_extra(extra),
                );
                if dialogue_txt.starts_with('「') && !dialogue_txt.contains('」') {
                    in_quote = Some('」');
                } else if dialogue_txt.ends_with(CLOSING_QUOTES)
                    || has_page_break
                    || !dialogue_txt.starts_with(OPENING_QUOTES)
                {
                    current_speaker = None;
                }
            }
        } else if has_page_break && !line_had_speaker {
            current_speaker = None;
            in_quote = None;
        }
    }

    (units, skipped)
}

fn parse_single_ks(
    ks_path: &Path,
    rel: String,
) -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
    let raw = read_text_file(ks_path).map_err(|e| format!("Failed reading {rel}: {e}"))?;
    Ok(parse_ks_content(&raw, rel))
}

pub struct KirikiriKagPlugin;

impl EnginePlugin for KirikiriKagPlugin {
    fn engine_id(&self) -> &'static str {
        "kirikiri_kag"
    }

    fn display_name(&self) -> &'static str {
        "Kirikiri (KAG .ks)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let xp3s = ctx.find_by_ext(".xp3");
        if xp3s.is_empty()
            && ctx
                .find_pe_markers(&[b"TVP(KIRIKIRI)", b"Kirikiri"])
                .is_empty()
        {
            return None;
        }
        let warnings = find_kirikiri_warnings(ctx, true);
        let reason = if !xp3s.is_empty() {
            "Found .xp3 archive(s)".to_string()
        } else {
            "Found TVP(KIRIKIRI) executable markers".to_string()
        };
        Some(DetectResult {
            engine_id: self.engine_id().to_string(),
            display_name: self.display_name().to_string(),
            confidence: 0.90,
            reason,
            warnings,
        })
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let ks_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ks"))
        });
        if ks_files.is_empty() {
            return false;
        }
        for ks in ks_files.iter().take(15) {
            if let Ok(raw) = read_text_file(ks) {
                let sample: String = raw.chars().take(8192).collect();
                let low = sample.to_ascii_lowercase();
                if TYRANO_MARKERS.iter().any(|m| low.contains(m)) {
                    return false;
                }
            }
        }
        true
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"));
        let mut extracted_total = 0usize;
        let mut encrypted_total = 0usize;
        let mut seen_by_basename: HashMap<String, PathBuf> = HashMap::new();

        for xp3 in xp3s {
            let (ext, enc) = extract_xp3_scripts(
                &xp3,
                work_dir,
                &[".ks", ".tjs", ".txt"],
                &mut seen_by_basename,
            )?;
            extracted_total += ext;
            encrypted_total += enc;
        }

        for ks in ctx.find_by_ext(".ks") {
            let rel = ks.strip_prefix(&ctx.root).unwrap_or(&ks);
            let dst = work_dir.join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&ks, &dst)?;
            extracted_total += 1;
        }

        if extracted_total == 0 || encrypted_total > extracted_total {
            if encrypted_total > 0 {
                return Err(VnccError::Extraction(format!(
                    "XP3 archive scripts are encrypted ({encrypted_total} encrypted vs {extracted_total} readable; cxdec/custom protection). Unpack scripts with KrkrExtract or GARbro and pass --from-extracted."
                )));
            }
            return Err(VnccError::Extraction(format!(
                "No .ks scripts extracted from {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let ks_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ks"))
        });
        if ks_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .ks files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let jobs: Vec<(PathBuf, String)> = ks_files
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
                .map(|(p, rel)| parse_single_ks(p, rel.clone()))
                .collect()
        } else {
            jobs.iter()
                .map(|(p, rel)| parse_single_ks(p, rel.clone()))
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        for item in batch {
            match item {
                Ok((u, s)) => {
                    units.extend(u);
                    skipped.extend(s);
                }
                Err(w) => warnings.push(w),
            }
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"));
        let mut extracted_total = 0usize;
        let mut encrypted_total = 0usize;
        let mut seen_by_basename: HashMap<String, String> = HashMap::new();
        let mut files_by_rel: HashMap<String, Vec<u8>> = HashMap::new();

        for xp3 in xp3s {
            let Ok((items, enc)) = crate::engines::kirikiri_common::extract_xp3_entries_in_memory(
                &xp3,
                &[".ks", ".tjs", ".txt"],
            ) else {
                return None;
            };
            encrypted_total += enc;
            for (rel, payload) in items {
                let base_key = Path::new(&rel)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase();
                if let Some(prev) = seen_by_basename.get(&base_key) {
                    if prev != &rel {
                        files_by_rel.remove(prev);
                    }
                }
                seen_by_basename.insert(base_key, rel.clone());
                files_by_rel.insert(rel, payload);
                extracted_total += 1;
            }
        }

        for ks in ctx.find_by_ext(".ks") {
            let Ok(bytes) = std::fs::read(&ks) else {
                return None;
            };
            let rel = rel_posix(&ctx.root, &ks);
            files_by_rel.insert(rel, bytes);
            extracted_total += 1;
        }

        if extracted_total == 0 || encrypted_total > extracted_total {
            return None;
        }

        let mut ks_jobs: Vec<(String, Vec<u8>)> = files_by_rel
            .into_iter()
            .filter(|(rel, _)| rel.to_ascii_lowercase().ends_with(".ks"))
            .collect();
        ks_jobs.sort_by(|a, b| a.0.cmp(&b.0));

        if ks_jobs.is_empty() {
            return Some(Ok(ParseResult {
                warnings: vec![format!("No .ks files found in {}", game_dir.display())],
                ..Default::default()
            }));
        }

        let total_weight: usize = ks_jobs.iter().map(|(_, b)| b.len()).sum();
        let batch: Vec<_> = if ks_jobs.len() >= 8 && total_weight >= 256 * 1024 {
            ks_jobs
                .par_iter()
                .map(|(rel, bytes)| {
                    let content = crate::utils::encoding::decode_bytes(bytes);
                    parse_ks_content(&content, rel.clone())
                })
                .collect()
        } else {
            ks_jobs
                .iter()
                .map(|(rel, bytes)| {
                    let content = crate::utils::encoding::decode_bytes(bytes);
                    parse_ks_content(&content, rel.clone())
                })
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for (u, s) in batch {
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

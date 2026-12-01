use regex::Regex;
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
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
static HTML_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\[html\b.*?\].*?\[endhtml\]").unwrap());
static RUBY_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\[ruby\s+[^\]]*\]$").unwrap());
static CHOICE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\[(?:glink|button)\b[^\]]*?\btext\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+))"#)
        .unwrap()
});
static AT_CHOICE_TEXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\btext\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s]+))"#).unwrap());
static INLINE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[^\[\]\r\n]+\]").unwrap());
static SPEAKER_CLEAR_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^@|\[)\s*(?:_tb_end_text|cm|er|ct|chara_hide)\b").unwrap());

const TYRANO_MARKERS_IN_KS: &[&str] = &[
    "[tb_start_text",
    "[tb_show_message_window",
    "[glink",
    "@chara_show",
    "[tb_eval",
];

fn first_cap(caps: &regex::Captures<'_>, indices: &[usize]) -> String {
    for &i in indices {
        if let Some(m) = caps.get(i) {
            return m.as_str().to_string();
        }
    }
    String::new()
}

fn is_ignored_tyrano_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let parts: Vec<String> = norm
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if parts
        .iter()
        .any(|p| matches!(p.as_str(), "others" | "plugin" | "docs" | "tyrano"))
    {
        return true;
    }
    parts.windows(2).any(|w| w[0] == "scenario" && w[1] == "system")
}

fn read_asar_tree(asar_path: &Path) -> Result<(Value, u64)> {
    let name = asar_path.file_name().unwrap_or_default().to_string_lossy();
    let mut fh = File::open(asar_path)?;
    let mut prefix = [0u8; 16];
    if fh.read(&mut prefix)? < 16 {
        return Err(VnccError::Extraction(format!("Truncated ASAR header in {name}")));
    }
    let size_field_len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    let header_buf_len = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
    let json_len = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);

    if size_field_len != 4 || header_buf_len < 8 + json_len {
        return Err(VnccError::Extraction(format!(
            "Invalid ASAR Pickle header in {name}"
        )));
    }
    let mut json_bytes = vec![0u8; json_len as usize];
    if fh.read(&mut json_bytes)? != json_len as usize {
        return Err(VnccError::Extraction(format!(
            "Truncated ASAR JSON header in {name}"
        )));
    }
    let json_str = std::str::from_utf8(&json_bytes)
        .map_err(|e| VnccError::Extraction(format!("Failed to read ASAR archive {name}: {e}")))?;
    let tree: Value = serde_json::from_str(json_str)
        .map_err(|e| VnccError::Extraction(format!("Failed to read ASAR archive {name}: {e}")))?;
    Ok((tree, 8 + header_buf_len as u64))
}

fn asar_has_tyrano(asar_path: &Path) -> bool {
    let Ok((tree, _)) = read_asar_tree(asar_path) else {
        return false;
    };
    let Some(files) = tree.get("files").and_then(|v| v.as_object()) else {
        return false;
    };
    if files.contains_key("tyrano") {
        return true;
    }
    files
        .get("data")
        .and_then(|d| d.get("files"))
        .and_then(|f| f.as_object())
        .is_some_and(|df| df.contains_key("scenario"))
}

fn extract_ks_from_asar(asar_path: &Path, dest_dir: &Path) -> Result<usize> {
    let (tree, base_offset) = read_asar_tree(asar_path)?;
    let mut fh = File::open(asar_path)?;
    let mut extracted = 0usize;

    fn walk(
        node: &Value,
        rel_parts: &mut Vec<String>,
        base_offset: u64,
        fh: &mut File,
        dest_dir: &Path,
        extracted: &mut usize,
    ) -> Result<()> {
        if let Some(children) = node.get("files").and_then(|v| v.as_object()) {
            for (name, child) in children {
                if child.is_object() {
                    rel_parts.push(name.clone());
                    walk(child, rel_parts, base_offset, fh, dest_dir, extracted)?;
                    rel_parts.pop();
                }
            }
            return Ok(());
        }

        let rel = rel_parts.join("/");
        let low = rel.to_ascii_lowercase();
        if !low.ends_with(".ks") {
            return Ok(());
        }
        if !low.contains("scenario/") && !low.starts_with("scenario/") && low.starts_with("tyrano/") {
            return Ok(());
        }

        let Some(off_val) = node.get("offset") else {
            return Ok(());
        };
        let Some(sz_val) = node.get("size") else {
            return Ok(());
        };
        let off: u64 = match off_val {
            Value::String(s) => s.parse().unwrap_or(0),
            Value::Number(n) => n.as_u64().unwrap_or(0),
            _ => return Ok(()),
        };
        let size: usize = match sz_val {
            Value::Number(n) => n.as_u64().unwrap_or(0) as usize,
            Value::String(s) => s.parse().unwrap_or(0),
            _ => return Ok(()),
        };

        let mut out_path = dest_dir.to_path_buf();
        for p in rel_parts.iter() {
            if !p.is_empty() && p != "." && p != ".." {
                out_path.push(p);
            }
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        fh.seek(SeekFrom::Start(base_offset + off))?;
        let mut buf = vec![0u8; size];
        fh.read_exact(&mut buf)?;
        std::fs::write(&out_path, &buf)?;
        *extracted += 1;
        Ok(())
    }

    let mut rel_parts = Vec::new();
    walk(&tree, &mut rel_parts, base_offset, &mut fh, dest_dir, &mut extracted)?;
    Ok(extracted)
}

pub struct TyranoPlugin;

impl EnginePlugin for TyranoPlugin {
    fn engine_id(&self) -> &'static str {
        "tyrano"
    }

    fn display_name(&self) -> &'static str {
        "TyranoScript / TyranoBuilder"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let mut scenario_ks = ctx.glob_rel("data/scenario/*.ks");
        if scenario_ks.is_empty() {
            scenario_ks = ctx.glob_rel("data/scenario/**/*.ks");
        }
        let has_tyrano_dir = ctx.top_dirs.contains("tyrano") || ctx.has_file("tyrano/tyrano.js");

        if !scenario_ks.is_empty() && has_tyrano_dir {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.96,
                reason: "Found tyrano/ directory and data/scenario/*.ks scripts".to_string(),
                warnings: Vec::new(),
            });
        }

        if !scenario_ks.is_empty() && ctx.has_name("index.html") {
            let idx_html = ctx.path_for("index.html");
            if let Ok(raw) = std::fs::read(&idx_html) {
                let head = String::from_utf8_lossy(&raw[..raw.len().min(8192)]).to_ascii_lowercase();
                if head.contains("tyrano") {
                    return Some(DetectResult {
                        engine_id: self.engine_id().to_string(),
                        display_name: self.display_name().to_string(),
                        confidence: 0.95,
                        reason: "Found data/scenario/*.ks and TyranoScript index.html".to_string(),
                        warnings: Vec::new(),
                    });
                }
            }
        }

        for asar in ctx.find_by_name("app.asar") {
            if asar_has_tyrano(&asar) {
                let name = asar.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.96,
                    reason: format!("Found TyranoScript bundle inside {name}"),
                    warnings: Vec::new(),
                });
            }
        }

        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let ks_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ks"))
        });
        for ks in ks_files.iter().take(25) {
            if let Ok(raw) = read_text_file(ks) {
                let low: String = raw.chars().take(8192).collect::<String>().to_ascii_lowercase();
                if TYRANO_MARKERS_IN_KS.iter().any(|m| low.contains(m)) {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut scenario_ks = ctx.glob_rel("data/scenario/*.ks");
        if scenario_ks.is_empty() {
            scenario_ks = ctx.glob_rel("data/scenario/**/*.ks");
        }
        if !scenario_ks.is_empty() {
            for src in scenario_ks {
                let rel = src.strip_prefix(&ctx.root).unwrap_or(&src);
                let dst = work_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&src, &dst)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        for asar in ctx.find_by_name("app.asar") {
            if asar_has_tyrano(&asar) {
                let count = extract_ks_from_asar(&asar, work_dir)?;
                if count > 0 {
                    return Ok(work_dir.to_path_buf());
                }
            }
        }

        Err(VnccError::Extraction(format!(
            "No TyranoScript .ks files found or extracted from {}.",
            game_dir.display()
        )))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let all_ks = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ks"))
        });
        if all_ks.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .ks files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let filtered: Vec<PathBuf> = all_ks
            .iter()
            .filter(|p| !is_ignored_tyrano_rel(&rel_posix(script_dir, p)))
            .cloned()
            .collect();
        let ks_files = if filtered.is_empty() { all_ks } else { filtered };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();

        for ks_path in ks_files {
            let rel = rel_posix(script_dir, &ks_path);
            let extra = is_extra_script(&rel);
            let mut text = match read_text_file(&ks_path) {
                Ok(t) => t,
                Err(e) => {
                    warnings.push(format!("Failed reading {rel}: {e}"));
                    continue;
                }
            };

            text = ISCRIPT_RE.replace_all(&text, "").into_owned();
            text = AT_ISCRIPT_RE.replace_all(&text, "").into_owned();
            text = HTML_BLOCK_RE.replace_all(&text, "").into_owned();
            let mut current_speaker: Option<String> = None;

            for raw_line in text.lines() {
                let stripped = raw_line.trim();
                if stripped.is_empty() || stripped.starts_with(';') {
                    continue;
                }
                if stripped.starts_with('*') {
                    current_speaker = None;
                    continue;
                }

                if let Some(after_hash) = stripped.strip_prefix('#') {
                    let spk = after_hash
                        .trim()
                        .split_once(':')
                        .map_or(after_hash.trim(), |(a, _)| a.trim());
                    if spk.is_empty() {
                        current_speaker = None;
                    } else {
                        current_speaker = Some(spk.to_string());
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk)
                                .with_speaker(Some(spk.to_string()))
                                .with_extra(extra),
                        );
                    }
                    continue;
                }

                let has_clear = SPEAKER_CLEAR_TAG_RE.is_match(stripped);

                for caps in CHOICE_TAG_RE.captures_iter(stripped) {
                    let choice_txt = first_cap(&caps, &[1, 2, 3]).trim().to_string();
                    if !choice_txt.is_empty() && has_japanese(&choice_txt) {
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Choice, choice_txt)
                                .with_extra(extra),
                        );
                    }
                }

                if stripped.starts_with('@') {
                    if has_clear {
                        current_speaker = None;
                    }
                    let low = stripped.to_ascii_lowercase();
                    if low.starts_with("@glink") || low.starts_with("@button") {
                        if let Some(caps) = AT_CHOICE_TEXT_RE.captures(stripped) {
                            let c = first_cap(&caps, &[1, 2, 3]).trim().to_string();
                            if !c.is_empty() && has_japanese(&c) {
                                units.push(
                                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, c).with_extra(extra),
                                );
                                continue;
                            }
                        }
                    }
                    if has_japanese(stripped) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: stripped.to_string(),
                            reason: "tyrano_cmd".to_string(),
                        });
                    }
                    continue;
                }

                let without_choices = CHOICE_TAG_RE.replace_all(stripped, "");
                for m in INLINE_TAG_RE.find_iter(&without_choices) {
                    let tag_str = m.as_str();
                    if !RUBY_TAG_RE.is_match(tag_str) && has_japanese(tag_str) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: tag_str.to_string(),
                            reason: "tyrano_tag".to_string(),
                        });
                    }
                }

                let dialogue_txt = INLINE_TAG_RE
                    .replace_all(&without_choices, "")
                    .trim()
                    .to_string();
                if !dialogue_txt.is_empty() && has_japanese(&dialogue_txt) {
                    let kind = classify_text_kind(&dialogue_txt, current_speaker.as_deref(), false);
                    units.push(
                        ScriptUnit::ja(rel.clone(), kind, dialogue_txt)
                            .with_speaker(current_speaker.clone())
                            .with_extra(extra),
                    );
                }
                if has_clear {
                    current_speaker = None;
                }
            }
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }
}

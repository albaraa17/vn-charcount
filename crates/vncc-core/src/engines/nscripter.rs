use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static NSCR_RUBY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(([^/()\r\n]+)/([\u{3041}-\u{3096}\u{30A1}-\u{30F6}\u{30FC}\u{FF66}-\u{FF9F}]+)\)")
        .unwrap()
});
static NSCR_WAIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"![wds]\d*|!sd|#[0-9A-Fa-f]{6}").unwrap());
static NSCR_SELECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:select|selgosub|selnum)\b(.*)$").unwrap());
static QUOTED_STR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]*)""#).unwrap());
static SPEAKER_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static NUM_TXT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{1,2}\.txt$").unwrap());

const NSCR_CMD_PREFIXES: &[&str] = &[
    "bg ", "bgm ", "mp3 ", "wave ", "dwav ", "ld ", "cl ", "mov ", "add ", "sub ", "inc ", "dec ",
    "stralias ", "numalias ", "defsub ", "caption ", "versionstr ", "windoweffect ", "effect ",
    "setwindow ", "goto ", "gosub ", "return", "if ", "for ", "next", "reset", "end", "wait ",
    "delay ", "rmode ", "nsa",
];
const CLOSING_QUOTES: &[char] = &['」', '』', '）', '”'];

fn strip_nscr_controls(text: &str) -> String {
    let s = NSCR_RUBY_RE.replace_all(text, "$1");
    let s = NSCR_WAIT_RE.replace_all(&s, "");
    s.replace('@', "")
        .replace('\\', "")
        .replace('/', "")
        .replace('_', "")
        .trim()
        .to_string()
}

fn find_nscr_txt_files(folder: &Path) -> Vec<PathBuf> {
    collect_sorted_files(folder, |p| {
        let low = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        low == "nscript.txt" || NUM_TXT_RE.is_match(&low)
    })
}

pub struct NScripterPlugin;

impl EnginePlugin for NScripterPlugin {
    fn engine_id(&self) -> &'static str {
        "nscripter"
    }

    fn display_name(&self) -> &'static str {
        "NScripter / ONScripter"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        if ctx.has_name("nscript.dat") {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.97,
                reason: "Found nscript.dat".to_string(),
                warnings: Vec::new(),
            });
        }
        let has_num_txt =
            ctx.has_name("0.txt") || ctx.has_name("00.txt") || ctx.has_name("nscript.txt");
        let has_support = ctx.has_name("arc.nsa")
            || ctx.has_name("nscr.exe")
            || ctx.has_name("onscripter.exe")
            || !ctx.find_by_ext(".nsa").is_empty();

        if has_num_txt && has_support {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.95,
                reason: "Found NScripter scenario text (0.txt/00.txt) with .nsa / executable"
                    .to_string(),
                warnings: Vec::new(),
            });
        }
        if ctx.has_name("0.txt") || ctx.has_name("00.txt") {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.82,
                reason: "Found numbered NScripter script (0.txt / 00.txt)".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("nscript.dat"))
        })
        .is_empty()
            || !find_nscr_txt_files(script_dir).is_empty()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let dats = ctx.find_by_name("nscript.dat");
        if let Some(first_dat) = dats.first() {
            let raw = std::fs::read(first_dat)?;
            let decoded_bytes: Vec<u8> = raw.into_iter().map(|b| b ^ 0x84).collect();
            let decoded = decode_bytes(&decoded_bytes);
            std::fs::write(work_dir.join("nscript.txt"), decoded.as_bytes())?;
            return Ok(work_dir.to_path_buf());
        }

        let txt_files = find_nscr_txt_files(game_dir);
        if !txt_files.is_empty() {
            for p in txt_files {
                let rel = p.strip_prefix(game_dir).unwrap_or(&p);
                let dst = work_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&p, &dst)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        Err(VnccError::Extraction(format!(
            "No nscript.dat or 0.txt/00.txt scripts found in {}.",
            game_dir.display()
        )))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let dat_files = collect_sorted_files(script_dir, |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("nscript.dat"))
        });
        let txt_files = find_nscr_txt_files(script_dir);

        let mut sources: Vec<(String, String)> = Vec::new();
        for d in dat_files {
            let rel = rel_posix(script_dir, &d);
            let raw = std::fs::read(&d)?;
            let decoded_bytes: Vec<u8> = raw.into_iter().map(|b| b ^ 0x84).collect();
            sources.push((rel, decode_bytes(&decoded_bytes)));
        }
        for p in txt_files {
            let rel = rel_posix(script_dir, &p);
            sources.push((rel, read_text_file(&p)?));
        }

        if sources.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No NScripter scripts found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();

        for (rel, content) in sources {
            let extra = is_extra_script(&rel);
            let mut current_speaker: Option<String> = None;

            for raw_line in content.lines() {
                let line = raw_line.split_once(';').map_or(raw_line, |(a, _)| a).trim();
                if line.is_empty() || line.starts_with('*') || line.starts_with('~') {
                    current_speaker = None;
                    continue;
                }

                if let Some(caps) = NSCR_SELECT_RE.captures(line) {
                    current_speaker = None;
                    for qcaps in QUOTED_STR_RE.captures_iter(&caps[1]) {
                        let c_txt = strip_nscr_controls(&qcaps[1]);
                        if !c_txt.is_empty() && has_japanese(&c_txt) {
                            units.push(
                                ScriptUnit::ja(rel.clone(), UnitKind::Choice, c_txt)
                                    .with_extra(extra),
                            );
                        }
                    }
                    continue;
                }

                let low = line.to_ascii_lowercase();
                if NSCR_CMD_PREFIXES.iter().any(|p| low.starts_with(p))
                    || matches!(low.as_str(), "return" | "next" | "reset" | "end" | "nsa")
                {
                    current_speaker = None;
                    if has_japanese(line) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: line.to_string(),
                            reason: "nscr_cmd".to_string(),
                        });
                    }
                    continue;
                }

                let had_wait = line.ends_with('@') || line.ends_with('\\');
                if let Some(caps) = SPEAKER_BRACKET_RE.captures(line) {
                    let spk = caps[1].trim().to_string();
                    let rest = strip_nscr_controls(&caps[2]);
                    if !spk.is_empty() {
                        current_speaker = Some(spk.clone());
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                                .with_speaker(Some(spk))
                                .with_extra(extra),
                        );
                    }
                    if !rest.is_empty() && has_japanese(&rest) {
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Dialogue, rest.clone())
                                .with_speaker(current_speaker.clone())
                                .with_extra(extra),
                        );
                        if had_wait || rest.ends_with(CLOSING_QUOTES) {
                            current_speaker = None;
                        }
                    }
                    continue;
                }

                let cleaned = strip_nscr_controls(line);
                if !cleaned.is_empty() && has_japanese(&cleaned) {
                    let kind = classify_text_kind(&cleaned, current_speaker.as_deref(), false);
                    units.push(
                        ScriptUnit::ja(rel.clone(), kind, cleaned.clone())
                            .with_speaker(current_speaker.clone())
                            .with_extra(extra),
                    );
                    if had_wait || cleaned.ends_with(CLOSING_QUOTES) || current_speaker.is_none() {
                        current_speaker = None;
                    }
                }
            }
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }
}

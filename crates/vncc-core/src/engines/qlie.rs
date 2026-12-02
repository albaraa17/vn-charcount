use rayon::prelude::*;
use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::read_text_file;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static QLIE_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\[rb,([^,\]]+),([^\]]+)\]").unwrap());
static QLIE_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[^\[\]\r\n]+\]").unwrap());
static QLIE_SPEAKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static QLIE_SELECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\^(?:select|sel)\s*\((.*)\)$").unwrap());
static QLIE_SELECT_COMMA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\^(?:select|sel)\s*,\s*(.+)$").unwrap());
static QUOTED_STR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]*)""#).unwrap());

const QUOTE_OPEN: &[char] = &['「', '『', '（'];
const QUOTE_CLOSE: &[char] = &['」', '』', '）'];

fn clean_qlie_text(text: &str) -> String {
    let s = QLIE_RUBY_RE.replace_all(text, "$1");
    QLIE_TAG_RE.replace_all(&s, "").trim().to_string()
}

fn has_filepack_trailer(pack_path: &Path) -> bool {
    let Ok(meta) = pack_path.metadata() else {
        return false;
    };
    let size = meta.len();
    if size < 16 {
        return false;
    }
    let Ok(mut fh) = File::open(pack_path) else {
        return false;
    };
    let seek_pos = size.saturating_sub(64);
    if fh.seek(SeekFrom::Start(seek_pos)).is_err() {
        return false;
    }
    let mut tail = Vec::new();
    if fh.read_to_end(&mut tail).is_err() {
        return false;
    }
    tail.windows(11).any(|w| w == b"FilePackVer")
}

pub struct QliePlugin;

impl EnginePlugin for QliePlugin {
    fn engine_id(&self) -> &'static str {
        "qlie"
    }

    fn display_name(&self) -> &'static str {
        "Qlie"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for p in ctx.find_by_ext(".pack") {
            if has_filepack_trailer(&p) {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found Qlie FilePackVer archive ({name})"),
                    warnings: vec![
                        "Qlie .pack archives are usually encrypted; unpack with GARbro and pass --from-extracted if needed."
                            .to_string(),
                    ],
                });
            }
        }
        if !ctx.glob_rel("gamedata/*.pack").is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.90,
                reason: "Found GameData/*.pack Qlie archive".to_string(),
                warnings: Vec::new(),
            });
        }
        if !ctx
            .find_pe_markers(&[b"QLIE", b"FilePackVer"])
            .is_empty()
        {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.85,
                reason: "Found Qlie executable marker".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let s_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("s"))
        });
        for p in s_files.iter().take(15) {
            if let Ok(raw) = read_text_file(p) {
                let sample: String = raw.chars().take(4096).collect();
                if sample.lines().any(|l| l.trim_start().starts_with('^')) || has_japanese(&sample)
                {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let s_files = collect_sorted_files(game_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("s"))
        });
        if !s_files.is_empty() {
            for p in s_files {
                let rel = p.strip_prefix(game_dir).unwrap_or(&p);
                let dst = work_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&p, &dst)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        Err(VnccError::Extraction(
            "Qlie FilePackVer .pack archives are encrypted and require GARbro for unpacking. Extract .s scripts with GARbro and run with --from-extracted."
                .to_string(),
        ))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let s_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("s"))
        });
        if s_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No Qlie .s scripts found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let jobs: Vec<(PathBuf, String)> = s_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(p, rel): &(PathBuf, String)| -> Result<(Vec<ScriptUnit>, Vec<SkippedUnit>)> {
            let extra = is_extra_script(rel);
            let content = read_text_file(p)?;
            let mut units = Vec::new();
            let mut skipped = Vec::new();
            let mut current_speaker: Option<String> = None;

            for raw_line in content.lines() {
                let raw_no_comment = raw_line.split_once("//").map_or(raw_line, |(a, _)| a);
                let line = raw_no_comment.trim();
                if line.is_empty()
                    || line.starts_with('@')
                    || line.starts_with('％')
                    || line.starts_with('%')
                {
                    continue;
                }

                if line.starts_with('\\') {
                    current_speaker = None;
                    if has_japanese(line) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: line.to_string(),
                            reason: "qlie_cmd".to_string(),
                        });
                    }
                    continue;
                }

                if line.starts_with('^') {
                    current_speaker = None;
                    if let Some(caps) = QLIE_SELECT_RE.captures(line) {
                        for qcaps in QUOTED_STR_RE.captures_iter(&caps[1]) {
                            let c_txt = clean_qlie_text(&qcaps[1]);
                            if !c_txt.is_empty() && has_japanese(&c_txt) {
                                units.push(
                                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, c_txt)
                                        .with_extra(extra),
                                );
                            }
                        }
                    } else if let Some(caps) = QLIE_SELECT_COMMA_RE.captures(line) {
                        for part in caps[1].split(',') {
                            let stripped = part.trim().trim_matches(['"', '\'']);
                            let c_txt = clean_qlie_text(stripped);
                            if !c_txt.is_empty() && has_japanese(&c_txt) {
                                units.push(
                                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, c_txt)
                                        .with_extra(extra),
                                );
                            }
                        }
                    } else if has_japanese(line) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: line.to_string(),
                            reason: "qlie_cmd".to_string(),
                        });
                    }
                    continue;
                }

                if let Some(caps) = QLIE_SPEAKER_RE.captures(line) {
                    let spk = caps[1].trim().to_string();
                    let rest = clean_qlie_text(&caps[2]);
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
                        if rest.ends_with(QUOTE_CLOSE) {
                            current_speaker = None;
                        }
                    }
                    continue;
                }

                if raw_no_comment
                    .trim_start_matches([' ', '\t'])
                    .starts_with('\u{3000}')
                    && !line.starts_with(QUOTE_OPEN)
                {
                    current_speaker = None;
                }

                let cleaned = clean_qlie_text(line);
                if !cleaned.is_empty() && has_japanese(&cleaned) {
                    let is_dlg = current_speaker.is_some() || cleaned.starts_with(QUOTE_OPEN);
                    units.push(
                        ScriptUnit::ja(
                            rel.clone(),
                            if is_dlg {
                                UnitKind::Dialogue
                            } else {
                                UnitKind::Narration
                            },
                            cleaned.clone(),
                        )
                        .with_speaker(if is_dlg {
                            current_speaker.clone()
                        } else {
                            None
                        })
                        .with_extra(extra),
                    );
                    if current_speaker.is_some() && cleaned.ends_with(QUOTE_CLOSE) {
                        current_speaker = None;
                    }
                }
            }
            Ok((units, skipped))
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
}

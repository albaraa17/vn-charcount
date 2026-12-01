use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit};
use crate::utils::encoding::decode_utf8_lossy;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const MRGD_MAGIC: &[u8; 6] = b"mrgd00";

static TM_RUBY_ANGLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([^|<>\r\n]+)\|([^>\r\n]+)>").unwrap());
static TM_CTRL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@[A-Za-z]\d*|@[A-Za-z]").unwrap());

fn clean_tm_text(text: &str) -> String {
    let s = TM_RUBY_ANGLE_RE.replace_all(text, "$1");
    let s = TM_CTRL_RE.replace_all(&s, "");
    s.replace('\r', "").trim().to_string()
}

fn parse_mrgd_entries(data: &[u8]) -> Result<Vec<(usize, usize)>> {
    if data.len() < 8 || &data[..6] != MRGD_MAGIC {
        return Err(VnccError::Extraction(
            "Invalid Type-Moon mrgd00 header".to_string(),
        ));
    }
    let count = u16::from_le_bytes([data[6], data[7]]) as usize;
    let base = 8 + count * 8;
    if count == 0 || base > data.len() {
        return Err(VnccError::Extraction(
            "Corrupt Type-Moon mrgd00 table".to_string(),
        ));
    }

    let mut starts = Vec::with_capacity(count);
    for i in 0..count {
        let pos = 8 + i * 8;
        let so = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        let ro = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
        starts.push(base + so * 2048 + ro);
    }

    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        let start = starts[i].min(data.len());
        let end = starts
            .get(i + 1)
            .copied()
            .unwrap_or(data.len())
            .max(start)
            .min(data.len());
        spans.push((start, end));
    }
    Ok(spans)
}

pub struct TypeMoonPlugin;

impl EnginePlugin for TypeMoonPlugin {
    fn engine_id(&self) -> &'static str {
        "typemoon"
    }

    fn display_name(&self) -> &'static str {
        "Type-Moon (mrgd00)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for p in ctx.find_by_name("script_text.mrg") {
            if ctx.peek_magic(&p, 6).as_slice() == MRGD_MAGIC {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.96,
                    reason: format!("Found Type-Moon mrgd00 script archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        if ctx.has_name("allpac.hed") {
            for mrg in ctx.find_by_ext(".mrg") {
                if ctx.peek_magic(&mrg, 6).as_slice() == MRGD_MAGIC {
                    let name = mrg.file_name().unwrap_or_default().to_string_lossy();
                    return Some(DetectResult {
                        engine_id: self.engine_id().to_string(),
                        display_name: self.display_name().to_string(),
                        confidence: 0.94,
                        reason: format!("Found Type-Moon allpac.hed + {name}"),
                        warnings: Vec::new(),
                    });
                }
            }
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let mrgs = collect_sorted_files(script_dir, |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("script_text.mrg"))
        });
        for p in mrgs {
            if let Ok(bytes) = std::fs::read(&p) {
                if bytes.starts_with(MRGD_MAGIC) {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let targets: Vec<PathBuf> = ctx
            .find_by_name("script_text.mrg")
            .into_iter()
            .filter(|p| ctx.peek_magic(p, 6).as_slice() == MRGD_MAGIC)
            .collect();
        if targets.is_empty() {
            return Err(VnccError::Extraction(format!(
                "No valid script_text.mrg found in {}.",
                game_dir.display()
            )));
        }
        for p in targets {
            let rel = p.strip_prefix(&ctx.root).unwrap_or(&p);
            let dst = work_dir.join(rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&p, &dst)?;
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let mrg_files = collect_sorted_files(script_dir, |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("script_text.mrg"))
        });
        if mrg_files.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No script_text.mrg found in {}",
                script_dir.display()
            )));
        }

        let mut units: Vec<ScriptUnit> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        for p in mrg_files {
            let rel = rel_posix(script_dir, &p);
            let extra = is_extra_script(&rel);
            let data = std::fs::read(&p)?;
            let spans = match parse_mrgd_entries(&data) {
                Ok(s) => s,
                Err(e) => {
                    warnings.push(format!("{rel}: {e}"));
                    continue;
                }
            };
            if spans.len() < 2 {
                continue;
            }

            let idx_blob = &data[spans[0].0..spans[0].1];
            let text_blob = &data[spans[1].0..spans[1].1];

            let mut raw_lines: Vec<String> = Vec::new();
            if idx_blob.len() >= 8 && idx_blob.len() % 4 == 0 {
                let offs: Vec<usize> = idx_blob
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize)
                    .collect();
                if !offs.is_empty()
                    && offs[0] == 0
                    && *offs.last().unwrap() <= text_blob.len()
                    && offs.windows(2).all(|w| w[0] <= w[1])
                {
                    for i in 0..offs.len() {
                        let s_off = offs[i];
                        let e_off = offs.get(i + 1).copied().unwrap_or(text_blob.len());
                        let mut chunk = &text_blob[s_off..e_off];
                        while let Some(&0) = chunk.last() {
                            chunk = &chunk[..chunk.len() - 1];
                        }
                        if !chunk.is_empty() {
                            raw_lines.push(decode_utf8_lossy(chunk));
                        }
                    }
                }
            }

            if raw_lines.is_empty() {
                raw_lines = decode_utf8_lossy(text_blob)
                    .lines()
                    .map(|s| s.to_string())
                    .collect();
            }

            for line in raw_lines {
                let cleaned = clean_tm_text(&line);
                if cleaned.is_empty() || !has_japanese(&cleaned) {
                    continue;
                }
                let kind = classify_text_kind(&cleaned, None, false);
                units.push(ScriptUnit::ja(&rel, kind, cleaned).with_extra(extra));
            }
        }

        Ok(ParseResult {
            units,
            skipped: Vec::new(),
            warnings,
        })
    }
}

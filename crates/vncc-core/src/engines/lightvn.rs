use rayon::prelude::*;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::read_text_file;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::{normalize_path, ScanContext};

pub const DEFAULT_LIGHTVN_KEY: &[u8] = b"d6c5fKI3GgBWpZF3Tz6ia3kF0";

static LIGHTVN_SPEAKER_QUOTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^\s「『（、。！？…—―・]{1,16})(「[^」]*」)$").unwrap());
static LIGHTVN_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<ruby\s+[^>]*>([^<]*)</(?:ruby)?>").unwrap());
static LIGHTVN_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());
static LIGHTVN_BLOCK_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
static LIGHTVN_IDENT_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|移動\d*|特殊効果|待機)(?:[\s　]|$)").unwrap()
});
static QUOTED_OPT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""([^"]+)""#).unwrap());

const LIGHTVN_CMD_PREFIXES: &[&str] = &[
    "~", "bg ", "bgm ", "se ", "chara ", "wait ", "fade", "jump ", "call ", "label ", "var ",
    "if ",
];

/// Decrypt (or symmetrically encrypt) Light.vn `.mcdat` bytes using dual-end XOR.
pub fn decrypt_mcdat_bytes(data: &[u8], full: bool, key: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let n = out.len();
    let kl = key.len();
    if n == 0 || kl == 0 {
        return out;
    }
    let lim = if full { n } else { n.min(100) };
    for i in 0..lim {
        out[i] ^= key[i % kl];
    }
    for i in 1..lim {
        out[n - i] ^= key[i % kl];
    }
    out
}

fn strip_cont_dot(s: &str) -> &str {
    if let Some(after) = s.strip_prefix('.') {
        if let Some(ch) = after.chars().next() {
            if ch == '\u{3000}'
                || ch == '「'
                || ch == '『'
                || ch == '（'
                || ('\u{3040}'..='\u{9FFF}').contains(&ch)
            {
                return after;
            }
        }
    }
    s
}

fn clean_lightvn_text(text: &str) -> String {
    let s = LIGHTVN_RUBY_RE.replace_all(text, "$1");
    let s = LIGHTVN_TAG_RE.replace_all(&s, "");
    let s = s.trim();
    strip_cont_dot(s).trim().to_string()
}

fn is_ignored_lightvn_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/").to_ascii_lowercase();
    let low = norm.trim_start_matches('/');
    low.starts_with("shaders/")
        || low.starts_with("plugins/")
        || low.contains("/shaders/")
        || low.contains("/plugins/")
}

fn resolve_mcdat_source(game_dir: &Path, manifest_dir: &Path, phys_rel: &str) -> Option<PathBuf> {
    let rel_clean = phys_rel.replace('\\', "/");
    let rel_clean = rel_clean.trim_start_matches('/');
    let cand = game_dir.join(rel_clean);
    if cand.is_file() {
        return Some(cand);
    }
    if let Some(fname) = Path::new(rel_clean).file_name() {
        let fallback = manifest_dir.join(fname);
        if fallback.is_file() {
            return Some(fallback);
        }
    }
    None
}

fn read_lightvn_mcdat_entries_in_memory(
    game_dir: &Path,
    key: &[u8],
    ctx: Option<&ScanContext>,
) -> Result<Vec<(String, Vec<u8>)>> {
    let owned_ctx;
    let scan = match ctx {
        Some(c) => c,
        None => {
            owned_ctx = ScanContext::new(game_dir);
            &owned_ctx
        }
    };
    let manifests = scan.find_by_name("0.mcdat");
    if manifests.is_empty() {
        return Err(VnccError::Extraction(
            "Light.vn 0.mcdat manifest not found; unpack Data/Scripts externally and pass --from-extracted."
                .to_string(),
        ));
    }

    let manifest_path = &manifests[0];
    let raw_manifest = decrypt_mcdat_bytes(&std::fs::read(manifest_path)?, true, key);
    let manifest_text = std::str::from_utf8(raw_manifest.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw_manifest))
        .map_err(|_| {
            VnccError::Extraction(
                "Could not decrypt Light.vn 0.mcdat manifest with standard key; unpack Data/Scripts externally and pass --from-extracted."
                    .to_string(),
            )
        })?;
    let manifest_map: BTreeMap<String, serde_json::Value> = serde_json::from_str(manifest_text)
        .map_err(|_| {
            VnccError::Extraction(
                "Could not decrypt Light.vn 0.mcdat manifest with standard key; unpack Data/Scripts externally and pass --from-extracted."
                    .to_string(),
            )
        })?;

    let manifest_dir = manifest_path.parent().unwrap_or(&scan.root);
    let mut jobs: Vec<(String, PathBuf)> = Vec::new();
    for (virt_path, phys_val) in manifest_map {
        let Some(phys_rel) = phys_val.as_str() else {
            continue;
        };
        let norm = virt_path.replace('\\', "/");
        let norm = norm.trim_start_matches('/');
        let low = norm.to_ascii_lowercase();
        let is_csv = low.ends_with(".csv");
        let is_script_txt = low.ends_with(".txt")
            && (low.starts_with("scripts/") || low.starts_with("data/scripts/"))
            && !is_ignored_lightvn_rel(&low);
        if !is_csv && !is_script_txt {
            continue;
        }
        let Some(src) = resolve_mcdat_source(&scan.root, manifest_dir, phys_rel) else {
            continue;
        };
        let rel_parts: Vec<&str> = norm
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if rel_parts.is_empty() {
            continue;
        }
        jobs.push((rel_parts.join("/"), src));
    }

    if jobs.is_empty() {
        return Err(VnccError::Extraction(
            "Light.vn 0.mcdat manifest yielded no readable script or CSV files; unpack externally and pass --from-extracted."
                .to_string(),
        ));
    }

    let read_one = |(rel, src): &(String, PathBuf)| -> Result<(String, Vec<u8>)> {
        let raw = std::fs::read(src)?;
        Ok((rel.clone(), decrypt_mcdat_bytes(&raw, false, key)))
    };

    let decoded: Vec<Result<(String, Vec<u8>)>> = if jobs.len() >= 4 {
        jobs.par_iter().map(read_one).collect()
    } else {
        jobs.iter().map(read_one).collect()
    };

    let mut out = Vec::with_capacity(decoded.len());
    for item in decoded {
        out.push(item?);
    }
    Ok(out)
}

pub fn unpack_lightvn_mcdat(
    game_dir: &Path,
    work_dir: &Path,
    key: &[u8],
    ctx: Option<&ScanContext>,
) -> Result<Vec<PathBuf>> {
    let entries = read_lightvn_mcdat_entries_in_memory(game_dir, key, ctx)?;
    std::fs::create_dir_all(work_dir)?;
    let work_norm = normalize_path(work_dir);
    let mut written = Vec::with_capacity(entries.len());

    for (rel, dec) in entries {
        let mut dst = work_norm.clone();
        for p in rel.split('/') {
            dst.push(p);
        }
        if !dst.starts_with(&work_norm) {
            continue;
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dst, dec)?;
        written.push(dst);
    }

    Ok(written)
}

fn find_jp_csv_column(row: &csv::StringRecord) -> Option<usize> {
    row.iter().position(|col| {
        matches!(
            col.trim().to_ascii_lowercase().as_str(),
            "jpn" | "jp" | "ja" | "japanese" | "text_jp" | "text_ja"
        )
    })
}

fn is_lightvn_story_csv(path: &Path) -> bool {
    let Ok(content) = read_text_file(path) else {
        return false;
    };
    let head: String = content.chars().take(2048).collect();
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(head.as_bytes());
    for rec in rdr.records().flatten() {
        if rec.iter().any(|c| !c.trim().is_empty()) {
            return find_jp_csv_column(&rec).is_some();
        }
    }
    false
}

fn emit_lightvn_text(text: &str, rel: &str, extra: bool, units: &mut Vec<ScriptUnit>) {
    if let Some(caps) = LIGHTVN_SPEAKER_QUOTE_RE.captures(text) {
        let spk = caps[1].trim().to_string();
        let dlg = caps[2].trim().to_string();
        units.push(
            ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                .with_speaker(Some(spk.clone()))
                .with_extra(extra),
        );
        if has_japanese(&dlg) {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Dialogue, dlg)
                    .with_speaker(Some(spk))
                    .with_extra(extra),
            );
        }
        return;
    }

    let kind = if text.starts_with('「') || text.starts_with('『') {
        UnitKind::Dialogue
    } else {
        UnitKind::Narration
    };
    units.push(ScriptUnit::ja(rel, kind, text.to_string()).with_extra(extra));
}

pub(crate) fn parse_lightvn_csv_content(
    content: &str,
    rel: &str,
) -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
    let mut units = Vec::new();
    let skipped = Vec::new();
    let extra = is_extra_script(rel);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(content.as_bytes());
    let mut recs = rdr.records();

    let mut jp_col = None;
    for rec in recs.by_ref().flatten() {
        if rec.iter().any(|c| !c.trim().is_empty()) {
            jp_col = find_jp_csv_column(&rec);
            break;
        }
    }
    let Some(col) = jp_col else {
        return (units, skipped);
    };

    for rec in recs.flatten() {
        let Some(cell) = rec.get(col) else {
            continue;
        };
        let cleaned = clean_lightvn_text(cell);
        if !cleaned.is_empty() && has_japanese(&cleaned) {
            emit_lightvn_text(&cleaned, rel, extra, &mut units);
        }
    }
    (units, skipped)
}

fn parse_lightvn_csvs(csv_files: &[PathBuf], script_dir: &Path) -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
    let jobs: Vec<(&PathBuf, String)> = csv_files
        .iter()
        .filter_map(|p| {
            let rel = rel_posix(script_dir, p);
            (!is_ignored_lightvn_rel(&rel)).then_some((p, rel))
        })
        .collect();

    let parse_one = |(p, rel): &(&PathBuf, String)| -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
        let Ok(content) = read_text_file(p) else {
            return (Vec::new(), Vec::new());
        };
        parse_lightvn_csv_content(&content, rel)
    };

    let results: Vec<_> = if jobs.len() >= 4 {
        jobs.par_iter().map(parse_one).collect()
    } else {
        jobs.iter().map(parse_one).collect()
    };

    let mut units = Vec::new();
    let mut skipped = Vec::new();
    for (u, s) in results {
        units.extend(u);
        skipped.extend(s);
    }
    (units, skipped)
}

pub struct LightVnPlugin;

impl EnginePlugin for LightVnPlugin {
    fn engine_id(&self) -> &'static str {
        "lightvn"
    }

    fn display_name(&self) -> &'static str {
        "Light.vn"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let mcdats = ctx.find_by_ext(".mcdat");
        let has_light_exe = ctx.has_name("LightTests.exe")
            || !ctx.find_pe_markers(&[b"Light.vn", b"LightVN"]).is_empty();
        if !mcdats.is_empty() && has_light_exe {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.94,
                reason: "Found Light.vn runtime and .mcdat archives".to_string(),
                warnings: Vec::new(),
            });
        }
        if !ctx.glob_rel("data/scripts/*.txt").is_empty() && has_light_exe {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.92,
                reason: "Found Light.vn runtime with loose Data/Scripts/*.txt".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let csvs = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("csv"))
        });
        for p in csvs.into_iter().take(15) {
            if is_lightvn_story_csv(&p) {
                return true;
            }
        }
        let txts = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"))
        });
        for p in txts.into_iter().take(15) {
            if let Ok(text) = read_text_file(&p) {
                let lines: Vec<&str> = text.lines().take(40).collect();
                let has_cmd = lines.iter().any(|l| {
                    let t = l.trim_start();
                    t.starts_with('~') || t.starts_with("chara ") || t.starts_with("bg ")
                });
                if has_cmd && lines.iter().any(|l| has_japanese(l)) {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut scripts = ctx.glob_rel("data/scripts/*.txt");
        if scripts.is_empty() {
            scripts = ctx.glob_rel("data/scripts/**/*.txt");
        }
        if scripts.is_empty() {
            scripts = ctx.glob_rel("data/scripts/*.csv");
        }
        if scripts.is_empty() {
            scripts = ctx.glob_rel("data/scripts/**/*.csv");
        }
        if !scripts.is_empty() {
            for p in scripts {
                let rel = p.strip_prefix(&ctx.root).unwrap_or(&p);
                let dst = work_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&p, &dst)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        if ctx.has_name("0.mcdat") {
            unpack_lightvn_mcdat(game_dir, work_dir, DEFAULT_LIGHTVN_KEY, Some(&ctx))?;
            return Ok(work_dir.to_path_buf());
        }

        Err(VnccError::Extraction(
            "Light.vn .mcdat archives could not be unpacked; unpack Data/Scripts externally and pass --from-extracted."
                .to_string(),
        ))
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let csv_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("csv"))
        });
        if !csv_files.is_empty() {
            let (csv_units, csv_skipped) = parse_lightvn_csvs(&csv_files, script_dir);
            if !csv_units.is_empty() {
                return Ok(ParseResult {
                    units: csv_units,
                    skipped: csv_skipped,
                    warnings: Vec::new(),
                });
            }
        }

        let txt_files = collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"))
        });
        if txt_files.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No Light.vn scripts found in {}",
                script_dir.display()
            )));
        }

        let jobs: Vec<(PathBuf, String)> = txt_files
            .into_iter()
            .filter_map(|p| {
                let rel = rel_posix(script_dir, &p);
                (!is_ignored_lightvn_rel(&rel)).then_some((p, rel))
            })
            .collect();

        let parse_one = |(p, rel): &(PathBuf, String)| -> Result<(Vec<ScriptUnit>, Vec<SkippedUnit>)> {
            let raw_text = read_text_file(p)?;
            Ok(parse_lightvn_txt_content(&raw_text, rel))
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
        let mut loose = ctx.glob_rel("data/scripts/*.txt");
        if loose.is_empty() {
            loose = ctx.glob_rel("data/scripts/**/*.txt");
        }
        if loose.is_empty() {
            loose = ctx.glob_rel("data/scripts/*.csv");
        }
        if loose.is_empty() {
            loose = ctx.glob_rel("data/scripts/**/*.csv");
        }
        let entries: Vec<(String, Vec<u8>)> = if !loose.is_empty() {
            let mut out = Vec::with_capacity(loose.len());
            for p in loose {
                let rel = rel_posix(&ctx.root, &p);
                let Ok(bytes) = std::fs::read(&p) else {
                    return None;
                };
                out.push((rel, bytes));
            }
            out
        } else if ctx.has_name("0.mcdat") {
            match read_lightvn_mcdat_entries_in_memory(game_dir, DEFAULT_LIGHTVN_KEY, Some(&ctx)) {
                Ok(items) => items,
                Err(_) => return None,
            }
        } else {
            return None;
        };

        let mut csv_jobs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut txt_jobs: Vec<(String, Vec<u8>)> = Vec::new();
        for (rel, bytes) in entries {
            let low = rel.to_ascii_lowercase();
            if is_ignored_lightvn_rel(&rel) {
                continue;
            }
            if low.ends_with(".csv") {
                csv_jobs.push((rel, bytes));
            } else if low.ends_with(".txt") {
                txt_jobs.push((rel, bytes));
            }
        }

        if !csv_jobs.is_empty() {
            csv_jobs.sort_by(|a, b| a.0.cmp(&b.0));
            let parse_csv = |(rel, bytes): &(String, Vec<u8>)| -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
                let content = crate::utils::encoding::decode_bytes(bytes);
                parse_lightvn_csv_content(&content, rel)
            };
            let res_csv: Vec<_> = if csv_jobs.len() >= 4 {
                csv_jobs.par_iter().map(parse_csv).collect()
            } else {
                csv_jobs.iter().map(parse_csv).collect()
            };
            let mut units = Vec::new();
            let mut skipped = Vec::new();
            for (u, s) in res_csv {
                units.extend(u);
                skipped.extend(s);
            }
            if !units.is_empty() {
                return Some(Ok(ParseResult {
                    units,
                    skipped,
                    warnings: Vec::new(),
                }));
            }
        }

        if txt_jobs.is_empty() {
            return Some(Ok(ParseResult::with_warning(format!(
                "No Light.vn scripts found in {}",
                game_dir.display()
            ))));
        }

        txt_jobs.sort_by(|a, b| a.0.cmp(&b.0));
        let parse_txt = |(rel, bytes): &(String, Vec<u8>)| -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
            let raw_text = crate::utils::encoding::decode_bytes(bytes);
            parse_lightvn_txt_content(&raw_text, rel)
        };
        let res_txt: Vec<_> = if txt_jobs.len() >= 4 {
            txt_jobs.par_iter().map(parse_txt).collect()
        } else {
            txt_jobs.iter().map(parse_txt).collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for (u, s) in res_txt {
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

pub(crate) fn parse_lightvn_txt_content(
    raw_text: &str,
    rel: &str,
) -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
    let extra = is_extra_script(rel);
    let content = LIGHTVN_BLOCK_COMMENT_RE.replace_all(raw_text, "");
    let mut units = Vec::new();
    let mut skipped = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with("//")
            || line.starts_with('#')
        {
            continue;
        }
        let low_line = line.to_ascii_lowercase();
        if LIGHTVN_CMD_PREFIXES.iter().any(|pfx| low_line.starts_with(pfx))
            || LIGHTVN_IDENT_CMD_RE.is_match(line)
        {
            if (low_line.starts_with("~choice") || low_line.starts_with("~select"))
                && has_japanese(line)
            {
                for caps in QUOTED_OPT_RE.captures_iter(line) {
                    let opt = &caps[1];
                    if has_japanese(opt) {
                        units.push(
                            ScriptUnit::ja(rel, UnitKind::Choice, opt.to_string())
                                .with_extra(extra),
                        );
                    }
                }
            } else if has_japanese(line) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text: line.to_string(),
                    reason: "lightvn_cmd".to_string(),
                });
            }
            continue;
        }

        let cleaned = clean_lightvn_text(line);
        if !cleaned.is_empty() && has_japanese(&cleaned) {
            emit_lightvn_text(&cleaned, rel, extra, &mut units);
        }
    }

    (units, skipped)
}

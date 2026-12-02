use rayon::prelude::*;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use walkdir::WalkDir;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::siglus_native::{parse_dat_dir_native, parse_scene_pck_native};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::extractors::external::clear_dir;
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, ToolStatus, UnitKind};
use crate::utils::encoding::read_text_file;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;
use crate::utils::subprocess::{find_tool, run_tool};

static SIGLUS_RUBY_CURLY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[｛{]([^／/｝}\r\n]+?)[／/]([^｝}\r\n]+?)[｝}]").unwrap());
static SIGLUS_RUBY_HASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#ruby\(([^,)\r\n]+),[^)\r\n]*\)").unwrap());
static SS_BLOCK_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
static SS_SPEAKER_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static SS_CENTER_TEXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"@テキスト中央表示\s*\(\s*"([^"]*)""#).unwrap());
static SS_SEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsel(?:btn)?\s*\((.*)\)").unwrap());
static QUOTED_STR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""((?:[^"\\]|\\.)*)""#).unwrap());

const CLOSING_QUOTES: &[char] = &['」', '』', '）', '”'];

fn unescape_csv_text(text: &str) -> String {
    if text.is_empty() || !text.contains('\\') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if bytes[i] != b'\\' || i + 1 >= n {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let nxt = bytes[i + 1];
        match nxt {
            b'n' => {
                out.push('\n');
                i += 2;
            }
            b'r' => {
                out.push('\r');
                i += 2;
            }
            b't' => {
                out.push('\t');
                i += 2;
            }
            b'\\' => {
                out.push('\\');
                i += 2;
            }
            b'u' if i + 6 <= n => {
                let hex_part = &text[i + 2..i + 6];
                if hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if let Ok(cp) = u32::from_str_radix(hex_part, 16) {
                        if (0xD800..=0xDFFF).contains(&cp) {
                            i += 6;
                            continue;
                        }
                    }
                }
                out.push('\\');
                out.push('u');
                i += 2;
            }
            other => {
                if let Some(ch) = text[i + 1..].chars().next() {
                    out.push('\\');
                    out.push(ch);
                    i += 1 + ch.len_utf8();
                } else {
                    out.push('\\');
                    out.push(other as char);
                    i += 2;
                }
            }
        }
    }
    out
}

fn strip_siglus_markup(text: &str) -> String {
    let c1 = SIGLUS_RUBY_CURLY_RE.replace_all(text, "$1");
    SIGLUS_RUBY_HASH_RE.replace_all(&c1, "$1").into_owned()
}

pub(crate) fn scene_dat_files(folder: &Path) -> Vec<PathBuf> {
    collect_sorted_files(folder, |p| {
        if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dat")) {
            return false;
        }
        let low = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
        low != "gameexe.dat" && low != "暗号.dat"
    })
}

fn has_dat_csv(folder: &Path) -> bool {
    WalkDir::new(folder).into_iter().flatten().any(|e| {
        e.file_type().is_file()
            && e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".dat.csv")
    })
}

fn run_siglus_textmap_parallel(
    ssu: &str,
    work_dir: &Path,
    dat_files: &[PathBuf],
    winning_angou: Option<&Path>,
) -> Result<()> {
    let workers = rayon::current_num_threads().min(8).min(dat_files.len()).max(1);
    let angou_files: Vec<PathBuf> = WalkDir::new(work_dir)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file() && e.file_name().to_string_lossy() == "暗号.dat")
        .map(|e| e.into_path())
        .collect();

    let mut ordered = dat_files.to_vec();
    ordered.sort_by(|a, b| {
        let sa = a.metadata().map_or(0, |m| m.len());
        let sb = b.metadata().map_or(0, |m| m.len());
        sb.cmp(&sa).then_with(|| a.cmp(b))
    });

    let mut shard_dirs = Vec::with_capacity(workers);
    let mut shard_loads = vec![0u64; workers];
    let mut shard_assignments: Vec<Vec<(PathBuf, PathBuf)>> = vec![Vec::new(); workers];

    for i in 0..workers {
        let sd = work_dir.join(format!("_vncc_shard_{i}"));
        std::fs::create_dir_all(&sd)?;
        for ang in &angou_files {
            if let Some(name) = ang.file_name() {
                std::fs::copy(ang, sd.join(name))?;
            }
        }
        shard_dirs.push(sd);
    }

    let run_result = (|| -> Result<()> {
        for orig_dat in ordered {
            let target_idx = shard_loads
                .iter()
                .enumerate()
                .min_by_key(|(_, load)| *load)
                .map_or(0, |(idx, _)| idx);
            let rel = orig_dat.strip_prefix(work_dir).unwrap_or(&orig_dat);
            let shard_dat = shard_dirs[target_idx].join(rel);
            if let Some(parent) = shard_dat.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let sz = orig_dat.metadata().map_or(0, |m| m.len());
            std::fs::rename(&orig_dat, &shard_dat)?;
            shard_assignments[target_idx].push((orig_dat, shard_dat));
            shard_loads[target_idx] += sz;
        }

        let results: Vec<(Option<i32>, String)> = shard_dirs
            .par_iter()
            .map(|sd| {
                let mut cmd = vec![ssu.to_string(), "-m".to_string(), sd.to_string_lossy().into_owned()];
                if let Some(ang) = winning_angou {
                    cmd.push("--angou".to_string());
                    cmd.push(ang.to_string_lossy().into_owned());
                }
                match run_tool(&cmd, None, Duration::from_secs(300)) {
                    Ok(out) => {
                        let msg = if !out.stderr.trim().is_empty() {
                            out.stderr.trim().to_string()
                        } else {
                            out.stdout.trim().to_string()
                        };
                        (out.status_code, msg)
                    }
                    Err(e) => (None, e.to_string()),
                }
            })
            .collect();

        for sd in &shard_dirs {
            for entry in WalkDir::new(sd).into_iter().flatten() {
                if entry.file_type().is_file()
                    && entry
                        .file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .ends_with(".dat.csv")
                {
                    let rel = entry.path().strip_prefix(sd).unwrap_or(entry.path());
                    let dst = work_dir.join(rel);
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::rename(entry.path(), &dst)?;
                }
            }
        }

        for pairs in &shard_assignments {
            for (orig_dat, shard_dat) in pairs {
                if shard_dat.exists() && !orig_dat.exists() {
                    if let Some(parent) = orig_dat.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let _ = std::fs::rename(shard_dat, orig_dat);
                }
            }
        }

        for (rc, err) in results {
            if rc != Some(0) && !has_dat_csv(work_dir) {
                return Err(VnccError::Extraction(format!(
                    "siglus-ssu -m failed on extracted .dat files: {err}"
                )));
            }
        }
        Ok(())
    })();

    for sd in &shard_dirs {
        let _ = std::fs::remove_dir_all(sd);
    }
    run_result
}

pub(crate) fn parse_siglus_textmap_rows(
    rel: &str,
    rows: &[(i32, String)],
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    let extra = is_extra_script(rel);
    let mut pending_speaker: Option<String> = None;

    for (kind_num, raw_text) in rows {
        let text = strip_siglus_markup(raw_text).trim().to_string();
        if text.is_empty() {
            continue;
        }

        if *kind_num == 1 {
            let kind = classify_text_kind(&text, pending_speaker.as_deref(), false);
            units.push(
                ScriptUnit::ja(rel, kind, text)
                    .with_speaker(pending_speaker.take())
                    .with_extra(extra),
            );
        } else if *kind_num == 2 {
            pending_speaker = Some(text.clone());
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, text.clone())
                    .with_speaker(Some(text))
                    .with_extra(extra),
            );
        } else {
            pending_speaker = None;
            if has_japanese(&text) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text,
                    reason: "siglus_other".to_string(),
                });
            }
        }
    }
}

fn parse_dat_csv_files(base_dir: &Path, csv_files: &[PathBuf]) -> ParseResult {
    let parse_one = |csv_path: &PathBuf| -> (Vec<ScriptUnit>, Vec<SkippedUnit>, Vec<String>) {
        let rel = rel_posix(base_dir, csv_path);
        let raw_bytes = match std::fs::read(csv_path) {
            Ok(b) => b,
            Err(e) => {
                return (Vec::new(), Vec::new(), vec![format!("Failed reading {rel}: {e}")]);
            }
        };
        let slice = raw_bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw_bytes);
        let mut rdr = csv::ReaderBuilder::new().has_headers(true).from_reader(slice);
        let headers = match rdr.headers() {
            Ok(h) => h.clone(),
            Err(e) => {
                return (Vec::new(), Vec::new(), vec![format!("Failed reading {rel}: {e}")]);
            }
        };
        let kind_col = headers.iter().position(|h| h == "kind");
        let orig_col = headers.iter().position(|h| h == "original");

        let mut rows = Vec::new();
        let mut warns = Vec::new();
        for rec_res in rdr.records() {
            let record = match rec_res {
                Ok(r) => r,
                Err(e) => {
                    warns.push(format!("Failed reading {rel}: {e}"));
                    break;
                }
            };
            let raw_orig = orig_col.and_then(|i| record.get(i)).unwrap_or("");
            let unescaped = unescape_csv_text(raw_orig);
            let kind_num: i32 = kind_col
                .and_then(|i| record.get(i))
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(3);
            rows.push((kind_num, unescaped));
        }

        let mut u = Vec::new();
        let mut s = Vec::new();
        parse_siglus_textmap_rows(&rel, &rows, &mut u, &mut s);
        (u, s, warns)
    };

    let results: Vec<_> = if csv_files.len() >= 4 {
        csv_files.par_iter().map(parse_one).collect()
    } else {
        csv_files.iter().map(parse_one).collect()
    };

    let mut units = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    for (u, s, w) in results {
        units.extend(u);
        skipped.extend(s);
        warnings.extend(w);
    }

    ParseResult {
        units,
        skipped,
        warnings,
    }
}

fn parse_ss_files(base_dir: &Path, ss_files: &[PathBuf]) -> ParseResult {
    let mut units = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    for ss_path in ss_files {
        let rel = rel_posix(base_dir, ss_path);
        let extra = is_extra_script(&rel);
        let raw = match read_text_file(ss_path) {
            Ok(t) => t,
            Err(e) => {
                warnings.push(format!("Failed reading {rel}: {e}"));
                continue;
            }
        };
        let stripped_blocks = SS_BLOCK_COMMENT_RE.replace_all(&raw, "");
        let mut current_speaker: Option<String> = None;

        for raw_line in stripped_blocks.lines() {
            let line = raw_line.split_once("//").map_or(raw_line, |(a, _)| a).trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('$') {
                current_speaker = None;
                continue;
            }

            if let Some(caps) = SS_CENTER_TEXT_RE.captures(line) {
                current_speaker = None;
                let txt = strip_siglus_markup(&caps[1]).trim().to_string();
                if !txt.is_empty() {
                    units.push(
                        ScriptUnit::ja(rel.clone(), UnitKind::Narration, txt).with_extra(extra),
                    );
                }
                continue;
            }

            if let Some(caps) = SS_SEL_RE.captures(line) {
                current_speaker = None;
                for qcaps in QUOTED_STR_RE.captures_iter(&caps[1]) {
                    let choice_txt = strip_siglus_markup(&qcaps[1]).trim().to_string();
                    if !choice_txt.is_empty() && has_japanese(&choice_txt) {
                        units.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Choice, choice_txt)
                                .with_extra(extra),
                        );
                    }
                }
                continue;
            }

            if line.starts_with('@') {
                current_speaker = None;
                for qcaps in QUOTED_STR_RE.captures_iter(line) {
                    let q = &qcaps[1];
                    if has_japanese(q) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: q.to_string(),
                            reason: "siglus_cmd".to_string(),
                        });
                    }
                }
                continue;
            }

            if let Some(caps) = SS_SPEAKER_LINE_RE.captures(line) {
                let spk = caps[1].trim().to_string();
                let rest = strip_siglus_markup(&caps[2]).trim().to_string();
                current_speaker = if spk.is_empty() { None } else { Some(spk.clone()) };
                if !spk.is_empty() {
                    units.push(
                        ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                            .with_speaker(Some(spk))
                            .with_extra(extra),
                    );
                }
                if !rest.is_empty() {
                    units.push(
                        ScriptUnit::ja(rel.clone(), UnitKind::Dialogue, rest.clone())
                            .with_speaker(current_speaker.clone())
                            .with_extra(extra),
                    );
                    if rest.ends_with(CLOSING_QUOTES) {
                        current_speaker = None;
                    }
                }
                continue;
            }

            let cleaned = strip_siglus_markup(line).trim().to_string();
            if !cleaned.is_empty() && has_japanese(&cleaned) {
                let kind = classify_text_kind(&cleaned, current_speaker.as_deref(), false);
                units.push(
                    ScriptUnit::ja(rel.clone(), kind, cleaned.clone())
                        .with_speaker(current_speaker.clone())
                        .with_extra(extra),
                );
                if cleaned.ends_with(CLOSING_QUOTES) || current_speaker.is_none() {
                    current_speaker = None;
                }
            } else if !cleaned.is_empty() {
                current_speaker = None;
            }
        }
    }

    ParseResult {
        units,
        skipped,
        warnings,
    }
}

pub struct SiglusPlugin;

impl EnginePlugin for SiglusPlugin {
    fn engine_id(&self) -> &'static str {
        "siglus"
    }

    fn display_name(&self) -> &'static str {
        "SiglusEngine"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let mut scene_pcks = ctx.find_by_name("Scene.pck");
        if scene_pcks.is_empty() {
            scene_pcks = ctx.glob_rel("*scene*.pck");
        }
        let has_gameexe = ctx.has_name("Gameexe.dat");
        let has_angou = ctx.has_name("暗号.dat");
        let siglus_exes = ctx.glob_rel("*siglusengine*.exe");
        let has_scene_gbk = ctx.has_name("Scene.gbk");
        let has_siglus_assets = !ctx.find_by_ext(".g00").is_empty()
            || !ctx.find_by_ext(".gan").is_empty()
            || !ctx.find_by_ext(".dbs").is_empty();

        if scene_pcks.is_empty()
            && !(has_gameexe && (!siglus_exes.is_empty() || has_siglus_assets || has_scene_gbk))
        {
            return None;
        }

        let mut warnings = Vec::new();
        if !has_angou {
            let packers = ctx.find_pe_markers(&[b"UPX", b"Themida", b"VMProtect", b"AlphaROM"]);
            if !packers.is_empty() {
                let mut names: Vec<String> = packers
                    .into_iter()
                    .map(|p| String::from_utf8_lossy(&p).into_owned())
                    .collect();
                names.sort();
                warnings.push(format!(
                    "Executable packer markers ({}) detected without 暗号.dat; automatic key extraction may fail (unpack manually and use --from-extracted).",
                    names.join(", ")
                ));
            }
        }

        if let Some(first_pck) = scene_pcks.first() {
            if has_gameexe || has_angou || !siglus_exes.is_empty() {
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.98,
                    reason: "Found Scene.pck with Gameexe.dat / SiglusEngine executable".to_string(),
                    warnings,
                });
            }
            let name = first_pck.file_name().unwrap_or_default().to_string_lossy();
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.85,
                reason: format!("Found {name}"),
                warnings,
            });
        }

        if has_scene_gbk {
            warnings.push(
                "Found Scene.gbk (patched/non-standard Siglus scene package) instead of Scene.pck."
                    .to_string(),
            );
        } else {
            warnings.push(
                "SiglusEngine files detected (Gameexe.dat / .g00 / .dbs), but no Scene.pck was found."
                    .to_string(),
            );
        }

        Some(DetectResult {
            engine_id: self.engine_id().to_string(),
            display_name: self.display_name().to_string(),
            confidence: 0.92,
            reason: "Found Gameexe.dat with SiglusEngine runtime/assets".to_string(),
            warnings,
        })
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        if has_dat_csv(script_dir) {
            return true;
        }
        if !collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ss"))
        })
        .is_empty()
        {
            return true;
        }
        !scene_dat_files(script_dir).is_empty()
    }

    fn check_tools(&self) -> Vec<ToolStatus> {
        let path = find_tool("siglus-ssu");
        vec![ToolStatus {
            name: "siglus-ssu".to_string(),
            available: path.is_some(),
            path,
            note: "Required for extracting Scene.pck / generating .dat.csv textmaps (pip install siglus-ssu)."
                .to_string(),
        }]
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ssu = find_tool("siglus-ssu").ok_or_else(|| {
            VnccError::Extraction(
                "`siglus-ssu` CLI was not found on PATH. Install with `pip install siglus-ssu` or extract scripts manually and pass --from-extracted."
                    .to_string(),
            )
        })?;

        let ctx = ScanContext::new(game_dir);
        let mut pcks = ctx.find_by_name("Scene.pck");
        if pcks.is_empty() {
            pcks = ctx.glob_rel("*scene*.pck");
        }
        if pcks.is_empty() {
            pcks = ctx.find_by_name("Scene.gbk");
        }
        let Some(scene_pck) = pcks.into_iter().next() else {
            return Err(VnccError::Extraction(format!(
                "No Scene.pck found in {}. If scene scripts are in an external patch/format, extract manually and pass --from-extracted.",
                game_dir.display()
            )));
        };

        let mut angou_candidates: Vec<Option<PathBuf>> = vec![None];
        for p in ctx.find_by_name("暗号.dat") {
            angou_candidates.push(Some(p));
        }
        let mut sig_exes = ctx.glob_rel("*siglusengine*.exe*");
        sig_exes.sort_by_key(|p| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        });
        for p in sig_exes {
            if !angou_candidates.contains(&Some(p.clone())) {
                angou_candidates.push(Some(p));
            }
        }
        for rel_exe in &ctx.exe_files {
            if rel_exe.to_ascii_lowercase().ends_with(".exe") {
                let p = ctx.root.join(rel_exe);
                if !angou_candidates.contains(&Some(p.clone())) {
                    angou_candidates.push(Some(p));
                }
            }
        }

        let mut winning_angou: Option<PathBuf> = None;
        let mut last_err = String::new();
        let mut extracted_ok = false;

        for cand in angou_candidates {
            clear_dir(work_dir);
            let mut cmd = vec![
                ssu.clone(),
                "-x".to_string(),
                scene_pck.to_string_lossy().into_owned(),
                work_dir.to_string_lossy().into_owned(),
            ];
            if let Some(ref c) = cand {
                cmd.push("--angou".to_string());
                cmd.push(c.to_string_lossy().into_owned());
            }
            if let Ok(res) = run_tool(&cmd, None, Duration::from_secs(300)) {
                let has_ss = !collect_sorted_files(work_dir, |p| {
                    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ss"))
                })
                .is_empty();
                if res.success() && (!scene_dat_files(work_dir).is_empty() || has_ss) {
                    winning_angou = cand;
                    extracted_ok = true;
                    break;
                }
                last_err = if !res.stderr.trim().is_empty() {
                    res.stderr.trim().to_string()
                } else {
                    res.stdout.trim().to_string()
                };
            }
        }

        if !extracted_ok {
            let pck_name = scene_pck.file_name().unwrap_or_default().to_string_lossy();
            let extra_note = if scene_pck
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("gbk"))
            {
                " Note: .gbk typically indicates a Chinese translation patch archive."
            } else {
                ""
            };
            let err_msg = if last_err.is_empty() {
                "unknown error"
            } else {
                &last_err
            };
            return Err(VnccError::Extraction(format!(
                "siglus-ssu failed to extract {pck_name}: {err_msg}.{extra_note} If this title uses a custom/packed key, extract manually and run with --from-extracted."
            )));
        }

        let dat_files = scene_dat_files(work_dir);
        if !dat_files.is_empty() && !has_dat_csv(work_dir) {
            if dat_files.len() >= 12 {
                run_siglus_textmap_parallel(&ssu, work_dir, &dat_files, winning_angou.as_deref())?;
            } else {
                let mut cmd_tm = vec![
                    ssu,
                    "-m".to_string(),
                    work_dir.to_string_lossy().into_owned(),
                ];
                if let Some(ref ang) = winning_angou {
                    cmd_tm.push("--angou".to_string());
                    cmd_tm.push(ang.to_string_lossy().into_owned());
                }
                let tm_res = run_tool(&cmd_tm, None, Duration::from_secs(300))
                    .map_err(|e| VnccError::Extraction(e.to_string()))?;
                if !tm_res.success() && !has_dat_csv(work_dir) {
                    let err = if !tm_res.stderr.trim().is_empty() {
                        tm_res.stderr.trim().to_string()
                    } else {
                        tm_res.stdout.trim().to_string()
                    };
                    return Err(VnccError::Extraction(format!(
                        "siglus-ssu -m failed on extracted .dat files: {err}"
                    )));
                }
            }
        }

        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let csv_files = collect_sorted_files(script_dir, |p| {
            p.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".dat.csv")
        });
        if !csv_files.is_empty() {
            return Ok(parse_dat_csv_files(script_dir, &csv_files));
        }

        let ss_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ss"))
        });
        if !ss_files.is_empty() {
            return Ok(parse_ss_files(script_dir, &ss_files));
        }

        let dat_files = scene_dat_files(script_dir);
        if !dat_files.is_empty() {
            if let Ok(res) = parse_dat_dir_native(script_dir) {
                if !res.units.is_empty() {
                    return Ok(res);
                }
            }
            let ssu = find_tool("siglus-ssu").ok_or_else(|| {
                VnccError::Extraction(
                    "Found Siglus .dat files, but native decoding fell back and `siglus-ssu` is not on PATH."
                        .to_string(),
                )
            })?;
            let tmp = tempfile::Builder::new()
                .prefix("vncc_siglus_dat_")
                .tempdir()?;
            let tmp_path = tmp.path();
            for df in &dat_files {
                if let Some(name) = df.file_name() {
                    std::fs::copy(df, tmp_path.join(name))?;
                }
            }
            let cmd = vec![ssu, "-m".to_string(), tmp_path.to_string_lossy().into_owned()];
            let res = run_tool(&cmd, None, Duration::from_secs(300))
                .map_err(|e| VnccError::Extraction(e.to_string()))?;
            let gen_csvs = collect_sorted_files(tmp_path, |p| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".dat.csv")
            });
            if !res.success() || gen_csvs.is_empty() {
                let err = if !res.stderr.trim().is_empty() {
                    res.stderr.trim()
                } else {
                    res.stdout.trim()
                };
                return Err(VnccError::Extraction(format!(
                    "siglus-ssu -m failed on .dat directory: {err}"
                )));
            }
            return Ok(parse_dat_csv_files(tmp_path, &gen_csvs));
        }

        Ok(ParseResult {
            warnings: vec![format!(
                "No Siglus .dat.csv, .ss, or .dat files found in {}",
                script_dir.display()
            )],
            ..Default::default()
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let mut pcks = ctx.find_by_name("Scene.pck");
        if pcks.is_empty() {
            pcks = ctx.glob_rel("*scene*.pck");
        }
        for pck_path in pcks {
            if let Ok(res) = parse_scene_pck_native(&pck_path, game_dir) {
                if !res.units.is_empty() {
                    return Some(Ok(res));
                }
            }
        }
        None
    }
}

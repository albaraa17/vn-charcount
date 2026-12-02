use regex::Regex;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;
use walkdir::WalkDir;

use crate::models::{ToolStatus, UnpackerMode};
use crate::utils::scan::ScanContext;
use crate::utils::subprocess::{find_tool, run_tool};

fn engine_archive_exts(engine_id: &str) -> &'static [&'static str] {
    match engine_id {
        "artemis" => &[".pfs"],
        "bgi" => &[".arc"],
        "catsystem2" => &[".int"],
        "kirikiri_kag" | "kirikiri_psb" => &[".xp3"],
        "kogado" | "leaf" | "lucasystem" => &[".pak"],
        "lightvn" => &[".mcdat"],
        "majiro" | "willplus" => &[".arc"],
        "nscripter" => &[".nsa", ".dat"],
        "qlie" => &[".pack"],
        "renpy" => &[".rpa"],
        "siglus" => &[".pck"],
        "softpal" => &[".pac"],
        "tyrano" => &[".asar"],
        "yuris" => &[".ypf"],
        _ => &[".xp3", ".pak", ".arc", ".ypf", ".int", ".pack", ".pac"],
    }
}

const MEDIA_SUBDIRS: &[&str] = &[
    "voice", "bgm", "se", "song", "movie", "music", "sound", "cg", "evimage", "bgimage", "fgimage",
];

static MEDIA_STEM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:voice\d*|bgm\d*|se\d*|evimage\d*|bgimage\d*|fgimage\d*|evbg|evcg|evse|cgsys|ev\d+|movie\d*|mv\d*|sound\d*|cg\d*|bak|char|grp|fnt|sysgrp)(?:[_\-.\d].*)?$",
    )
    .unwrap()
});
static SCRIPT_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:script|scn|scenario)").unwrap());
static PATCH_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^patch\d*").unwrap());
static NON_JA_LANG_PACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[_\-])(?:en|cn|zh|ru|tw|ko)(?:\.|$)").unwrap());
static JA_PACK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|[_\-])(?:ja|jp)(?:\.|$)").unwrap());
static PFS_PART_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\.pfs\.\d{3}$").unwrap());

fn resolve_configured_bin(env_var: &str) -> Option<String> {
    let val = std::env::var(env_var).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_file() {
        return Some(trimmed.to_string());
    }
    find_tool(trimmed)
}

/// Locate GARbro.Console (or custom GarbroCli shim) from env, PATH, or `tools/garbro_cli`.
pub fn find_garbro_console() -> Option<String> {
    if let Some(cfg) = resolve_configured_bin("VNCC_GARBRO_CONSOLE") {
        return Some(cfg);
    }
    for name in ["GARbro.Console", "GARbro.Console.exe"] {
        if let Some(found) = find_tool(name) {
            return Some(found);
        }
    }

    let cand_names = ["GarbroCli.exe", "GARbro.Console.exe", "GarbroCli.dll"];
    let mut bin_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(cwd) = std::env::current_dir() {
        bin_dirs.push(cwd.join("tools").join("garbro_cli").join("bin"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            for cand in cand_names {
                let direct = exe_dir.join(cand);
                if direct.is_file() {
                    return Some(direct.to_string_lossy().into_owned());
                }
            }
            bin_dirs.push(exe_dir.join("tools").join("garbro_cli").join("bin"));
            for ancestor in exe_dir.ancestors().skip(1).take(4) {
                bin_dirs.push(ancestor.join("tools").join("garbro_cli").join("bin"));
            }
        }
    }

    for bin_dir in bin_dirs {
        if !bin_dir.is_dir() {
            continue;
        }
        for cand in cand_names {
            for entry in WalkDir::new(&bin_dir).sort_by_file_name().into_iter().flatten() {
                if entry.file_type().is_file()
                    && entry.file_name().to_string_lossy().eq_ignore_ascii_case(cand)
                {
                    return Some(entry.path().to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

/// Locate `arc_unpacker` from `VNCC_ARC_UNPACKER` or `PATH`.
pub fn find_arc_unpacker() -> Option<String> {
    if let Some(cfg) = resolve_configured_bin("VNCC_ARC_UNPACKER") {
        return Some(cfg);
    }
    for name in ["arc_unpacker", "arc_unpacker.exe"] {
        if let Some(found) = find_tool(name) {
            return Some(found);
        }
    }
    None
}

/// Return availability statuses for optional external unpackers and .NET SDK.
pub fn get_external_unpacker_statuses() -> Vec<ToolStatus> {
    let garbro = find_garbro_console();
    let au = find_arc_unpacker();
    let dotnet = find_tool("dotnet");
    vec![
        ToolStatus {
            name: "GARbro.Console".to_string(),
            available: garbro.is_some(),
            path: garbro,
            note: "Set VNCC_GARBRO_CONSOLE or build tools/garbro_cli for encrypted archive fallback.".to_string(),
        },
        ToolStatus {
            name: "arc_unpacker".to_string(),
            available: au.is_some(),
            path: au,
            note: "Set VNCC_ARC_UNPACKER or add arc_unpacker to PATH for fallback extraction.".to_string(),
        },
        ToolStatus {
            name: "dotnet".to_string(),
            available: dotnet.is_some(),
            path: dotnet,
            note: "Optional .NET runtime/SDK for building/running tools/garbro_cli.".to_string(),
        },
    ]
}

fn stem_of(p: &Path) -> String {
    p.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Select script-bearing candidate archives for external extraction, skipping media packs.
pub fn select_candidate_archives(game_dir: &Path, engine_id: &str) -> Vec<PathBuf> {
    let ctx = ScanContext::new(game_dir);
    let exts = engine_archive_exts(engine_id);

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut unique: Vec<PathBuf> = Vec::new();
    for ext in exts {
        for p in ctx.find_by_ext(ext) {
            if seen.insert(p.clone()) {
                unique.push(p);
            }
        }
    }

    if engine_id == "artemis" {
        for rel in &ctx.rel_files {
            if PFS_PART_RE.is_match(rel) {
                let p = ctx.root.join(rel);
                if seen.insert(p.clone()) {
                    unique.push(p);
                }
            }
        }
    }

    if unique.is_empty() {
        return Vec::new();
    }

    let non_media_dir: Vec<PathBuf> = unique
        .iter()
        .filter(|p| {
            let Ok(rel) = p.strip_prefix(&ctx.root) else {
                return true;
            };
            let comps: Vec<_> = rel.components().collect();
            !comps[..comps.len().saturating_sub(1)]
                .iter()
                .any(|c| MEDIA_SUBDIRS.contains(&c.as_os_str().to_string_lossy().to_ascii_lowercase().as_str()))
        })
        .cloned()
        .collect();
    let mut filtered = if non_media_dir.is_empty() { unique } else { non_media_dir };

    let non_media: Vec<PathBuf> = filtered
        .iter()
        .filter(|p| !MEDIA_STEM_RE.is_match(&stem_of(p)))
        .cloned()
        .collect();
    if !non_media.is_empty() {
        filtered = non_media;
    }

    let has_ja = filtered.iter().any(|p| JA_PACK_RE.is_match(&stem_of(p)));
    if has_ja {
        let ja_only: Vec<PathBuf> = filtered
            .iter()
            .filter(|p| !NON_JA_LANG_PACK_RE.is_match(&stem_of(p)))
            .cloned()
            .collect();
        if !ja_only.is_empty() {
            filtered = ja_only;
        }
    }

    if filtered.iter().any(|p| SCRIPT_NAME_RE.is_match(&stem_of(p))) {
        let scripts: Vec<PathBuf> = filtered
            .iter()
            .filter(|p| {
                let s = stem_of(p);
                SCRIPT_NAME_RE.is_match(&s) || PATCH_NAME_RE.is_match(&s)
            })
            .cloned()
            .collect();
        if !scripts.is_empty() {
            filtered = scripts;
        }
    }

    filtered.sort_by_key(|p| {
        let low = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let rank = if low.contains("script") || low.contains("scn") || low.contains("scenario") {
            0usize
        } else if low.contains("data") || low.contains("root") || low.contains("rio") || low.contains("ysbin") {
            1usize
        } else if low.contains("patch") {
            2usize
        } else {
            3usize
        };
        (rank, low)
    });
    filtered
}

fn build_command(bin_path: &str, args: Vec<String>) -> Vec<String> {
    let low = bin_path.to_ascii_lowercase();
    if low.ends_with(".dll") {
        let dotnet = find_tool("dotnet").unwrap_or_else(|| "dotnet".to_string());
        let mut cmd = vec![dotnet, bin_path.to_string()];
        cmd.extend(args);
        cmd
    } else {
        let mut cmd = vec![bin_path.to_string()];
        cmd.extend(args);
        cmd
    }
}

fn is_garbro_cli_bin(bin_path: &str) -> bool {
    Path::new(bin_path)
        .file_name()
        .is_some_and(|n| {
            let low = n.to_string_lossy().to_ascii_lowercase();
            low == "garbrocli.exe" || low == "garbrocli.dll"
        })
}

fn clean_win_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// Extract multiple `(archive, out_dir)` pairs using `GarbroCli.exe batch` in a single `.NET`
/// process (falling back to individual invocations for third-party `GARbro.Console.exe`).
pub fn extract_archives_with_garbro_batch(
    bin_path: &str,
    pairs: &[(PathBuf, PathBuf)],
) -> bool {
    if pairs.is_empty() {
        return false;
    }

    if pairs.len() > 1 && is_garbro_cli_bin(bin_path) {
        if let Ok(mut tmp) = tempfile::Builder::new().prefix("vncc_gb_").suffix(".tsv").tempfile() {
            let mut ok_write = true;
            for (arc, out_dir) in pairs {
                if std::fs::create_dir_all(out_dir).is_err() {
                    continue;
                }
                if writeln!(tmp, "{}\t{}", clean_win_path(arc), clean_win_path(out_dir)).is_err() {
                    ok_write = false;
                    break;
                }
            }
            if ok_write && tmp.flush().is_ok() {
                let manifest = tmp.into_temp_path();
                let cmd = build_command(
                    bin_path,
                    vec!["batch".to_string(), clean_win_path(&manifest)],
                );
                let timeout_secs = (pairs.len() as u64 * 30).clamp(180, 600);
                let _ = run_tool(&cmd, None, Duration::from_secs(timeout_secs));
                return pairs.iter().any(|(_, out_dir)| {
                    WalkDir::new(out_dir)
                        .into_iter()
                        .flatten()
                        .any(|e| e.file_type().is_file())
                });
            }
        }
    }

    let mut extracted_any = false;
    for (arc, sub_out) in pairs {
        if std::fs::create_dir_all(sub_out).is_err() {
            continue;
        }
        let args = vec![
            "x".to_string(),
            "-o".to_string(),
            sub_out.to_string_lossy().into_owned(),
            arc.to_string_lossy().into_owned(),
        ];
        let cmd = build_command(bin_path, args);
        let Ok(res) = run_tool(&cmd, None, Duration::from_secs(300)) else {
            continue;
        };
        if res.success()
            && WalkDir::new(sub_out)
                .into_iter()
                .flatten()
                .any(|e| e.file_type().is_file())
        {
            extracted_any = true;
        }
    }
    extracted_any
}

pub fn clear_dir(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Attempt external extraction into `work_dir`; returns `(work_dir, backend_name)` on success.
pub fn extract_with_external(
    game_dir: &Path,
    work_dir: &Path,
    engine_id: &str,
    mode: UnpackerMode,
) -> Option<(PathBuf, &'static str)> {
    if mode == UnpackerMode::Native {
        return None;
    }

    let mut backends: Vec<(&'static str, String)> = Vec::new();
    if matches!(mode, UnpackerMode::Auto | UnpackerMode::Garbro) {
        if let Some(gb) = find_garbro_console() {
            backends.push(("garbro", gb));
        }
    }
    if matches!(mode, UnpackerMode::Auto | UnpackerMode::ArcUnpacker) {
        if let Some(au) = find_arc_unpacker() {
            backends.push(("arc_unpacker", au));
        }
    }

    if backends.is_empty() {
        return None;
    }

    let archives = select_candidate_archives(game_dir, engine_id);
    if archives.is_empty() {
        return None;
    }

    for (backend_name, bin_path) in backends {
        clear_dir(work_dir);
        let pairs: Vec<(PathBuf, PathBuf)> = archives
            .iter()
            .enumerate()
            .map(|(idx, arc)| {
                let sub_out = work_dir.join(format!("arc_{idx:02}_{}", stem_of(arc)));
                (arc.clone(), sub_out)
            })
            .collect();

        let extracted_any = if backend_name == "garbro" {
            extract_archives_with_garbro_batch(&bin_path, &pairs)
        } else {
            let mut any = false;
            for (arc, sub_out) in &pairs {
                if std::fs::create_dir_all(sub_out).is_err() {
                    continue;
                }
                let args = vec![
                    format!("--out={}", sub_out.to_string_lossy()),
                    arc.to_string_lossy().into_owned(),
                ];
                let cmd = build_command(&bin_path, args);
                let Ok(res) = run_tool(&cmd, None, Duration::from_secs(300)) else {
                    continue;
                };
                if res.success()
                    && WalkDir::new(sub_out)
                        .into_iter()
                        .flatten()
                        .any(|e| e.file_type().is_file())
                {
                    any = true;
                }
            }
            any
        };
        if extracted_any {
            return Some((work_dir.to_path_buf(), backend_name));
        }
    }

    None
}

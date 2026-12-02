use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::counter::count_parse_result;
use crate::detector::{detect_engines, detect_extracted_engines};
use crate::engines::{get_engine, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::extractors::external::{clear_dir, extract_with_external};
use crate::models::{CountOptions, CountReport, ParseResult, ProgressStage, UnpackerMode};
use crate::utils::scan::normalize_path;

fn extract_scripts(
    plugin: &'static dyn EnginePlugin,
    target: &Path,
    work_dir: &Path,
    unpacker: UnpackerMode,
    warnings: &mut Vec<String>,
) -> Result<PathBuf> {
    if matches!(unpacker, UnpackerMode::Garbro | UnpackerMode::ArcUnpacker) {
        if let Some((script_dir, backend)) =
            extract_with_external(target, work_dir, plugin.engine_id(), unpacker)
        {
            warnings.push(format!("Unpacked via external backend '{backend}'."));
            return Ok(script_dir);
        }
        return Err(VnccError::Extraction(format!(
            "External unpacker '{}' is unavailable or extracted no scripts from {}. Run `vncc doctor` to verify paths (VNCC_GARBRO_CONSOLE / VNCC_ARC_UNPACKER).",
            unpacker.as_str(),
            target.display()
        )));
    }

    match plugin.extract(target, work_dir) {
        Ok(dir) => Ok(dir),
        Err(orig_err) => {
            if unpacker == UnpackerMode::Native {
                return Err(orig_err);
            }
            clear_dir(work_dir);
            if let Some((script_dir, backend)) =
                extract_with_external(target, work_dir, plugin.engine_id(), UnpackerMode::Auto)
            {
                warnings.push(format!(
                    "Native extraction failed ({orig_err}); unpacked via external backend '{backend}'."
                ));
                return Ok(script_dir);
            }
            Err(VnccError::Extraction(format!(
                "{orig_err} (Tip: configure GARbro.Console / arc_unpacker via VNCC_GARBRO_CONSOLE or VNCC_ARC_UNPACKER; run `vncc doctor` to check.)"
            )))
        }
    }
}

/// Detect, extract (unless `from_extracted`), and parse a VN into raw `ParseResult` units.
pub fn parse_path(
    path: &Path,
    options: &CountOptions,
) -> Result<(&'static dyn EnginePlugin, PathBuf, ParseResult)> {
    if options.is_cancelled() {
        return Err(VnccError::Cancelled);
    }

    let target = normalize_path(path);
    if !target.is_dir() {
        return Err(VnccError::NotFound(target));
    }

    let mut detect_warnings: Vec<String> = Vec::new();
    let plugin: &'static dyn EnginePlugin;
    let mut parse_result: ParseResult;

    if options.from_extracted {
        options.emit_progress(ProgressStage::Detecting, "Inspecting extracted scripts", None, None);
        if let Some(ref eid) = options.engine_id {
            plugin = get_engine(eid).ok_or_else(|| VnccError::UnknownEngine(eid.clone()))?;
        } else {
            let candidates = detect_extracted_engines(&target)?;
            if candidates.is_empty() {
                return Err(VnccError::NoEngineDetected(format!(
                    "Could not recognize extracted scripts in {}. Pass --engine <engine_id> explicitly.",
                    target.display()
                )));
            }
            plugin = candidates[0];
            if candidates.len() > 1 {
                let names: Vec<&str> = candidates.iter().map(|p| p.engine_id()).collect();
                detect_warnings.push(format!(
                    "Multiple extracted formats matched ({}); selected {}.",
                    names.join(", "),
                    plugin.engine_id()
                ));
            }
        }
        if options.is_cancelled() {
            return Err(VnccError::Cancelled);
        }
        options.emit_progress(
            ProgressStage::Parsing,
            format!("Parsing {} scripts", plugin.display_name()),
            None,
            None,
        );
        parse_result = plugin.parse(&target)?;
    } else {
        options.emit_progress(ProgressStage::Detecting, "Fingerprinting engine", None, None);
        if let Some(ref eid) = options.engine_id {
            plugin = get_engine(eid).ok_or_else(|| VnccError::UnknownEngine(eid.clone()))?;
            for det in detect_engines(&target)? {
                if det.engine_id == plugin.engine_id() {
                    detect_warnings.extend(det.warnings);
                    break;
                }
            }
        } else {
            let detections = detect_engines(&target)?;
            let Some(top) = detections.into_iter().next() else {
                return Err(VnccError::NoEngineDetected(format!(
                    "Could not detect VN engine in {}. Pass --engine <engine_id> or unpack manually and use --from-extracted.",
                    target.display()
                )));
            };
            plugin = get_engine(&top.engine_id)
                .ok_or_else(|| VnccError::UnknownEngine(top.engine_id.clone()))?;
            detect_warnings.extend(top.warnings);
        }

        if options.is_cancelled() {
            return Err(VnccError::Cancelled);
        }

        let allow_in_memory = options.keep_extracted.is_none()
            && !matches!(options.unpacker, UnpackerMode::Garbro | UnpackerMode::ArcUnpacker);

        if allow_in_memory {
            options.emit_progress(
                ProgressStage::Parsing,
                format!("Parsing {} scripts", plugin.display_name()),
                None,
                None,
            );
            if let Some(Ok(mem_res)) = plugin.parse_game_in_memory(&target) {
                parse_result = mem_res;
            } else {
                if options.is_cancelled() {
                    return Err(VnccError::Cancelled);
                }
                options.emit_progress(
                    ProgressStage::Extracting,
                    format!("Extracting {} scripts", plugin.display_name()),
                    None,
                    None,
                );
                let tmp_dir = tempfile::Builder::new().prefix("vncc_").tempdir()?;
                let script_dir = extract_scripts(
                    plugin,
                    &target,
                    tmp_dir.path(),
                    options.unpacker,
                    &mut detect_warnings,
                )?;
                if options.is_cancelled() {
                    return Err(VnccError::Cancelled);
                }
                options.emit_progress(
                    ProgressStage::Parsing,
                    format!("Parsing {} scripts", plugin.display_name()),
                    None,
                    None,
                );
                parse_result = plugin.parse(&script_dir)?;
            }
        } else {
            options.emit_progress(
                ProgressStage::Extracting,
                format!("Extracting {} scripts", plugin.display_name()),
                None,
                None,
            );

            if let Some(ref keep_dir) = options.keep_extracted {
                let work_dir = normalize_path(keep_dir);
                std::fs::create_dir_all(&work_dir)?;
                let script_dir =
                    extract_scripts(plugin, &target, &work_dir, options.unpacker, &mut detect_warnings)?;
                if options.is_cancelled() {
                    return Err(VnccError::Cancelled);
                }
                options.emit_progress(
                    ProgressStage::Parsing,
                    format!("Parsing {} scripts", plugin.display_name()),
                    None,
                    None,
                );
                parse_result = plugin.parse(&script_dir)?;
            } else {
                let tmp_dir = tempfile::Builder::new().prefix("vncc_").tempdir()?;
                let script_dir = extract_scripts(
                    plugin,
                    &target,
                    tmp_dir.path(),
                    options.unpacker,
                    &mut detect_warnings,
                )?;
                if options.is_cancelled() {
                    return Err(VnccError::Cancelled);
                }
                options.emit_progress(
                    ProgressStage::Parsing,
                    format!("Parsing {} scripts", plugin.display_name()),
                    None,
                    None,
                );
                parse_result = plugin.parse(&script_dir)?;
            }
        }
    }

    if !detect_warnings.is_empty() {
        let mut seen = HashSet::new();
        let mut combined = Vec::new();
        for w in detect_warnings.into_iter().chain(parse_result.warnings) {
            if seen.insert(w.clone()) {
                combined.push(w);
            }
        }
        parse_result.warnings = combined;
    }

    Ok((plugin, target, parse_result))
}

/// Run engine detection, extraction, parsing, and canonical character counting.
pub fn count_path(path: &Path, options: &CountOptions) -> Result<CountReport> {
    let (plugin, target, parse_result) = parse_path(path, options)?;
    if options.is_cancelled() {
        return Err(VnccError::Cancelled);
    }
    options.emit_progress(ProgressStage::Counting, "Aggregating character counts", None, None);
    Ok(count_parse_result(
        &parse_result,
        plugin.engine_id(),
        plugin.display_name(),
        &target.to_string_lossy(),
        options.profile,
        options.include_extra,
        options.include_alnum,
        options.sample_size,
    ))
}

use std::path::Path;

use crate::engines::{list_engines, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::DetectResult;
use crate::utils::scan::ScanContext;

/// Inspect a game directory once and return matching engines ordered by confidence.
pub fn detect_engines(game_dir: &Path) -> Result<Vec<DetectResult>> {
    if !game_dir.is_dir() {
        return Err(VnccError::NotFound(game_dir.to_path_buf()));
    }
    let ctx = ScanContext::new(game_dir);
    let mut matches: Vec<DetectResult> = list_engines()
        .iter()
        .filter_map(|plugin| plugin.detect(&ctx))
        .collect();

    matches.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.engine_id.cmp(&b.engine_id))
    });
    Ok(matches)
}

/// Return plugins that recognize an already-extracted script folder.
pub fn detect_extracted_engines(script_dir: &Path) -> Result<Vec<&'static dyn EnginePlugin>> {
    if !script_dir.is_dir() {
        return Err(VnccError::NotFound(script_dir.to_path_buf()));
    }
    let matches = list_engines()
        .iter()
        .copied()
        .filter(|plugin| plugin.can_parse_extracted(script_dir))
        .collect();
    Ok(matches)
}

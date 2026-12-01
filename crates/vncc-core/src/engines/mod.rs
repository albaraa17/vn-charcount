pub mod artemis;
pub mod bgi;
pub mod catsystem2;
pub mod kirikiri_common;
pub mod kirikiri_kag;
pub mod kirikiri_psb;
pub mod lucasystem;
pub mod nscripter;
pub mod qlie;
pub mod renpy;
pub mod siglus;
pub mod tyrano;
pub mod willplus;
pub mod yuris;

use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use crate::error::Result;
use crate::models::{DetectResult, ParseResult, ToolStatus};
use crate::utils::scan::ScanContext;

/// Unified interface implemented by every VN engine adapter.
pub trait EnginePlugin: Send + Sync {
    fn engine_id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult>;
    fn can_parse_extracted(&self, script_dir: &Path) -> bool;

    fn check_tools(&self) -> Vec<ToolStatus> {
        Vec::new()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf>;
    fn parse(&self, script_dir: &Path) -> Result<ParseResult>;
}

static ARTEMIS: artemis::ArtemisPlugin = artemis::ArtemisPlugin;
static BGI: bgi::BgiPlugin = bgi::BgiPlugin;
static CATSYSTEM2: catsystem2::CatSystem2Plugin = catsystem2::CatSystem2Plugin;
static KIRIKIRI_KAG: kirikiri_kag::KirikiriKagPlugin = kirikiri_kag::KirikiriKagPlugin;
static KIRIKIRI_PSB: kirikiri_psb::KirikiriPsbPlugin = kirikiri_psb::KirikiriPsbPlugin;
static LUCASYSTEM: lucasystem::LucaSystemPlugin = lucasystem::LucaSystemPlugin;
static NSCRIPTER: nscripter::NScripterPlugin = nscripter::NScripterPlugin;
static QLIE: qlie::QliePlugin = qlie::QliePlugin;
static RENPY: renpy::RenPyPlugin = renpy::RenPyPlugin;
static SIGLUS: siglus::SiglusPlugin = siglus::SiglusPlugin;
static TYRANO: tyrano::TyranoPlugin = tyrano::TyranoPlugin;
static WILLPLUS: willplus::WillPlusPlugin = willplus::WillPlusPlugin;
static YURIS: yuris::YurisPlugin = yuris::YurisPlugin;

static ENGINES: &[&'static dyn EnginePlugin] = &[
    &SIGLUS,
    &ARTEMIS,
    &TYRANO,
    &KIRIKIRI_PSB,
    &KIRIKIRI_KAG,
    &BGI,
    &WILLPLUS,
    &YURIS,
    &RENPY,
    &CATSYSTEM2,
    &NSCRIPTER,
    &LUCASYSTEM,
    &QLIE,
];

pub fn list_engines() -> &'static [&'static dyn EnginePlugin] {
    ENGINES
}

pub fn get_engine(engine_id: &str) -> Option<&'static dyn EnginePlugin> {
    let target = engine_id.trim().to_ascii_lowercase();
    ENGINES.iter().copied().find(|e| e.engine_id() == target)
}

/// Recursively collect sorted files matching `pred` under `base_dir`.
pub fn collect_sorted_files<F>(base_dir: &Path, mut pred: F) -> Vec<PathBuf>
where
    F: FnMut(&Path) -> bool,
{
    let mut out = Vec::new();
    for entry in WalkDir::new(base_dir).sort_by_file_name().into_iter().flatten() {
        if entry.file_type().is_file() && pred(entry.path()) {
            out.push(entry.into_path());
        }
    }
    out
}

/// Compute POSIX relative path from `base_dir` to `path`.
pub fn rel_posix(base_dir: &Path, path: &Path) -> String {
    path.strip_prefix(base_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

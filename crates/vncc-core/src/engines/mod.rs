pub mod artemis;
pub mod bgi;
pub mod catsystem2;
pub mod ikura;
pub mod kirikiri_common;
pub mod kirikiri_kag;
pub mod kirikiri_psb;
pub mod kogado;
pub mod leaf;
pub mod lightvn;
pub mod lucasystem;
pub mod majiro;
pub mod nscripter;
pub mod qlie;
pub mod renpy;
pub mod siglus;
pub(crate) mod siglus_native;
pub(crate) mod siglus_tables;
pub mod softpal;
pub mod tyrano;
pub mod typemoon;
pub mod unity;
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

    /// Fast path: read archives and parse scripts directly in memory without
    /// writing temporary files to disk. Returns `None` to fall back to the
    /// standard `extract()` -> `parse()` pipeline.
    fn parse_game_in_memory(&self, _game_dir: &Path) -> Option<Result<ParseResult>> {
        None
    }
}

static ARTEMIS: artemis::ArtemisPlugin = artemis::ArtemisPlugin;
static BGI: bgi::BgiPlugin = bgi::BgiPlugin;
static CATSYSTEM2: catsystem2::CatSystem2Plugin = catsystem2::CatSystem2Plugin;
static IKURA: ikura::IkuraPlugin = ikura::IkuraPlugin;
static KIRIKIRI_KAG: kirikiri_kag::KirikiriKagPlugin = kirikiri_kag::KirikiriKagPlugin;
static KIRIKIRI_PSB: kirikiri_psb::KirikiriPsbPlugin = kirikiri_psb::KirikiriPsbPlugin;
static KOGADO: kogado::KogadoPlugin = kogado::KogadoPlugin;
static LEAF: leaf::LeafPlugin = leaf::LeafPlugin;
static LIGHTVN: lightvn::LightVnPlugin = lightvn::LightVnPlugin;
static LUCASYSTEM: lucasystem::LucaSystemPlugin = lucasystem::LucaSystemPlugin;
static MAJIRO: majiro::MajiroPlugin = majiro::MajiroPlugin;
static NSCRIPTER: nscripter::NScripterPlugin = nscripter::NScripterPlugin;
static QLIE: qlie::QliePlugin = qlie::QliePlugin;
static RENPY: renpy::RenPyPlugin = renpy::RenPyPlugin;
static SIGLUS: siglus::SiglusPlugin = siglus::SiglusPlugin;
static SOFTPAL: softpal::SoftpalPlugin = softpal::SoftpalPlugin;
static TYRANO: tyrano::TyranoPlugin = tyrano::TyranoPlugin;
static TYPEMOON: typemoon::TypeMoonPlugin = typemoon::TypeMoonPlugin;
static UNITY: unity::UnityPlugin = unity::UnityPlugin;
static WILLPLUS: willplus::WillPlusPlugin = willplus::WillPlusPlugin;
static YURIS: yuris::YurisPlugin = yuris::YurisPlugin;

static ENGINES: &[&'static dyn EnginePlugin] = &[
    &SIGLUS,
    &ARTEMIS,
    &TYRANO,
    &KIRIKIRI_PSB,
    &KIRIKIRI_KAG,
    &UNITY,
    &BGI,
    &WILLPLUS,
    &YURIS,
    &RENPY,
    &CATSYSTEM2,
    &NSCRIPTER,
    &LUCASYSTEM,
    &QLIE,
    &MAJIRO,
    &LEAF,
    &SOFTPAL,
    &TYPEMOON,
    &KOGADO,
    &LIGHTVN,
    &IKURA,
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

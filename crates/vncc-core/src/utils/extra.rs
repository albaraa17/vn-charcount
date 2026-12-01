use regex::Regex;
use std::sync::LazyLock;

const EXTRA_DIR_NAMES: &[&str] = &[
    "debug", "test", "tests", "staff", "omake", "extra", "extras", "trial", "system", "config",
    "macro", "macros", "init", "backup", "bak", "unused", "credits", "gallery", "sample",
    "samples",
];

const EXTRA_EXACT_STEMS: &[&str] = &[
    "debug",
    "test",
    "tests",
    "sample",
    "samples",
    "staff",
    "staffroll",
    "omake",
    "extra",
    "trial",
    "system",
    "config",
    "macro",
    "macros",
    "init",
    "initialize",
    "first",
    "title",
    "ending",
    "credits",
    "credit",
    "backup",
    "bak",
    "unused",
    "cgmode",
    "bgmmode",
    "scenemode",
    "soundmode",
    "replay",
    "tips",
    "glossary",
    "atogaki",
];

const JP_EXTRA_SUBSTRINGS: &[&str] = &["あとがき", "台本", "タグ付き"];

static TOKEN_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:debug|test|sample|staff|staffroll|omake|trial|config|macro|macros|init|credits|backup|unused|bak|sys|atogaki)(?:[_\-.\d].*)?$",
    )
    .expect("valid prefix regex")
});

static TOKEN_SUFFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^.*[_\-.\d](?:debug|test|sample|staff|staffroll|omake|trial|config|macro|macros|init|credits|backup|unused|bak|system|title|ending|atogaki)(?:\d*)?$",
    )
    .expect("valid suffix regex")
});

static SYSTEM_COMPOUND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^system(?:[_\-.](?:menu|init|config|msg|ui|save|load|voice|sound|font))?$",
    )
    .expect("valid system regex")
});

/// Return `true` if a relative script path looks like system/debug/omake/unused content.
pub fn is_extra_script(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let trimmed = norm.trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }

    let dirs = &parts[..parts.len() - 1];
    let filename = parts[parts.len() - 1];

    for d in dirs {
        let low = d.to_ascii_lowercase();
        if EXTRA_DIR_NAMES.contains(&low.as_str()) {
            return true;
        }
    }

    let low_fn = filename.to_ascii_lowercase();
    let mut stem = filename;
    let mut stripped_compound = false;
    for ext in [".dat.csv", ".scn.json", ".psb.json"] {
        if low_fn.ends_with(ext) {
            stem = &filename[..filename.len() - ext.len()];
            stripped_compound = true;
            break;
        }
    }
    if !stripped_compound {
        if let Some((left, _)) = filename.rsplit_once('.') {
            stem = left;
        }
    }

    let low_stem = stem.to_ascii_lowercase();
    if EXTRA_EXACT_STEMS.contains(&low_stem.as_str()) {
        return true;
    }
    if SYSTEM_COMPOUND_RE.is_match(&low_stem) {
        return true;
    }
    if TOKEN_PREFIX_RE.is_match(&low_stem) || TOKEN_SUFFIX_RE.is_match(&low_stem) {
        return true;
    }
    if JP_EXTRA_SUBSTRINGS.iter().any(|sub| stem.contains(sub)) {
        return true;
    }
    false
}

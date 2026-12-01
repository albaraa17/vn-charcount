use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const PAC_MAGIC: &[u8; 8] = b"PAC \x00\x00\x00\x00";
const TEXT_MAGIC_1: &[u8; 12] = b"_TEXT_LIST__";
const TEXT_MAGIC_2: &[u8; 12] = b"$TEXT_LIST__";

static SOFTPAL_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>\r\n]+>").unwrap());
static DIGIT_IKA_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+以[上下]$").unwrap());

const FONT_NAMES: &[&str] = &[
    "MS ゴシック",
    "MS 明朝",
    "MS Pゴシック",
    "MS P明朝",
    "ＭＳ ゴシック",
    "ＭＳ 明朝",
];

const SYSTEM_SUBSTRINGS: &[&str] = &[
    "ボイス有効",
    "ボイス無効",
    "修飾子がありません",
    "登録されていません",
    "インデックスの数",
    "最大数は",
    "画面サイズより小さい",
    "見切れている可能性",
    "():",
];

fn is_text_dat_magic(buf: &[u8]) -> bool {
    buf.len() >= 12 && (&buf[..12] == TEXT_MAGIC_1 || &buf[..12] == TEXT_MAGIC_2)
}

fn find_pac_table_offset(fh: &mut File, count: usize, file_size: usize) -> Option<usize> {
    for table_off in [0x804usize, 0x3FEusize] {
        if table_off.saturating_add(count.saturating_mul(40)) > file_size {
            continue;
        }
        if fh.seek(SeekFrom::Start(table_off as u64)).is_err() {
            continue;
        }
        let mut raw = [0u8; 32];
        if fh.read_exact(&mut raw).is_err() {
            continue;
        }
        let sample = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        if !sample.is_empty() && sample.iter().all(|&b| (0x20..0x7F).contains(&b)) {
            return Some(table_off);
        }
    }
    None
}

fn looks_like_softpal_pac(pac_path: &Path) -> bool {
    let Ok(meta) = pac_path.metadata() else {
        return false;
    };
    let size = meta.len() as usize;
    if size < 0x830 {
        return false;
    }
    let Ok(mut fh) = File::open(pac_path) else {
        return false;
    };
    let mut hdr = [0u8; 16];
    if fh.read_exact(&mut hdr).is_err() || &hdr[..8] != PAC_MAGIC {
        return false;
    }
    let count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if count == 0 || count > 200_000 {
        return false;
    }
    find_pac_table_offset(&mut fh, count, size).is_some()
}

fn unpack_softpal_pac(pac_path: &Path, dest_dir: &Path) -> Result<usize> {
    let file_size = pac_path.metadata()?.len() as usize;
    let mut fh = File::open(pac_path)?;
    let mut hdr = [0u8; 16];
    fh.read_exact(&mut hdr)?;
    let count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let Some(table_off) = find_pac_table_offset(&mut fh, count, file_size) else {
        return Ok(0);
    };

    fh.seek(SeekFrom::Start(table_off as u64))?;
    let mut table = vec![0u8; count * 40];
    fh.read_exact(&mut table)?;

    let mut extracted = 0usize;
    for i in 0..count {
        let pos = i * 40;
        let raw_name = table[pos..pos + 32].split(|&b| b == 0).next().unwrap_or(&[]);
        let name = decode_bytes(raw_name)
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        let size = u32::from_le_bytes([table[pos + 32], table[pos + 33], table[pos + 34], table[pos + 35]])
            as usize;
        let offset =
            u32::from_le_bytes([table[pos + 36], table[pos + 37], table[pos + 38], table[pos + 39]])
                as usize;
        if offset.checked_add(size).is_none_or(|end| end > file_size) {
            continue;
        }
        let low = name.to_ascii_lowercase();
        if low != "text.dat" && low != "script.src" && !low.ends_with(".dat") {
            continue;
        }
        fh.seek(SeekFrom::Start(offset as u64))?;
        let mut payload = vec![0u8; size];
        fh.read_exact(&mut payload)?;
        if !is_text_dat_magic(&payload) {
            continue;
        }
        let fname = Path::new(&name)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if fname.is_empty() {
            continue;
        }
        let out_path = dest_dir.join(fname);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, payload)?;
        extracted += 1;
    }

    Ok(extracted)
}

fn is_system_entry(s: &str) -> bool {
    if s == "オリジナル" || FONT_NAMES.contains(&s) {
        return true;
    }
    if s.starts_with("**") || s.starts_with('\\') {
        return true;
    }
    let low = s.to_ascii_lowercase();
    if [".txt", ".csv", ".dat", ".png", ".jpg", ".ogg", ".wav"]
        .iter()
        .any(|ext| low.contains(ext))
    {
        return true;
    }
    if ["%d", "%s", "%x", "%f", "%u", "%c", "%t"]
        .iter()
        .any(|fmt| s.contains(fmt))
    {
        return true;
    }
    if SYSTEM_SUBSTRINGS.iter().any(|sub| s.contains(sub)) {
        return true;
    }
    if DIGIT_IKA_RE.is_match(s) {
        return true;
    }
    if s.chars().count() == 1 && s.chars().next().is_some_and(|c| ('\u{3041}'..='\u{3096}').contains(&c)) {
        return true;
    }
    false
}

fn clean_softpal_text(raw: &str) -> String {
    let s = raw.replace("<br>", "\n").replace("<BR>", "\n");
    SOFTPAL_TAG_RE.replace_all(&s, "").trim().to_string()
}

fn is_speaker_name(s: &str) -> bool {
    let len = s.chars().count();
    len > 0
        && len <= 15
        && !s.chars().any(|c| {
            matches!(c, '。' | '！' | '？' | '…' | '、' | '「' | '」' | '『' | '』' | '（' | '）')
        })
}

pub struct SoftpalPlugin;

impl EnginePlugin for SoftpalPlugin {
    fn engine_id(&self) -> &'static str {
        "softpal"
    }

    fn display_name(&self) -> &'static str {
        "Softpal / AmuseCraft"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for pac in ctx.find_by_ext(".pac") {
            if looks_like_softpal_pac(&pac) {
                let name = pac.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found Softpal PAC archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        for dat in ctx.find_by_name("TEXT.DAT") {
            if is_text_dat_magic(&ctx.peek_magic(&dat, 12)) {
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: "Found Softpal TEXT.DAT".to_string(),
                    warnings: Vec::new(),
                });
            }
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let dats = collect_sorted_files(script_dir, |p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("text.dat"))
        });
        for p in dats {
            if let Ok(mut fh) = File::open(&p) {
                let mut head = [0u8; 12];
                if fh.read_exact(&mut head).is_ok() && is_text_dat_magic(&head) {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut pacs = ctx.find_by_ext(".pac");
        pacs.sort_by_key(|p| {
            let low = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            (usize::from(low.contains("patch")), low)
        });

        let mut extracted_total = 0usize;
        for pac in pacs {
            if looks_like_softpal_pac(&pac) {
                extracted_total += unpack_softpal_pac(&pac, work_dir)?;
            }
        }

        for dat in ctx.find_by_name("TEXT.DAT") {
            if is_text_dat_magic(&ctx.peek_magic(&dat, 12)) {
                let fname = dat.file_name().unwrap_or_default();
                std::fs::copy(&dat, work_dir.join(fname))?;
                extracted_total += 1;
            }
        }

        if extracted_total == 0 {
            return Err(VnccError::Extraction(format!(
                "No Softpal TEXT.DAT found in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let all_files = collect_sorted_files(script_dir, |_| true);
        let mut text_dats = Vec::new();
        for p in all_files {
            if let Ok(mut fh) = File::open(&p) {
                let mut head = [0u8; 12];
                if fh.read_exact(&mut head).is_ok() && is_text_dat_magic(&head) {
                    text_dats.push(p);
                }
            }
        }
        if text_dats.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No Softpal TEXT.DAT files found in {}",
                script_dir.display()
            )));
        }

        let mut units: Vec<ScriptUnit> = Vec::new();
        let mut skipped: Vec<SkippedUnit> = Vec::new();

        for dat_path in text_dats {
            let rel = rel_posix(script_dir, &dat_path);
            let extra = is_extra_script(&rel);
            let data = std::fs::read(&dat_path)?;
            if data.len() < 16 {
                continue;
            }
            let count = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
            let mut pos = 16usize;
            let mut entries: Vec<String> = Vec::new();
            for _ in 0..count {
                if pos + 4 > data.len() {
                    break;
                }
                pos += 4;
                let end = data[pos..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(data.len(), |p| pos + p);
                let raw_s = decode_cp932(&data[pos..end]);
                pos = (end + 1).min(data.len());
                let cleaned = clean_softpal_text(&raw_s);
                if cleaned.is_empty() || !has_japanese(&cleaned) {
                    continue;
                }
                if is_system_entry(&cleaned) {
                    skipped.push(SkippedUnit {
                        source_file: rel.clone(),
                        text: cleaned,
                        reason: "softpal_system".to_string(),
                    });
                    continue;
                }
                entries.push(cleaned);
            }

            let mut i = 0usize;
            while i < entries.len() {
                let cur = &entries[i];
                if is_speaker_name(cur)
                    && i + 1 < entries.len()
                    && classify_text_kind(&entries[i + 1], None, false) == UnitKind::Dialogue
                {
                    units.push(
                        ScriptUnit::ja(&rel, UnitKind::Speaker, cur.clone())
                            .with_speaker(Some(cur.clone()))
                            .with_extra(extra),
                    );
                    units.push(
                        ScriptUnit::ja(&rel, UnitKind::Dialogue, entries[i + 1].clone())
                            .with_speaker(Some(cur.clone()))
                            .with_extra(extra),
                    );
                    i += 2;
                    continue;
                }

                let kind = classify_text_kind(cur, None, false);
                units.push(ScriptUnit::ja(&rel, kind, cur.clone()).with_extra(extra));
                i += 1;
            }
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }
}

use flate2::read::ZlibDecoder;
use regex::Regex;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static CST_CTRL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\\[@n]").unwrap());

fn clean_cst_text(text: &str) -> String {
    CST_CTRL_RE.replace_all(text, "").trim().to_string()
}

fn unpack_kif_int(int_path: &Path, dest_dir: &Path) -> Result<usize> {
    let int_name = int_path.file_name().unwrap_or_default().to_string_lossy();
    let data = std::fs::read(int_path)?;
    if data.len() < 8 || &data[..4] != b"KIF\0" {
        return Err(VnccError::Extraction(format!(
            "Unsupported .int header in {int_name}"
        )));
    }

    let count = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let table_end = 8usize
        .checked_add(count.saturating_mul(72))
        .ok_or_else(|| VnccError::Extraction(format!("Corrupt KIF index in {int_name}")))?;
    if count == 0 || count > 100_000 || table_end > data.len() {
        return Err(VnccError::Extraction(format!(
            "Corrupt or unsupported KIF index in {int_name}; unpack with GARbro and pass --from-extracted."
        )));
    }

    let mut extracted = 0usize;
    let mut encrypted_csts = 0usize;
    for i in 0..count {
        let pos = 8 + i * 72;
        let name_slice = &data[pos..pos + 64];
        let name_end = name_slice.iter().position(|&b| b == 0).unwrap_or(64);
        let name = decode_bytes(&name_slice[..name_end])
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        let offset =
            u32::from_le_bytes([data[pos + 64], data[pos + 65], data[pos + 66], data[pos + 67]])
                as usize;
        let size =
            u32::from_le_bytes([data[pos + 68], data[pos + 69], data[pos + 70], data[pos + 71]])
                as usize;

        if !name.to_ascii_lowercase().ends_with(".cst")
            || offset.checked_add(size).is_none_or(|end| end > data.len())
        {
            continue;
        }
        let payload = &data[offset..offset + size];
        if !payload.starts_with(b"CatScene") {
            encrypted_csts += 1;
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

    if encrypted_csts > 0 && extracted == 0 {
        return Err(VnccError::Extraction(format!(
            "CatSystem2 archive {int_name} uses Blowfish encryption. Unpack .cst scripts with GARbro and pass --from-extracted."
        )));
    }
    Ok(extracted)
}

fn parse_cst_bytes(
    data: &[u8],
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    warnings: &mut Vec<String>,
) {
    if data.len() < 16 || &data[..8] != b"CatScene" {
        return;
    }
    let extra = is_extra_script(rel);
    let comp_size = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let uncomp_size = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;

    let body = if comp_size > 0 {
        let end = (16 + comp_size).min(data.len());
        let mut dec = ZlibDecoder::new(&data[16..end]);
        let mut out = Vec::new();
        if let Err(e) = dec.read_to_end(&mut out) {
            warnings.push(format!("Failed decompressing {rel}: {e}"));
            return;
        }
        out
    } else {
        let end = (16 + uncomp_size).min(data.len());
        data[16..end].to_vec()
    };

    if body.len() < 16 {
        return;
    }
    let str_table_off = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
    let mut pos = 16 + str_table_off;
    if pos >= body.len() {
        pos = 16;
    }

    let n = body.len();
    let mut current_speaker: Option<String> = None;

    while pos + 2 < n {
        if body[pos] != 0x01 {
            pos += 1;
            continue;
        }
        let rec_type = body[pos + 1];
        let end = body[pos + 2..]
            .iter()
            .position(|&b| b == 0)
            .map_or(n, |p| pos + 2 + p);
        let raw_str = decode_cp932(&body[pos + 2..end]);
        let cleaned = clean_cst_text(&raw_str);
        pos = end + 1;

        if cleaned.is_empty() {
            continue;
        }
        if rec_type == 0x21 {
            if has_japanese(&cleaned) {
                current_speaker = Some(cleaned.clone());
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, cleaned.clone())
                        .with_speaker(Some(cleaned))
                        .with_extra(extra),
                );
            }
        } else if rec_type == 0x20 {
            if has_japanese(&cleaned) {
                let kind = classify_text_kind(&cleaned, current_speaker.as_deref(), false);
                units.push(
                    ScriptUnit::ja(rel, kind, cleaned)
                        .with_speaker(current_speaker.clone())
                        .with_extra(extra),
                );
            }
            current_speaker = None;
        } else if rec_type == 0x30 {
            current_speaker = None;
            let low = cleaned.to_ascii_lowercase();
            if low.starts_with("select ") || low.starts_with("sel ") {
                for part in cleaned.split_whitespace().skip(1) {
                    if has_japanese(part) {
                        units.push(
                            ScriptUnit::ja(rel, UnitKind::Choice, part.to_string())
                                .with_extra(extra),
                        );
                    }
                }
            } else if has_japanese(&cleaned) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text: cleaned,
                    reason: "cst_command".to_string(),
                });
            }
        }
    }
}

pub struct CatSystem2Plugin;

impl EnginePlugin for CatSystem2Plugin {
    fn engine_id(&self) -> &'static str {
        "catsystem2"
    }

    fn display_name(&self) -> &'static str {
        "CatSystem2"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let ints = ctx.find_by_ext(".int");
        for p in &ints {
            if ctx.peek_magic(p, 4).as_slice() == b"KIF\0" {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found CatSystem2 KIF archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        for cst in ctx.find_by_ext(".cst") {
            if ctx.peek_magic(&cst, 8).as_slice() == b"CatScene" {
                let name = cst.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.94,
                    reason: format!("Found CatScene script ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        if !ints.is_empty()
            || !ctx
                .find_pe_markers(&[b"CatSystem2", b"cs2.exe"])
                .is_empty()
        {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.86,
                reason: "Found CatSystem2 indicators".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let csts = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("cst"))
        });
        for cst in csts.iter().take(15) {
            if let Ok(mut fh) = std::fs::File::open(cst) {
                let mut hdr = [0u8; 8];
                if fh.read_exact(&mut hdr).is_ok() && &hdr == b"CatScene" {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut ints = ctx.find_by_ext(".int");
        ints.sort();

        let mut extracted_total = 0usize;
        let mut last_err: Option<VnccError> = None;
        for p in ints {
            if ctx.peek_magic(&p, 4).as_slice() == b"KIF\0" {
                match unpack_kif_int(&p, work_dir) {
                    Ok(n) => extracted_total += n,
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if extracted_total == 0 {
            if self.can_parse_extracted(game_dir) {
                return Ok(game_dir.to_path_buf());
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            return Err(VnccError::Extraction(format!(
                "No .cst scripts extracted from {}. Unpack .int archives with GARbro and pass --from-extracted.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let csts = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("cst"))
        });
        if csts.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .cst files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        for cst in csts {
            let rel = rel_posix(script_dir, &cst);
            let bytes = std::fs::read(&cst)?;
            parse_cst_bytes(&bytes, &rel, &mut units, &mut skipped, &mut warnings);
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }
}

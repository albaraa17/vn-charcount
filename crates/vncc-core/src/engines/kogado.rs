use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932, decode_utf8_lossy, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const HYPACK_MAGIC_0: &[u8; 8] = b"HyPack\x00\x03";
const HYPACK_MAGIC_1: &[u8; 8] = b"HyPack\x01\x03";

static SPEAKER_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());

fn is_hypack_magic(buf: &[u8]) -> bool {
    buf.len() >= 8 && (&buf[..8] == HYPACK_MAGIC_0 || &buf[..8] == HYPACK_MAGIC_1)
}

fn has_asset_ext(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    [".png", ".bmp", ".ogg", ".wav", ".bgm"]
        .iter()
        .any(|ext| low.contains(ext))
}

fn unpack_hypack_scripts(pak_path: &Path, dest_dir: &Path) -> Result<(usize, usize)> {
    let pak_name = pak_path.file_name().unwrap_or_default().to_string_lossy();
    let file_size = pak_path.metadata()?.len() as usize;
    if file_size < 16 {
        return Ok((0, 0));
    }

    let mut fh = File::open(pak_path)?;
    let mut hdr = [0u8; 16];
    fh.read_exact(&mut hdr)?;
    if !is_hypack_magic(&hdr) {
        return Ok((0, 0));
    }

    let idx_off = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let count = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let idx_start = 16usize.saturating_add(idx_off);
    if count > 200_000
        || idx_start.saturating_add(count.saturating_mul(48)) > file_size
    {
        return Err(VnccError::Extraction(format!(
            "Corrupt HyPack index in {pak_name}"
        )));
    }

    fh.seek(SeekFrom::Start(idx_start as u64))?;
    let mut table = vec![0u8; count * 48];
    fh.read_exact(&mut table)?;

    let mut extracted = 0usize;
    let mut compressed = 0usize;

    for i in 0..count {
        let pos = i * 48;
        let raw_name = table[pos..pos + 21].split(|&b| b == 0).next().unwrap_or(&[]);
        let raw_ext = table[pos + 21..pos + 24]
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]);
        let name = decode_cp932(raw_name);
        let ext = String::from_utf8_lossy(raw_ext);
        let off = u32::from_le_bytes([table[pos + 24], table[pos + 25], table[pos + 26], table[pos + 27]])
            as usize;
        let csz = u32::from_le_bytes([table[pos + 32], table[pos + 33], table[pos + 34], table[pos + 35]])
            as usize;
        let flags = u16::from_le_bytes([table[pos + 36], table[pos + 37]]);

        let full_name = if ext.is_empty() {
            name
        } else {
            format!("{name}.{ext}")
        };
        let low = full_name.to_ascii_lowercase();
        if !low.ends_with(".kgo") && !low.ends_with(".txt") && !low.ends_with(".scr") {
            continue;
        }
        if (flags & 2) != 0 {
            compressed += 1;
            continue;
        }
        if 16usize
            .checked_add(off)
            .and_then(|s| s.checked_add(csz))
            .is_none_or(|end| end > file_size)
        {
            continue;
        }
        let fname = Path::new(&full_name.replace('\\', "/"))
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if fname.is_empty() {
            continue;
        }
        fh.seek(SeekFrom::Start((16 + off) as u64))?;
        let mut payload = vec![0u8; csz];
        fh.read_exact(&mut payload)?;

        let out_path = dest_dir.join(fname);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, payload)?;
        extracted += 1;
    }

    Ok((extracted, compressed))
}

fn emit_kogado_line(line: &str, rel: &str, extra: bool, units: &mut Vec<ScriptUnit>) {
    if let Some(caps) = SPEAKER_BRACKET_RE.captures(line) {
        let spk = caps[1].trim().to_string();
        let rest = caps[2].trim().to_string();
        if !spk.is_empty() {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                    .with_speaker(Some(spk.clone()))
                    .with_extra(extra),
            );
        }
        if !rest.is_empty() && has_japanese(&rest) {
            let spk_opt = if spk.is_empty() { None } else { Some(spk) };
            units.push(
                ScriptUnit::ja(rel, UnitKind::Dialogue, rest)
                    .with_speaker(spk_opt)
                    .with_extra(extra),
            );
        }
        return;
    }

    let kind = if line.starts_with('「') || line.starts_with('『') {
        UnitKind::Dialogue
    } else {
        UnitKind::Narration
    };
    units.push(ScriptUnit::ja(rel, kind, line.to_string()).with_extra(extra));
}

fn parse_sr10_kgo(
    blob: &[u8],
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) -> bool {
    if blob.len() < 64 || &blob[..4] != b"SR10" {
        return false;
    }
    let str_off = u32::from_le_bytes([blob[52], blob[53], blob[54], blob[55]]) as usize;
    let str_sz = u32::from_le_bytes([blob[56], blob[57], blob[58], blob[59]]) as usize;
    let end = str_off.saturating_add(str_sz);
    if str_off < 64 || end > blob.len() {
        return false;
    }

    let mut pos = str_off;
    while pos + 2 <= end {
        let slen = u16::from_le_bytes([blob[pos], blob[pos + 1]]) as usize;
        if slen < 2 || pos + slen > end {
            break;
        }
        let mut raw = &blob[pos + 2..pos + slen];
        while let Some(&0) = raw.last() {
            raw = &raw[..raw.len() - 1];
        }
        pos += slen;
        if raw.is_empty() {
            continue;
        }
        let s = decode_utf8_lossy(raw).trim().to_string();
        if s.is_empty() || !has_japanese(&s) {
            continue;
        }
        if has_asset_ext(&s) {
            skipped.push(SkippedUnit {
                source_file: rel.to_string(),
                text: s,
                reason: "kogado_asset".to_string(),
            });
            continue;
        }
        emit_kogado_line(&s, rel, extra, units);
    }
    true
}

pub struct KogadoPlugin;

impl EnginePlugin for KogadoPlugin {
    fn engine_id(&self) -> &'static str {
        "kogado"
    }

    fn display_name(&self) -> &'static str {
        "Kogado Studio (HyPack)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        for pak in ctx.find_by_ext(".pak") {
            if is_hypack_magic(&ctx.peek_magic(&pak, 8)) {
                let name = pak.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found Kogado HyPack archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("kgo"))
        })
        .is_empty()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let paks: Vec<PathBuf> = ctx
            .find_by_ext(".pak")
            .into_iter()
            .filter(|p| is_hypack_magic(&ctx.peek_magic(p, 8)))
            .collect();

        let ja_scripts: Vec<PathBuf> = paks
            .iter()
            .filter(|p| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("script_ja")
            })
            .cloned()
            .collect();

        let mut targets = if !ja_scripts.is_empty() {
            ja_scripts
        } else {
            let filtered: Vec<PathBuf> = paks
                .iter()
                .filter(|p| {
                    let low = p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_ascii_lowercase();
                    low.contains("script")
                        && !["_en", "_cn", "_zh", "_ru", "_tw"]
                            .iter()
                            .any(|lang| low.contains(lang))
                })
                .cloned()
                .collect();
            if filtered.is_empty() {
                paks
            } else {
                filtered
            }
        };
        targets.sort();

        let mut extracted_total = 0usize;
        let mut compressed_total = 0usize;
        for pak in targets {
            let (ext, comp) = unpack_hypack_scripts(&pak, work_dir)?;
            extracted_total += ext;
            compressed_total += comp;
        }

        if extracted_total == 0 {
            if compressed_total > 0 {
                return Err(VnccError::Extraction(format!(
                    "Kogado HyPack compressed .kgo entries ({compressed_total}) require GARbro; unpack Script_Ja.pak with GARbro and pass --from-extracted."
                )));
            }
            return Err(VnccError::Extraction(format!(
                "No Kogado .kgo/.txt scripts found in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| {
                let s = e.to_string_lossy();
                s.eq_ignore_ascii_case("kgo") || s.eq_ignore_ascii_case("txt")
            })
        });
        if files.is_empty() {
            return Ok(ParseResult::with_warning(format!(
                "No Kogado .kgo/.txt scripts found in {}",
                script_dir.display()
            )));
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();

        for p in files {
            let rel = rel_posix(script_dir, &p);
            let extra = is_extra_script(&rel);
            let is_txt = p
                .extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("txt"));
            if is_txt {
                let text = read_text_file(&p)?;
                for raw_line in text.lines() {
                    let line = raw_line.trim();
                    if line.is_empty()
                        || line.starts_with(';')
                        || line.starts_with("//")
                        || !has_japanese(line)
                    {
                        continue;
                    }
                    emit_kogado_line(line, &rel, extra, &mut units);
                }
            } else {
                let raw = std::fs::read(&p)?;
                if parse_sr10_kgo(&raw, &rel, extra, &mut units, &mut skipped) {
                    continue;
                }
                for chunk in raw.split(|&b| b == 0) {
                    if chunk.len() < 2 {
                        continue;
                    }
                    let s = decode_bytes(chunk).trim().to_string();
                    if s.is_empty() || !has_japanese(&s) || s.is_ascii() {
                        continue;
                    }
                    if has_asset_ext(&s) {
                        skipped.push(SkippedUnit {
                            source_file: rel.clone(),
                            text: s,
                            reason: "kogado_asset".to_string(),
                        });
                        continue;
                    }
                    emit_kogado_line(&s, &rel, extra, &mut units);
                }
            }
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }
}

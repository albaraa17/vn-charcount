use rayon::prelude::*;
use regex::Regex;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::{classify_text_kind, has_japanese};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, UnitKind};
use crate::utils::encoding::decode_cp932;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

static ADVHD_CTRL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%[A-Za-z]+").unwrap());

const ROR2_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = (b >> 2) | (b << 6);
        i += 1;
    }
    t
};

pub fn ror2_bytes(data: &[u8]) -> Vec<u8> {
    data.iter().map(|&b| ROR2_TABLE[b as usize]).collect()
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut cnt = 0usize;
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() {
        if &haystack[pos..pos + needle.len()] == needle {
            cnt += 1;
            pos += needle.len();
        } else {
            pos += 1;
        }
    }
    cnt
}

fn looks_like_advhd_arc(arc_path: &Path) -> bool {
    let Ok(mut fh) = File::open(arc_path) else {
        return false;
    };
    let mut head = [0u8; 20];
    if fh.read(&mut head).unwrap_or(0) < 20 {
        return false;
    }
    let type_count = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if !(1..=64).contains(&type_count) {
        return false;
    }
    let units: [u16; 4] = [
        u16::from_le_bytes([head[4], head[5]]),
        u16::from_le_bytes([head[6], head[7]]),
        u16::from_le_bytes([head[8], head[9]]),
        u16::from_le_bytes([head[10], head[11]]),
    ];
    let Ok(s) = String::from_utf16(&units) else {
        return false;
    };
    let trimmed = s.trim_end_matches('\0');
    !trimmed.is_empty() && trimmed.is_ascii() && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn unpack_advhd_arc(arc_path: &Path, dest_dir: &Path) -> Result<usize> {
    let arc_name = arc_path.file_name().unwrap_or_default().to_string_lossy();
    let data = std::fs::read(arc_path)?;
    if data.len() < 20 {
        return Err(VnccError::Extraction(format!(
            "Truncated AdvHD archive: {arc_name}"
        )));
    }
    let type_count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if !(1..=64).contains(&type_count) || 4 + type_count * 16 > data.len() {
        return Err(VnccError::Extraction(format!(
            "Invalid AdvHD header in {arc_name}"
        )));
    }

    let mut dirs = Vec::with_capacity(type_count);
    let mut pos = 4usize;
    for _ in 0..type_count {
        let units: [u16; 4] = [
            u16::from_le_bytes([data[pos], data[pos + 1]]),
            u16::from_le_bytes([data[pos + 2], data[pos + 3]]),
            u16::from_le_bytes([data[pos + 4], data[pos + 5]]),
            u16::from_le_bytes([data[pos + 6], data[pos + 7]]),
        ];
        let ext = String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        let file_count = u32::from_le_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]) as usize;
        let index_offset = u32::from_le_bytes([data[pos + 12], data[pos + 13], data[pos + 14], data[pos + 15]]) as usize;
        dirs.push((ext, file_count, index_offset));
        pos += 16;
    }

    let mut entries = Vec::new();
    let mut max_cursor = pos;
    for (ext, file_count, index_offset) in dirs {
        let mut cur = index_offset;
        for _ in 0..file_count {
            if cur + 8 > data.len() {
                return Err(VnccError::Extraction(format!(
                    "Failed unpacking AdvHD archive {arc_name}: truncated entry"
                )));
            }
            let size = u32::from_le_bytes([data[cur], data[cur + 1], data[cur + 2], data[cur + 3]]) as usize;
            let offset = u32::from_le_bytes([data[cur + 4], data[cur + 5], data[cur + 6], data[cur + 7]]) as usize;
            cur += 8;
            let mut name_units = Vec::new();
            while cur + 1 < data.len() {
                let u = u16::from_le_bytes([data[cur], data[cur + 1]]);
                cur += 2;
                if u == 0 {
                    break;
                }
                name_units.push(u);
            }
            let name = String::from_utf16_lossy(&name_units);
            let full_name = if !ext.is_empty() && !name.to_ascii_lowercase().ends_with(&format!(".{ext}")) {
                format!("{name}.{ext}")
            } else {
                name
            };
            entries.push((full_name, size, offset));
        }
        if cur > max_cursor {
            max_cursor = cur;
        }
    }

    let data_base = max_cursor;
    let mut extracted = 0usize;
    for (name, size, offset) in entries {
        let low = name.to_ascii_lowercase();
        if !low.ends_with(".ws2") && !low.ends_with(".wsc") {
            continue;
        }
        let abs_off = if data_base + offset + size <= data.len() {
            data_base + offset
        } else if offset >= data_base && offset + size <= data.len() {
            offset
        } else {
            continue;
        };
        let fname = Path::new(&name.replace('\\', "/"))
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
        std::fs::write(&out_path, &data[abs_off..abs_off + size])?;
        extracted += 1;
    }

    Ok(extracted)
}

fn clean_ws2_text(raw: &str) -> String {
    ADVHD_CTRL_RE
        .replace_all(raw, "")
        .replace("\\n", "\n")
        .trim()
        .to_string()
}

fn ws2_score(buf: &[u8]) -> usize {
    let mut s = 0usize;
    for marker in [&b"%K"[..], b"%P", b"%LC", b"%N"] {
        s += count_subslice(buf, marker) * 5;
    }
    s += buf.iter().filter(|&&b| b == 0x14).count();
    s += buf.iter().filter(|&&b| b == 0x15).count();
    s
}

fn decode_ws2_payload(raw_bytes: &[u8]) -> Vec<u8> {
    let ror = ror2_bytes(raw_bytes);
    if ws2_score(&ror) > ws2_score(raw_bytes) {
        ror
    } else {
        raw_bytes.to_vec()
    }
}

fn read_cstr_cp932(buf: &[u8], pos: usize) -> (String, usize) {
    if pos >= buf.len() {
        return (String::new(), buf.len());
    }
    let end = buf[pos..]
        .iter()
        .position(|&b| b == 0)
        .map_or(buf.len(), |p| pos + p);
    let text = decode_cp932(&buf[pos..end]);
    (text, (end + 1).min(buf.len()))
}

fn parse_ws2_bytes(raw_bytes: &[u8], rel: &str, units: &mut Vec<ScriptUnit>) {
    let buf = decode_ws2_payload(raw_bytes);
    let extra = is_extra_script(rel);
    let n = buf.len();
    let mut pos = 0usize;
    let mut current_speaker: Option<String> = None;

    while pos < n {
        let op = buf[pos];
        if op == 0x15 && pos + 2 < n {
            let (spk_raw, nxt) = read_cstr_cp932(&buf, pos + 1);
            let spk = clean_ws2_text(&spk_raw);
            if !spk.is_empty() && has_japanese(&spk) {
                current_speaker = Some(spk.clone());
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk))
                        .with_extra(extra),
                );
                pos = nxt;
                continue;
            }
        } else if op == 0x14 && pos + 6 < n {
            let cur = pos + 5;
            let (s1, nxt1) = read_cstr_cp932(&buf, cur);
            if (s1.is_empty() || (s1.is_ascii() && s1.len() <= 32)) && nxt1 < n {
                let (s2, nxt2) = read_cstr_cp932(&buf, nxt1);
                if !s2.is_empty() && has_japanese(&s2) {
                    let dlg = clean_ws2_text(&s2);
                    let kind = classify_text_kind(&dlg, current_speaker.as_deref(), false);
                    units.push(
                        ScriptUnit::ja(rel, kind, dlg)
                            .with_speaker(current_speaker.take())
                            .with_extra(extra),
                    );
                    pos = nxt2;
                    continue;
                }
            }
            if !s1.is_empty() && has_japanese(&s1) {
                let dlg = clean_ws2_text(&s1);
                let kind = classify_text_kind(&dlg, current_speaker.as_deref(), false);
                units.push(
                    ScriptUnit::ja(rel, kind, dlg)
                        .with_speaker(current_speaker.take())
                        .with_extra(extra),
                );
                pos = nxt1;
                continue;
            }
        } else if op == 0x0F && pos + 3 < n {
            let count = buf[pos + 1];
            if (1..=16).contains(&count) {
                let mut cur = pos + 2;
                let mut parsed_choices = 0usize;
                for _ in 0..count {
                    if cur + 2 < n && buf[cur] < 0x20 && buf[cur + 1] == 0 {
                        cur += 2;
                    }
                    let (c_raw, cur_nxt) = read_cstr_cp932(&buf, cur);
                    let c_txt = clean_ws2_text(&c_raw);
                    if !c_txt.is_empty() && has_japanese(&c_txt) {
                        units.push(ScriptUnit::ja(rel, UnitKind::Choice, c_txt).with_extra(extra));
                        parsed_choices += 1;
                    }
                    cur = cur_nxt;
                    while cur < n && buf[cur] == 0 {
                        cur += 1;
                    }
                }
                if parsed_choices > 0 {
                    current_speaker = None;
                    pos = cur;
                    continue;
                }
            }
        }
        pos += 1;
    }
}

pub struct WillPlusPlugin;

impl EnginePlugin for WillPlusPlugin {
    fn engine_id(&self) -> &'static str {
        "willplus"
    }

    fn display_name(&self) -> &'static str {
        "WillPlus / AdvHD"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        if ctx.has_name("AdvHD.exe") {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.97,
                reason: "Found AdvHD.exe".to_string(),
                warnings: Vec::new(),
            });
        }
        for arc in ctx.find_by_ext(".arc") {
            let name = arc.file_name().unwrap_or_default().to_string_lossy();
            if name.eq_ignore_ascii_case("rio.arc") || looks_like_advhd_arc(&arc) {
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found AdvHD archive ({name})"),
                    warnings: Vec::new(),
                });
            }
        }
        if !ctx.find_pe_markers(&[b"AdvHD", b"WillPlus"]).is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.85,
                reason: "Found AdvHD/WillPlus executable marker".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("ws2") || e.eq_ignore_ascii_case("wsc"))
        })
        .is_empty()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut arcs = ctx.find_by_ext(".arc");
        arcs.sort();
        let mut extracted_total = 0usize;
        for arc in arcs {
            if looks_like_advhd_arc(&arc) {
                extracted_total += unpack_advhd_arc(&arc, work_dir)?;
            }
        }
        if extracted_total == 0 {
            if self.can_parse_extracted(game_dir) {
                return Ok(game_dir.to_path_buf());
            }
            return Err(VnccError::Extraction(format!(
                "No .ws2/.wsc scripts extracted from {}. Unpack Rio.arc with GARbro and pass --from-extracted.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let mut ws2s = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ws2"))
        });
        let wscs = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("wsc"))
        });
        ws2s.extend(wscs);
        ws2s.sort();

        if ws2s.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .ws2/.wsc files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let jobs: Vec<(PathBuf, String)> = ws2s
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(p, rel): &(PathBuf, String)| -> Result<Vec<ScriptUnit>> {
            let bytes = std::fs::read(p)?;
            let mut u = Vec::new();
            parse_ws2_bytes(&bytes, rel, &mut u);
            Ok(u)
        };

        let results: Vec<Result<Vec<ScriptUnit>>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        for res in results {
            units.extend(res?);
        }
        Ok(ParseResult {
            units,
            skipped: Vec::new(),
            warnings: Vec::new(),
        })
    }
}

use flate2::read::ZlibDecoder;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use crate::counter::has_japanese;
use crate::engines::kirikiri_common::{
    extract_xp3_scripts, find_kirikiri_warnings, is_media_xp3, sort_xp3_archives, xp3_list_names,
};
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, ToolStatus, UnitKind};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;
use crate::utils::subprocess::{find_tool, run_tool};

static EMOTE_CTRL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"%[^;\s]*;").unwrap());

#[derive(Debug, Clone)]
pub enum PsbVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    IntArray(Vec<u64>),
    Str(String),
    List(Vec<PsbVal>),
    Dict(HashMap<String, PsbVal>),
}

impl PsbVal {
    fn from_json(v: serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => PsbVal::Null,
            serde_json::Value::Bool(b) => PsbVal::Bool(b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    PsbVal::Int(i)
                } else {
                    PsbVal::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => PsbVal::Str(s),
            serde_json::Value::Array(arr) => {
                PsbVal::List(arr.into_iter().map(PsbVal::from_json).collect())
            }
            serde_json::Value::Object(map) => PsbVal::Dict(
                map.into_iter()
                    .map(|(k, v)| (k, PsbVal::from_json(v)))
                    .collect(),
            ),
        }
    }
}

fn read_uint_le(buf: &[u8]) -> u64 {
    let mut out = 0u64;
    for (i, &b) in buf.iter().enumerate() {
        out |= (b as u64) << (i * 8);
    }
    out
}

fn read_sint_le(buf: &[u8]) -> i64 {
    if buf.is_empty() {
        return 0;
    }
    let mut raw = read_uint_le(buf);
    let bits = buf.len() * 8;
    if bits < 64 && (raw & (1u64 << (bits - 1))) != 0 {
        raw |= !((1u64 << bits) - 1);
    }
    raw as i64
}

fn read_psb_int_array(buf: &[u8], mut pos: usize) -> Result<(Vec<u64>, usize)> {
    if pos >= buf.len() {
        return Err(VnccError::Extraction(
            "Unexpected EOF reading PSB int array".to_string(),
        ));
    }
    let t = buf[pos];
    if !(0x0D..=0x10).contains(&t) {
        return Err(VnccError::Extraction(format!(
            "Invalid PSB int-array count tag {t:#x} at offset {pos}"
        )));
    }
    pos += 1;
    let cnt_len = (t - 0x0C) as usize;
    if pos + cnt_len > buf.len() {
        return Err(VnccError::Extraction(
            "Unexpected EOF reading PSB int-array length".to_string(),
        ));
    }
    let cnt = read_uint_le(&buf[pos..pos + cnt_len]) as usize;
    pos += cnt_len;
    if pos >= buf.len() {
        return Err(VnccError::Extraction(
            "Unexpected EOF reading PSB int-array element width".to_string(),
        ));
    }
    let et = buf[pos];
    if !(0x0D..=0x10).contains(&et) {
        return Err(VnccError::Extraction(format!(
            "Invalid PSB int-array element tag {et:#x} at offset {pos}"
        )));
    }
    pos += 1;
    let elen = (et - 0x0C) as usize;
    let end = pos
        .checked_add(cnt.saturating_mul(elen))
        .ok_or_else(|| VnccError::Extraction("PSB int-array size overflow".to_string()))?;
    if end > buf.len() {
        return Err(VnccError::Extraction(
            "PSB int-array extends past end of buffer".to_string(),
        ));
    }

    let mut arr = Vec::with_capacity(cnt);
    match elen {
        1 => {
            for &b in &buf[pos..end] {
                arr.push(b as u64);
            }
        }
        2 => {
            for c in buf[pos..end].chunks_exact(2) {
                arr.push(u16::from_le_bytes([c[0], c[1]]) as u64);
            }
        }
        4 => {
            for c in buf[pos..end].chunks_exact(4) {
                arr.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64);
            }
        }
        _ => {
            for c in buf[pos..end].chunks_exact(elen) {
                arr.push(read_uint_le(c));
            }
        }
    }
    Ok((arr, end))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    None,
    Root,
    ScenesList,
    Scene,
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

/// Decode an unencrypted binary PSB (`.scn` or `mdf\0`-wrapped PSB).
pub fn parse_psb_bytes(raw: &[u8], text_only: bool) -> Result<PsbVal> {
    let owned_dec;
    let data: &[u8] = if raw.starts_with(b"mdf\0") {
        if raw.len() < 8 {
            return Err(VnccError::Extraction("Truncated mdf PSB header".to_string()));
        }
        let mut dec = ZlibDecoder::new(&raw[8..]);
        let mut buf = Vec::new();
        dec.read_to_end(&mut buf)
            .map_err(|e| VnccError::Extraction(format!("Failed decoding binary PSB data: {e}")))?;
        owned_dec = buf;
        &owned_dec
    } else {
        raw
    };

    if data.len() < 40 || &data[..4] != b"PSB\0" {
        return Err(VnccError::Extraction(
            "Not a valid PSB\\0 binary file".to_string(),
        ));
    }

    let encrypt = read_u16_le(data, 6);
    let off_names = read_u32_le(data, 12) as usize;
    let off_strs = read_u32_le(data, 16) as usize;
    let off_strs_data = read_u32_le(data, 20) as usize;
    let off_entries = read_u32_le(data, 36) as usize;

    if encrypt != 0 {
        return Err(VnccError::Extraction(
            "PSB file is internally encrypted; decompile with FreeMote/PsbDecompile and pass --from-extracted."
                .to_string(),
        ));
    }

    let (offsets, p1) = read_psb_int_array(data, off_names)?;
    let (tree, p2) = read_psb_int_array(data, p1)?;
    let (tails, _) = read_psb_int_array(data, p2)?;

    let mut names = Vec::with_capacity(tails.len());
    for t_idx in tails {
        let mut chars: Vec<u8> = Vec::new();
        let mut cur = t_idx as usize;
        let mut steps = 0usize;
        while cur != 0 && cur < tree.len() && steps < 4096 {
            let par = tree[cur] as usize;
            if par >= offsets.len() {
                break;
            }
            let diff = cur.wrapping_sub(offsets[par] as usize);
            chars.push((diff & 0xFF) as u8);
            cur = par;
            steps += 1;
        }
        chars.reverse();
        while chars.last() == Some(&0) {
            chars.pop();
        }
        names.push(String::from_utf8_lossy(&chars).into_owned());
    }

    let (str_offs, _) = read_psb_int_array(data, off_strs)?;

    struct Decoder<'a> {
        data: &'a [u8],
        names: &'a [String],
        str_offs: &'a [u64],
        off_strs_data: usize,
        str_cache: HashMap<usize, String>,
        text_only: bool,
    }

    impl<'a> Decoder<'a> {
        fn get_str(&mut self, idx: usize) -> Result<String> {
            if let Some(cached) = self.str_cache.get(&idx) {
                return Ok(cached.clone());
            }
            let off = *self.str_offs.get(idx).ok_or_else(|| {
                VnccError::Extraction(format!("PSB string index out of bounds: {idx}"))
            })? as usize;
            let start = self.off_strs_data + off;
            if start > self.data.len() {
                return Err(VnccError::Extraction(
                    "PSB string offset out of bounds".to_string(),
                ));
            }
            let end = self.data[start..]
                .iter()
                .position(|&b| b == 0)
                .map_or(self.data.len(), |p| start + p);
            let s = String::from_utf8_lossy(&self.data[start..end]).into_owned();
            self.str_cache.insert(idx, s.clone());
            Ok(s)
        }

        fn decode_val(&mut self, mut pos: usize, filter_mode: FilterMode) -> Result<PsbVal> {
            if pos >= self.data.len() {
                return Err(VnccError::Extraction("Unexpected EOF in PSB value".to_string()));
            }
            let t = self.data[pos];
            pos += 1;
            match t {
                0x01 | 0x11..=0x14 | 0x19..=0x1C => Ok(PsbVal::Null),
                0x02 => Ok(PsbVal::Bool(false)),
                0x03 => Ok(PsbVal::Bool(true)),
                0x04 => Ok(PsbVal::Int(0)),
                0x05..=0x0C => {
                    let n = (t - 0x04) as usize;
                    if pos + n > self.data.len() {
                        return Err(VnccError::Extraction("Truncated PSB int".to_string()));
                    }
                    Ok(PsbVal::Int(read_sint_le(&self.data[pos..pos + n])))
                }
                0x0D..=0x10 => {
                    let (arr, _) = read_psb_int_array(self.data, pos - 1)?;
                    Ok(PsbVal::IntArray(arr))
                }
                0x15..=0x18 => {
                    let n = (t - 0x14) as usize;
                    if pos + n > self.data.len() {
                        return Err(VnccError::Extraction("Truncated PSB string idx".to_string()));
                    }
                    let idx = read_uint_le(&self.data[pos..pos + n]) as usize;
                    Ok(PsbVal::Str(self.get_str(idx)?))
                }
                0x1D => Ok(PsbVal::Float(0.0)),
                0x1E => {
                    if pos + 4 > self.data.len() {
                        return Err(VnccError::Extraction("Truncated PSB f32".to_string()));
                    }
                    let bits = u32::from_le_bytes([
                        self.data[pos],
                        self.data[pos + 1],
                        self.data[pos + 2],
                        self.data[pos + 3],
                    ]);
                    Ok(PsbVal::Float(f32::from_bits(bits) as f64))
                }
                0x1F => {
                    if pos + 8 > self.data.len() {
                        return Err(VnccError::Extraction("Truncated PSB f64".to_string()));
                    }
                    let bits = u64::from_le_bytes([
                        self.data[pos],
                        self.data[pos + 1],
                        self.data[pos + 2],
                        self.data[pos + 3],
                        self.data[pos + 4],
                        self.data[pos + 5],
                        self.data[pos + 6],
                        self.data[pos + 7],
                    ]);
                    Ok(PsbVal::Float(f64::from_bits(bits)))
                }
                0x20 => {
                    let (item_offs, base) = read_psb_int_array(self.data, pos)?;
                    let mut out = Vec::with_capacity(item_offs.len());
                    for o in item_offs {
                        let target = base + o as usize;
                        let sub = if self.text_only && filter_mode == FilterMode::ScenesList {
                            if target < self.data.len() && self.data[target] == 0x20 {
                                FilterMode::ScenesList
                            } else {
                                FilterMode::Scene
                            }
                        } else {
                            FilterMode::None
                        };
                        out.push(self.decode_val(target, sub)?);
                    }
                    Ok(PsbVal::List(out))
                }
                0x21 => {
                    let (k_ids, p_v) = read_psb_int_array(self.data, pos)?;
                    let (v_offs, base) = read_psb_int_array(self.data, p_v)?;
                    let mut map = HashMap::new();
                    for (k, o) in k_ids.into_iter().zip(v_offs.into_iter()) {
                        let kname = self
                            .names
                            .get(k as usize)
                            .ok_or_else(|| VnccError::Extraction("Invalid PSB name index".to_string()))?;
                        if !self.text_only
                            || !matches!(filter_mode, FilterMode::Root | FilterMode::Scene)
                        {
                            let val = self.decode_val(base + o as usize, FilterMode::None)?;
                            map.insert(kname.clone(), val);
                            continue;
                        }
                        let allowed = match filter_mode {
                            FilterMode::Root => matches!(
                                kname.as_str(),
                                "scenes" | "texts" | "selects" | "list"
                            ),
                            FilterMode::Scene => matches!(kname.as_str(), "texts" | "selects"),
                            _ => true,
                        };
                        if allowed {
                            let sub_mode =
                                if filter_mode == FilterMode::Root && kname == "scenes" {
                                    FilterMode::ScenesList
                                } else {
                                    FilterMode::None
                                };
                            let val = self.decode_val(base + o as usize, sub_mode)?;
                            map.insert(kname.clone(), val);
                        }
                    }
                    Ok(PsbVal::Dict(map))
                }
                _ => Err(VnccError::Extraction(format!(
                    "Unsupported PSB value tag {t:#x} at offset {}",
                    pos - 1
                ))),
            }
        }
    }

    let mut dec = Decoder {
        data,
        names: &names,
        str_offs: &str_offs,
        off_strs_data,
        str_cache: HashMap::new(),
        text_only,
    };

    let root = dec.decode_val(
        off_entries,
        if text_only {
            FilterMode::Root
        } else {
            FilterMode::None
        },
    )?;
    if !matches!(root, PsbVal::Dict(_)) {
        return Err(VnccError::Extraction(
            "PSB root entry is not an object dictionary".to_string(),
        ));
    }
    Ok(root)
}

fn clean_psb_text(text: &str) -> String {
    EMOTE_CTRL_RE
        .replace_all(text, "")
        .replace("\\n", "\n")
        .trim()
        .to_string()
}

fn extract_speaker_str(raw: &PsbVal) -> Option<String> {
    match raw {
        PsbVal::Str(s) => {
            let c = clean_psb_text(s);
            if c.is_empty() { None } else { Some(c) }
        }
        PsbVal::List(items) if !items.is_empty() => match &items[0] {
            PsbVal::Str(s) => {
                let c = clean_psb_text(s);
                if c.is_empty() { None } else { Some(c) }
            }
            PsbVal::List(sub) if sub.len() >= 2 => {
                if let PsbVal::Str(s) = &sub[1] {
                    let c = clean_psb_text(s);
                    if c.is_empty() { None } else { Some(c) }
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn extract_ja_line(raw: &PsbVal) -> (Option<String>, Option<String>) {
    match raw {
        PsbVal::Str(s) => (None, Some(clean_psb_text(s))),
        PsbVal::Dict(map) => {
            for k in ["ja", "jp", "text"] {
                if let Some(PsbVal::Str(v)) = map.get(k) {
                    return (None, Some(clean_psb_text(v)));
                }
            }
            (None, None)
        }
        PsbVal::List(items) if !items.is_empty() => match &items[0] {
            PsbVal::Str(s) => (None, Some(clean_psb_text(s))),
            PsbVal::List(sub) => {
                let spk_override = sub.first().and_then(extract_speaker_str);
                if sub.len() >= 2 {
                    if let PsbVal::Str(s) = &sub[1] {
                        return (spk_override, Some(clean_psb_text(s)));
                    }
                }
                for elem in sub {
                    if let PsbVal::Str(s) = elem {
                        if has_japanese(s) {
                            return (spk_override, Some(clean_psb_text(s)));
                        }
                    }
                }
                (None, None)
            }
            _ => (None, None),
        },
        _ => (None, None),
    }
}

fn parse_scene(
    scene: &HashMap<String, PsbVal>,
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    if let Some(PsbVal::List(texts)) = scene.get("texts") {
        for entry_val in texts {
            let PsbVal::List(entry) = entry_val else {
                continue;
            };
            if entry.len() < 2 {
                continue;
            }
            let internal_spk = extract_speaker_str(&entry[0]);
            let disp_spk = extract_speaker_str(&entry[1]);
            let text_slot = if entry.len() >= 3 { &entry[2] } else { &entry[1] };
            let (spk_override, ja_text) = extract_ja_line(text_slot);
            let speaker = spk_override.or(disp_spk).or(internal_spk);

            if let Some(ref spk) = speaker {
                if has_japanese(spk) {
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                            .with_speaker(Some(spk.clone()))
                            .with_extra(extra),
                    );
                }
            }
            if let Some(txt) = ja_text {
                if !txt.is_empty() && has_japanese(&txt) {
                    let kind = if speaker.is_some() {
                        UnitKind::Dialogue
                    } else {
                        UnitKind::Narration
                    };
                    units.push(
                        ScriptUnit::ja(rel, kind, txt)
                            .with_speaker(speaker)
                            .with_extra(extra),
                    );
                } else if !txt.is_empty() {
                    skipped.push(SkippedUnit {
                        source_file: rel.to_string(),
                        text: txt,
                        reason: "psb_non_jp".to_string(),
                    });
                }
            }
        }
    }

    if let Some(PsbVal::List(selects)) = scene.get("selects") {
        for sel in selects {
            match sel {
                PsbVal::Dict(map) => {
                    let val = map
                        .get("language")
                        .or_else(|| map.get("text"))
                        .or_else(|| map.get("title"));
                    if let Some(v) = val {
                        let (_, txt) = extract_ja_line(v);
                        if let Some(t) = txt {
                            if !t.is_empty() && has_japanese(&t) {
                                units.push(
                                    ScriptUnit::ja(rel, UnitKind::Choice, t).with_extra(extra),
                                );
                            }
                        }
                    }
                }
                PsbVal::List(arr) if !arr.is_empty() => {
                    let (_, txt) = extract_ja_line(&arr[0]);
                    if let Some(t) = txt {
                        if !t.is_empty() && has_japanese(&t) {
                            units.push(
                                ScriptUnit::ja(rel, UnitKind::Choice, t).with_extra(extra),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_psb_dict(
    data: &PsbVal,
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    let PsbVal::Dict(map) = data else {
        return;
    };
    if let Some(PsbVal::List(scenes)) = map.get("scenes") {
        for sc in scenes {
            if let PsbVal::Dict(sc_map) = sc {
                parse_scene(sc_map, rel, extra, units, skipped);
            }
        }
    } else {
        parse_scene(map, rel, extra, units, skipped);
    }
}

pub struct KirikiriPsbPlugin;

impl EnginePlugin for KirikiriPsbPlugin {
    fn engine_id(&self) -> &'static str {
        "kirikiri_psb"
    }

    fn display_name(&self) -> &'static str {
        "Kirikiri (PSB / FreeMote .scn)"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"));
        if xp3s.is_empty()
            && ctx
                .find_pe_markers(&[b"TVP(KIRIKIRI)", b"Kirikiri"])
                .is_empty()
        {
            return None;
        }

        if !ctx.find_by_ext(".scn").is_empty() {
            let warnings = find_kirikiri_warnings(ctx, false);
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.95,
                reason: "Found Kirikiri + Emote/PSB (.scn) indicators".to_string(),
                warnings,
            });
        }

        let has_emote_dll = ctx.has_name("emotedriver.dll") || ctx.has_name("motionplayer.dll");
        let non_media: Vec<PathBuf> = xp3s.iter().filter(|p| !is_media_xp3(p)).cloned().collect();
        let scan_xp3s = if non_media.is_empty() { xp3s } else { non_media };

        let mut readable_xp3_count = 0usize;
        let mut has_xp3_scn = false;
        let mut has_xp3_ks = false;

        for xp3 in scan_xp3s.iter().take(8) {
            let names = xp3_list_names(xp3);
            if names.is_empty() {
                continue;
            }
            readable_xp3_count += 1;
            for name in names {
                let low = name.to_ascii_lowercase();
                if low.ends_with(".scn") {
                    has_xp3_scn = true;
                    break;
                } else if low.ends_with(".ks") {
                    has_xp3_ks = true;
                }
            }
            if has_xp3_scn {
                break;
            }
        }

        if has_xp3_scn {
            let warnings = find_kirikiri_warnings(ctx, false);
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.95,
                reason: "Found Kirikiri + Emote/PSB (.scn) indicators".to_string(),
                warnings,
            });
        }

        if readable_xp3_count > 0 && has_xp3_ks && !has_xp3_scn {
            return None;
        }

        if has_emote_dll && readable_xp3_count == 0 {
            let warnings = find_kirikiri_warnings(ctx, true);
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.92,
                reason: "Found Kirikiri + Emote/motionplayer DLL (encrypted XP3)".to_string(),
                warnings,
            });
        }

        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let json_exists = !collect_sorted_files(script_dir, |p| {
            let low = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            low.ends_with(".scn.json") || low.ends_with(".psb.json")
        })
        .is_empty();
        if json_exists {
            return true;
        }
        let scns = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("scn"))
        });
        for scn in scns.iter().take(10) {
            if let Ok(mut fh) = std::fs::File::open(scn) {
                let mut hdr = [0u8; 4];
                if fh.read_exact(&mut hdr).is_ok() && (&hdr == b"PSB\0" || &hdr == b"mdf\0") {
                    return true;
                }
            }
        }
        false
    }

    fn check_tools(&self) -> Vec<ToolStatus> {
        let path = find_tool("PsbDecompile");
        vec![ToolStatus {
            name: "PsbDecompile".to_string(),
            available: path.is_some(),
            path,
            note: "Only needed for internally-encrypted PSB files (standard PSB\\0/mdf\\0 is parsed natively)."
                .to_string(),
        }]
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let scn_jsons = collect_sorted_files(&ctx.root, |p| {
            let low = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            low.ends_with(".scn.json") || low.ends_with(".psb.json")
        });
        if !scn_jsons.is_empty() {
            for src in scn_jsons {
                let rel = src.strip_prefix(&ctx.root).unwrap_or(&src);
                let dst = work_dir.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&src, &dst)?;
            }
            return Ok(work_dir.to_path_buf());
        }

        let xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"));
        let mut extracted_count = 0usize;
        let mut encrypted_count = 0usize;
        let mut seen_by_basename: HashMap<String, PathBuf> = HashMap::new();

        for xp3 in xp3s {
            let (ext, enc) = extract_xp3_scripts(
                &xp3,
                work_dir,
                &[".scn", ".scn.json", ".psb.json"],
                &mut seen_by_basename,
            )?;
            extracted_count += ext;
            encrypted_count += enc;
        }

        for scn in ctx.find_by_ext(".scn") {
            let base_key = scn
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            let rel = scn.strip_prefix(&ctx.root).unwrap_or(&scn);
            let dst = work_dir.join(rel);
            if let Some(prev) = seen_by_basename.get(&base_key) {
                if prev != &dst && prev.exists() {
                    let _ = std::fs::remove_file(prev);
                }
            }
            seen_by_basename.insert(base_key, dst.clone());
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&scn, &dst)?;
            extracted_count += 1;
        }

        if extracted_count == 0 {
            if encrypted_count > 0 {
                return Err(VnccError::Extraction(
                    "Found encrypted .scn entries inside XP3 archive. Dump scripts with KrkrExtract or GARbro and run with --from-extracted."
                        .to_string(),
                ));
            }
            return Err(VnccError::Extraction(format!(
                "No .scn / .scn.json scripts found in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let json_files = collect_sorted_files(script_dir, |p| {
            let low = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            (low.ends_with(".scn.json") || low.ends_with(".psb.json")) && !low.ends_with(".resx.json")
        });

        let mut json_stems: HashSet<PathBuf> = HashSet::new();
        for p in &json_files {
            let fname = p.file_name().unwrap_or_default().to_string_lossy();
            let low = fname.to_ascii_lowercase();
            let target = if low.ends_with(".scn.json") {
                p.with_file_name(&fname[..fname.len() - 5])
            } else {
                p.with_file_name(format!("{}.scn", &fname[..fname.len() - 9]))
            };
            json_stems.insert(crate::utils::scan::normalize_path(&target));
        }

        let scn_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("scn"))
                && !json_stems.contains(&crate::utils::scan::normalize_path(p))
        });

        if json_files.is_empty() && scn_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!(
                    "No .scn.json / .psb.json / .scn files found in {}",
                    script_dir.display()
                )],
                ..Default::default()
            });
        }

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let mut parsed_any = false;

        for jf in &json_files {
            let rel = rel_posix(script_dir, jf);
            let extra = is_extra_script(&rel);
            let raw = match std::fs::read_to_string(jf) {
                Ok(s) => s,
                Err(e) => {
                    warnings.push(format!("Failed reading {rel}: {e}"));
                    continue;
                }
            };
            match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(val @ serde_json::Value::Object(_)) => {
                    parsed_any = true;
                    let psb = PsbVal::from_json(val);
                    parse_psb_dict(&psb, &rel, extra, &mut units, &mut skipped);
                }
                Ok(_) => {}
                Err(e) => warnings.push(format!("Failed reading {rel}: {e}")),
            }
        }

        if !scn_files.is_empty() {
            let jobs: Vec<(PathBuf, String, bool)> = scn_files
                .iter()
                .map(|p| {
                    let rel = rel_posix(script_dir, p);
                    let extra = is_extra_script(&rel);
                    (p.clone(), rel, extra)
                })
                .collect();

            let total_weight: u64 = scn_files
                .iter()
                .map(|p| p.metadata().map_or(0, |m| m.len()))
                .sum();

            let parse_one = |(scn, rel, extra): &(PathBuf, String, bool)| -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
                let bytes = std::fs::read(scn).map_err(|e| e.to_string())?;
                let data = parse_psb_bytes(&bytes, true).map_err(|e| e.to_string())?;
                let mut u = Vec::new();
                let mut s = Vec::new();
                parse_psb_dict(&data, rel, *extra, &mut u, &mut s);
                Ok((u, s))
            };

            let batch_res: Vec<_> = if jobs.len() >= 8 && total_weight >= 512 * 1024 {
                jobs.par_iter().map(parse_one).collect()
            } else {
                jobs.iter().map(parse_one).collect()
            };

            for ((scn, rel, extra), res) in jobs.into_iter().zip(batch_res) {
                match res {
                    Ok((u, s)) => {
                        parsed_any = true;
                        units.extend(u);
                        skipped.extend(s);
                    }
                    Err(err) => {
                        if let Some(psb_tool) = find_tool("PsbDecompile") {
                            let cmd = vec![psb_tool, scn.to_string_lossy().into_owned()];
                            if let Ok(out) = run_tool(&cmd, scn.parent(), Duration::from_secs(120)) {
                                let fname = scn.file_name().unwrap_or_default().to_string_lossy();
                                let out_json = scn.with_file_name(format!("{fname}.json"));
                                if out.success() && out_json.is_file() {
                                    if let Ok(raw) = std::fs::read_to_string(&out_json) {
                                        if let Ok(val @ serde_json::Value::Object(_)) = serde_json::from_str(&raw) {
                                            parsed_any = true;
                                            let psb = PsbVal::from_json(val);
                                            parse_psb_dict(&psb, &rel, extra, &mut units, &mut skipped);
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                        warnings.push(format!("{rel}: {err}"));
                    }
                }
            }
        }

        if !parsed_any && !warnings.is_empty() {
            return Err(VnccError::Extraction(warnings[0].clone()));
        }

        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let scn_jsons = collect_sorted_files(&ctx.root, |p| {
            let low = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
            (low.ends_with(".scn.json") || low.ends_with(".psb.json")) && !low.ends_with(".resx.json")
        });
        if !scn_jsons.is_empty() {
            let mut units = Vec::new();
            let mut skipped = Vec::new();
            let mut warnings = Vec::new();
            let mut parsed_any = false;
            for jf in &scn_jsons {
                let rel = rel_posix(&ctx.root, jf);
                let extra = is_extra_script(&rel);
                match std::fs::read_to_string(jf)
                    .map_err(|e| e.to_string())
                    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| e.to_string()))
                {
                    Ok(val @ serde_json::Value::Object(_)) => {
                        parsed_any = true;
                        let psb = PsbVal::from_json(val);
                        parse_psb_dict(&psb, &rel, extra, &mut units, &mut skipped);
                    }
                    Ok(_) => {}
                    Err(e) => warnings.push(format!("Failed reading {rel}: {e}")),
                }
            }
            if !parsed_any && !warnings.is_empty() {
                return Some(Err(VnccError::Extraction(warnings[0].clone())));
            }
            return Some(Ok(ParseResult {
                units,
                skipped,
                warnings,
            }));
        }

        let xp3s = sort_xp3_archives(ctx.find_by_ext(".xp3"));
        let mut extracted_count = 0usize;
        let mut encrypted_count = 0usize;
        let mut by_basename: HashMap<String, (String, Vec<u8>)> = HashMap::new();

        for xp3 in xp3s {
            let Ok((items, enc)) = crate::engines::kirikiri_common::extract_xp3_entries_in_memory(
                &xp3,
                &[".scn", ".scn.json", ".psb.json"],
            ) else {
                return None;
            };
            encrypted_count += enc;
            for (rel, payload) in items {
                let base_key = Path::new(&rel)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase();
                by_basename.insert(base_key, (rel, payload));
                extracted_count += 1;
            }
        }

        for scn in ctx.find_by_ext(".scn") {
            let Ok(payload) = std::fs::read(&scn) else {
                return None;
            };
            let base_key = scn
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            let rel = rel_posix(&ctx.root, &scn);
            by_basename.insert(base_key, (rel, payload));
            extracted_count += 1;
        }

        if extracted_count == 0 {
            let _ = encrypted_count;
            return None;
        }

        let mut all_entries: Vec<(String, Vec<u8>)> = by_basename.into_values().collect();
        all_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut json_entries = Vec::new();
        let mut scn_entries = Vec::new();
        let mut json_stems: HashSet<String> = HashSet::new();
        for (rel, bytes) in all_entries {
            let low = Path::new(&rel)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            if (low.ends_with(".scn.json") || low.ends_with(".psb.json")) && !low.ends_with(".resx.json") {
                let stem_key = if low.ends_with(".scn.json") {
                    rel[..rel.len() - 5].to_ascii_lowercase()
                } else {
                    format!("{}.scn", &rel[..rel.len() - 9].to_ascii_lowercase())
                };
                json_stems.insert(stem_key);
                json_entries.push((rel, bytes));
            } else if low.ends_with(".scn") {
                scn_entries.push((rel, bytes));
            }
        }
        scn_entries.retain(|(rel, _)| !json_stems.contains(&rel.to_ascii_lowercase()));

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        let mut parsed_any = false;

        for (rel, bytes) in json_entries {
            let extra = is_extra_script(&rel);
            let raw = String::from_utf8_lossy(&bytes);
            match serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{FEFF}')) {
                Ok(val @ serde_json::Value::Object(_)) => {
                    parsed_any = true;
                    let psb = PsbVal::from_json(val);
                    parse_psb_dict(&psb, &rel, extra, &mut units, &mut skipped);
                }
                Ok(_) => {}
                Err(e) => warnings.push(format!("Failed reading {rel}: {e}")),
            }
        }

        if !scn_entries.is_empty() {
            let total_weight: usize = scn_entries.iter().map(|(_, b)| b.len()).sum();
            let parse_one = |(rel, bytes): &(String, Vec<u8>)| -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
                let extra = is_extra_script(rel);
                let data = parse_psb_bytes(bytes, true).map_err(|e| e.to_string())?;
                let mut u = Vec::new();
                let mut s = Vec::new();
                parse_psb_dict(&data, rel, extra, &mut u, &mut s);
                Ok((u, s))
            };
            let batch_res: Vec<_> = if scn_entries.len() >= 8 && total_weight >= 512 * 1024 {
                scn_entries.par_iter().map(parse_one).collect()
            } else {
                scn_entries.iter().map(parse_one).collect()
            };

            let has_psb_tool = find_tool("PsbDecompile").is_some();
            for ((rel, _), res) in scn_entries.into_iter().zip(batch_res) {
                match res {
                    Ok((u, s)) => {
                        parsed_any = true;
                        units.extend(u);
                        skipped.extend(s);
                    }
                    Err(err) => {
                        if has_psb_tool {
                            return None;
                        }
                        warnings.push(format!("{rel}: {err}"));
                    }
                }
            }
        }

        if !parsed_any && !warnings.is_empty() {
            return None;
        }

        Some(Ok(ParseResult {
            units,
            skipped,
            warnings,
        }))
    }
}

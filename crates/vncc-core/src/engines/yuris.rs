use flate2::read::ZlibDecoder;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, decode_cp932};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const KNOWN_YURIS_KEYS: [[u8; 4]; 4] = [
    [0x00, 0x00, 0x00, 0x00],
    [0xD3, 0x6F, 0xAC, 0x96],
    [0x96, 0xAC, 0x6F, 0xD3],
    [0x12, 0x34, 0x09, 0x16],
];

static SPEAKER_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^【([^】\r\n]+)】(.*)$").unwrap());
static TAG_STRIP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>\r\n]+>").unwrap());
static YST_NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)yst(\d+)\.ybn$").unwrap());

fn xor4(data: &[u8], key: [u8; 4]) -> Vec<u8> {
    if key == [0, 0, 0, 0] || data.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i & 3])
        .collect()
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn unpack_ypf(ypf_path: &Path, dest_dir: &Path) -> Result<usize> {
    let ypf_name = ypf_path.file_name().unwrap_or_default().to_string_lossy();
    let data = std::fs::read(ypf_path)?;
    if data.len() < 32 || &data[..4] != b"YPF\0" {
        return Err(VnccError::Extraction(format!(
            "Invalid YPF header in {ypf_name}"
        )));
    }

    let version = read_u32_le(&data, 4);
    let file_count = read_u32_le(&data, 8) as usize;
    let index_size = read_u32_le(&data, 12) as usize;

    if file_count == 0 || file_count > 100_000 || 32 + index_size > data.len() {
        return Err(VnccError::Extraction(format!(
            "Unsupported or custom-obfuscated YPF archive ({ypf_name}, v{version}); unpack with GARbro and pass --from-extracted."
        )));
    }

    for invert_name in [false, true] {
        let mut pos = 32usize;
        let mut entries = Vec::with_capacity(file_count);
        let mut valid = true;

        for _ in 0..file_count {
            if pos + 5 > 32 + index_size {
                valid = false;
                break;
            }
            let raw_len = data[pos + 4];
            let name_len = if invert_name { !raw_len } else { raw_len } as usize;
            pos += 5;
            if name_len == 0 || pos + name_len + 18 > 32 + index_size {
                valid = false;
                break;
            }
            let raw_name: Vec<u8> = if invert_name {
                data[pos..pos + name_len].iter().map(|&b| !b).collect()
            } else {
                data[pos..pos + name_len].to_vec()
            };
            let name = decode_bytes(&raw_name)
                .replace('\\', "/")
                .trim_start_matches('/')
                .to_string();
            pos += name_len;

            let comp_flag = data[pos + 1];
            let comp_size = read_u32_le(&data, pos + 6) as usize;
            let offset = read_u32_le(&data, pos + 10) as usize;
            pos += 14;
            if version >= 200 && pos + 4 <= 32 + index_size {
                pos += 4;
            }
            if offset + comp_size > data.len() {
                valid = false;
                break;
            }
            entries.push((name, comp_flag, comp_size, offset));
        }

        if !valid || entries.len() != file_count {
            continue;
        }

        let mut extracted = 0usize;
        for (name, comp_flag, comp_size, offset) in entries {
            if !name.to_ascii_lowercase().ends_with(".ybn") {
                continue;
            }
            let slice = &data[offset..offset + comp_size];
            let payload = if comp_flag != 0 {
                let mut dec = ZlibDecoder::new(slice);
                let mut buf = Vec::new();
                dec.read_to_end(&mut buf).map_err(|e| {
                    VnccError::Extraction(format!("Failed decompressing {name} in {ypf_name}: {e}"))
                })?;
                buf
            } else {
                slice.to_vec()
            };

            let safe_parts: Vec<&str> = name
                .split('/')
                .filter(|p| !p.is_empty() && *p != "." && *p != "..")
                .collect();
            if safe_parts.is_empty() {
                continue;
            }
            let mut out_path = dest_dir.to_path_buf();
            for p in safe_parts {
                out_path.push(p);
            }
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_path, &payload)?;
            extracted += 1;
        }
        return Ok(extracted);
    }

    Err(VnccError::Extraction(format!(
        "Custom-obfuscated YPF entry table in {ypf_name}; unpack scripts with GARbro and pass --from-extracted."
    )))
}

fn push_unique_key(cands: &mut Vec<[u8; 4]>, key: [u8; 4]) {
    if !cands.contains(&key) {
        cands.push(key);
    }
}

fn infer_ystb_key(cmd_sec: &[u8], arg_sec: &[u8], line_sec: &[u8], res_sec: &[u8]) -> [u8; 4] {
    let mut candidates = KNOWN_YURIS_KEYS.to_vec();

    for sec in [arg_sec, cmd_sec, line_sec] {
        if sec.len() >= 16 {
            let mut counts: HashMap<[u8; 4], (usize, usize)> = HashMap::new();
            for (idx, chunk) in sec.chunks_exact(4).enumerate() {
                let dw = [chunk[0], chunk[1], chunk[2], chunk[3]];
                counts
                    .entry(dw)
                    .and_modify(|(c, _)| *c += 1)
                    .or_insert((1, idx));
            }
            let mut ranked: Vec<_> = counts.into_iter().collect();
            ranked.sort_by(|(_, (c1, i1)), (_, (c2, i2))| c2.cmp(c1).then_with(|| i1.cmp(i2)));
            for (dw, (cnt, _)) in ranked.into_iter().take(5) {
                if cnt >= 2 {
                    push_unique_key(&mut candidates, dw);
                }
            }
        }
    }

    if arg_sec.len() >= 16 {
        let mut mode_key = [0u8; 4];
        for lane in 0..4 {
            let mut bcounts = [0usize; 256];
            let mut first_seen = [usize::MAX; 256];
            let mut pos = lane;
            while pos < arg_sec.len() {
                let b = arg_sec[pos] as usize;
                bcounts[b] += 1;
                if first_seen[b] == usize::MAX {
                    first_seen[b] = pos;
                }
                pos += 4;
            }
            let best_b = (0..256)
                .max_by(|&a, &b| bcounts[a].cmp(&bcounts[b]).then_with(|| first_seen[b].cmp(&first_seen[a])))
                .unwrap_or(0);
            mode_key[lane] = best_b as u8;
        }
        push_unique_key(&mut candidates, mode_key);
    }

    let res_sample = &res_sec[..res_sec.len().min(1024)];
    let line_sample_len = (line_sec.len() - (line_sec.len() % 4)).min(256);
    let arg_sample_len = (arg_sec.len() - (arg_sec.len() % 12)).min(50 * 12);

    let mut best_key = [0u8; 4];
    let mut best_score: i64 = -10_000_000;

    for key in candidates {
        let mut score: i64 = 0;

        if line_sample_len >= 8 {
            let ldec = xor4(&line_sec[..line_sample_len], key);
            let vals: Vec<u32> = ldec
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            if vals.iter().all(|&v| v < 500_000) {
                let mono = vals
                    .windows(2)
                    .filter(|w| w[1] >= w[0] && (w[1] - w[0]) <= 500)
                    .count();
                if mono * 5 >= (vals.len() - 1) * 4 {
                    score += 10_000 + (mono as i64) * 50;
                }
            }
        }

        if arg_sample_len >= 12 {
            let adec = xor4(&arg_sec[..arg_sample_len], key);
            let mut valid_args = 0i64;
            for chunk in adec.chunks_exact(12) {
                let atype = read_u16_le(chunk, 2);
                let rlen = read_u32_le(chunk, 4) as usize;
                let roff = read_u32_le(chunk, 8) as usize;
                if atype <= 16 && rlen <= res_sec.len() && roff + rlen <= res_sec.len() {
                    valid_args += 1;
                }
            }
            score += valid_args * 40;
        }

        let dec = xor4(res_sample, key);
        let nul_count = dec.iter().filter(|&&b| b == 0).count() as i64;
        let txt = decode_cp932(&dec);
        let mut bad_chars = 0i64;
        let mut halfwidth_kana = 0i64;
        let mut jp_chars = 0i64;
        let mut ascii_print = 0i64;
        for ch in txt.chars() {
            let cp = ch as u32;
            if ch == '\u{FFFD}' {
                bad_chars += 1;
            }
            if (0xFF61..=0xFF9F).contains(&cp) {
                halfwidth_kana += 1;
            }
            if (0x3040..=0x9FFF).contains(&cp) {
                jp_chars += 1;
            }
            if (0x20..0x7F).contains(&cp) {
                ascii_print += 1;
            }
        }
        score += jp_chars * 4 + ascii_print + nul_count * 2 - bad_chars * 80 - halfwidth_kana * 40;

        if score > best_score {
            best_score = score;
            best_key = key;
        }
    }

    best_key
}

fn load_ystl_map(script_dir: &Path) -> HashMap<u32, String> {
    let candidates = collect_sorted_files(script_dir, |p| {
        p.file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("yst_list.ybn"))
    });
    for p in candidates {
        let Ok(data) = std::fs::read(&p) else {
            continue;
        };
        if data.len() < 12 || &data[..4] != b"YSTL" {
            continue;
        }
        let cnt = read_u32_le(&data, 8) as usize;
        let mut pos = 12usize;
        let mut mapping = HashMap::new();
        for _ in 0..cnt {
            if pos + 8 > data.len() {
                break;
            }
            let sid = read_u32_le(&data, pos);
            let plen = read_u32_le(&data, pos + 4) as usize;
            pos += 8;
            if pos + plen + 20 > data.len() {
                break;
            }
            let vpath = decode_cp932(&data[pos..pos + plen]).replace('\\', "/");
            pos += plen + 20;
            mapping.insert(sid, vpath);
        }
        if !mapping.is_empty() {
            return mapping;
        }
    }
    HashMap::new()
}

fn is_yuris_extra_path(vpath: &str) -> bool {
    let norm = vpath.replace('\\', "/");
    let trimmed = norm.trim_matches('/');
    let low = format!("/{}", trimmed.to_ascii_lowercase());
    if low.contains("/eris/") || low.contains("/userdefine/") || low.contains("/userdesign/") {
        return true;
    }
    let name = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if name.starts_with('_') {
        return true;
    }
    is_extra_script(trimmed)
}

fn emit_yuris_text(
    raw_text: &str,
    source_label: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    let cleaned = TAG_STRIP_RE.replace_all(raw_text, "").trim().to_string();
    if cleaned.is_empty() || !has_japanese(&cleaned) {
        return;
    }
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        let inner = cleaned[1..cleaned.len() - 1].trim().to_string();
        if !inner.is_empty() {
            skipped.push(SkippedUnit {
                source_file: source_label.to_string(),
                text: inner,
                reason: "yuris_quoted_arg".to_string(),
            });
        }
        return;
    }

    if let Some(caps) = SPEAKER_LINE_RE.captures(&cleaned) {
        let spk = caps[1].trim().to_string();
        let rest = caps[2].trim().to_string();
        if !spk.is_empty() {
            units.push(
                ScriptUnit::ja(source_label, UnitKind::Speaker, spk.clone())
                    .with_speaker(Some(spk.clone()))
                    .with_extra(extra),
            );
        }
        if !rest.is_empty() && has_japanese(&rest) {
            units.push(
                ScriptUnit::ja(source_label, UnitKind::Dialogue, rest)
                    .with_speaker(if spk.is_empty() { None } else { Some(spk) })
                    .with_extra(extra),
            );
        }
        return;
    }

    let kind = if cleaned.starts_with('「') || cleaned.starts_with('『') {
        UnitKind::Dialogue
    } else {
        UnitKind::Narration
    };
    units.push(ScriptUnit::ja(source_label, kind, cleaned).with_extra(extra));
}

fn parse_ystb_bytes(
    data: &[u8],
    rel: &str,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    ystl_map: &HashMap<u32, String>,
) {
    if data.len() < 32 || &data[..4] != b"YSTB" {
        return;
    }

    let mut source_label = rel.to_string();
    let mut extra = is_extra_script(rel);
    if !ystl_map.is_empty() {
        let fname = Path::new(rel)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        if let Some(caps) = YST_NUM_RE.captures(&fname) {
            if let Ok(id) = caps[1].parse::<u32>() {
                if let Some(vpath) = ystl_map.get(&id) {
                    source_label = vpath.clone();
                    extra = is_yuris_extra_path(vpath);
                }
            }
        }
    }

    let cmd_cnt = read_u32_le(data, 8) as usize;
    let cmd_size = read_u32_le(data, 12) as usize;
    let arg_size = read_u32_le(data, 16) as usize;
    let res_size = read_u32_le(data, 20) as usize;
    let line_size = read_u32_le(data, 24) as usize;

    let off_cmd = 32usize;
    let off_arg = off_cmd + cmd_size;
    let off_res = off_arg + arg_size;
    let off_line = off_res + res_size;
    if off_line + line_size > data.len() {
        return;
    }

    let cmd_sec = &data[off_cmd..off_arg];
    let arg_sec = &data[off_arg..off_res];
    let res_sec = &data[off_res..off_line];
    let line_sec = &data[off_line..off_line + line_size];

    let key = infer_ystb_key(cmd_sec, arg_sec, line_sec, res_sec);
    let res_dec = xor4(res_sec, key);

    if cmd_cnt > 0 && cmd_size >= cmd_cnt * 4 && arg_size >= 12 {
        let cmd_dec = xor4(cmd_sec, key);
        let arg_dec = xor4(arg_sec, key);
        let arg_structs: Vec<(u16, usize, usize)> = arg_dec
            .chunks_exact(12)
            .map(|c| {
                (
                    read_u16_le(c, 2),
                    read_u32_le(c, 4) as usize,
                    read_u32_le(c, 8) as usize,
                )
            })
            .collect();
        let has_arg_table = arg_structs
            .iter()
            .any(|&(atype, rlen, roff)| atype <= 16 && rlen >= 2 && roff + rlen <= res_dec.len());

        if has_arg_table {
            let mut arg_idx = 0usize;
            for cmd_chunk in cmd_dec[..cmd_cnt * 4].chunks_exact(4) {
                let argc = cmd_chunk[1] as usize;
                for _ in 0..argc {
                    if arg_idx >= arg_structs.len() {
                        break;
                    }
                    let (atype, rlen, roff) = arg_structs[arg_idx];
                    arg_idx += 1;
                    if atype != 0 || !(2..=8192).contains(&rlen) || roff + rlen > res_dec.len() {
                        continue;
                    }
                    let chunk = &res_dec[roff..roff + rlen];
                    if chunk.iter().any(|&b| b < 0x20 && !matches!(b, 9 | 10 | 13)) {
                        continue;
                    }
                    if chunk.starts_with(b"H\x03\0") || chunk.starts_with(b"V\x03\0") {
                        continue;
                    }
                    if chunk.starts_with(b"M") && chunk.len() >= 4 {
                        let mlen = read_u16_le(chunk, 1) as usize;
                        if mlen <= chunk.len() - 3 {
                            continue;
                        }
                    }
                    let s = decode_cp932(chunk).trim().to_string();
                    if !s.is_empty() {
                        emit_yuris_text(&s, &source_label, extra, units, skipped);
                    }
                }
            }
            return;
        }
    }

    for mut chunk in res_dec.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        if chunk.len() >= 4 && chunk[0] == b'M' {
            let slen = read_u16_le(chunk, 1) as usize;
            if 3 + slen <= chunk.len() {
                chunk = &chunk[3..3 + slen];
            }
        }
        let s = decode_cp932(chunk).trim().to_string();
        if !s.is_empty() {
            emit_yuris_text(&s, &source_label, extra, units, skipped);
        }
    }
}

pub struct YurisPlugin;

impl EnginePlugin for YurisPlugin {
    fn engine_id(&self) -> &'static str {
        "yuris"
    }

    fn display_name(&self) -> &'static str {
        "YU-RIS"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let ypfs = ctx.find_by_ext(".ypf");
        for ypf in &ypfs {
            if ctx.peek_magic(ypf, 4).as_slice() == b"YPF\0" {
                let name = ypf.file_name().unwrap_or_default().to_string_lossy();
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.95,
                    reason: format!("Found YU-RIS archive ({name}, YPF\\0)"),
                    warnings: Vec::new(),
                });
            }
        }
        if let Some(first) = ypfs.first() {
            let name = first.file_name().unwrap_or_default().to_string_lossy();
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.88,
                reason: format!("Found .ypf archive ({name})"),
                warnings: Vec::new(),
            });
        }
        if !ctx.find_pe_markers(&[b"YU-RIS", b"YURIS"]).is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.85,
                reason: "Found YU-RIS marker in executable".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        let ybns = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ybn"))
        });
        for p in ybns.iter().take(15) {
            if let Ok(mut fh) = std::fs::File::open(p) {
                let mut hdr = [0u8; 4];
                if fh.read_exact(&mut hdr).is_ok() && &hdr == b"YSTB" {
                    return true;
                }
            }
        }
        false
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut ypfs = ctx.find_by_ext(".ypf");
        ypfs.sort_by_key(|p| {
            let low = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            (usize::from(!low.contains("bin")), low)
        });

        let mut extracted_total = 0usize;
        let mut last_err: Option<VnccError> = None;
        for ypf in ypfs {
            match unpack_ypf(&ypf, work_dir) {
                Ok(n) => extracted_total += n,
                Err(e) => last_err = Some(e),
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
                "No .ybn scripts extracted from {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let ybns = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ybn"))
        });
        if ybns.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .ybn files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let ystl_map = load_ystl_map(script_dir);
        let jobs: Vec<(PathBuf, String)> = ybns
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let parse_one = |(ybn, rel): &(PathBuf, String)| -> Result<(Vec<ScriptUnit>, Vec<SkippedUnit>)> {
            let bytes = std::fs::read(ybn)?;
            let mut u = Vec::new();
            let mut s = Vec::new();
            parse_ystb_bytes(&bytes, rel, &mut u, &mut s, &ystl_map);
            Ok((u, s))
        };

        let results: Vec<Result<_>> = if jobs.len() >= 4 {
            jobs.par_iter().map(parse_one).collect()
        } else {
            jobs.iter().map(parse_one).collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for res in results {
            let (u, s) = res?;
            units.extend(u);
            skipped.extend(s);
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        })
    }
}

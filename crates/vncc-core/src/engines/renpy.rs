use flate2::read::ZlibDecoder;
use rayon::prelude::*;
use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, ToolStatus, UnitKind};
use crate::utils::encoding::read_text_file;
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;
use crate::utils::subprocess::{find_tool, run_tool};

static DEFINE_CHAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:define\s+)?([A-Za-z_]\w*)\s*=\s*Character\s*\(\s*(?:_\(\s*)?(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')"#)
        .unwrap()
});
static SPEAKER_DIALOGUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([A-Za-z_][A-Za-z0-9_]*|"((?:[^"\\]|\\.)*)")\s+"((?:[^"\\]|\\.)*)"(?:\s+.*)?$"#)
        .unwrap()
});
static NARRATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^"((?:[^"\\]|\\.)*)"(?:\s+.*)?$"#).unwrap());
static MENU_CHOICE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^"((?:[^"\\]|\\.)*)"\s*(?:if\b[^:]*)?:$"#).unwrap());
static RENPY_RUBY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\{rb\}(.*?)\{/rb\}\{rt\}.*?\{/rt\}").unwrap());
static RENPY_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{[^{}\r\n]+\}").unwrap());
static RENPY_INTERP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[^\[\]\r\n]+\]").unwrap());

#[derive(Debug, Clone)]
enum PickleVal {
    None,
    Bool,
    Int(i64),
    Bytes(Vec<u8>),
    Str(String),
    List(Vec<PickleVal>),
    Dict(Vec<(PickleVal, PickleVal)>),
    Mark,
}

/// Safe pure-Rust Python Pickle v2-v5 data-only decoder (rejects all class/function globals).
fn decode_rpa_pickle_index(blob: &[u8]) -> std::result::Result<PickleVal, String> {
    let mut stack: Vec<PickleVal> = Vec::new();
    let mut memo: HashMap<usize, PickleVal> = HashMap::new();
    let mut pos = 0usize;

    let pop_to_mark = |st: &mut Vec<PickleVal>| -> std::result::Result<Vec<PickleVal>, String> {
        let mut items = Vec::new();
        while let Some(v) = st.pop() {
            if matches!(v, PickleVal::Mark) {
                items.reverse();
                return Ok(items);
            }
            items.push(v);
        }
        Err("Pickle MARK not found on stack".to_string())
    };

    while pos < blob.len() {
        let op = blob[pos];
        pos += 1;
        match op {
            0x80 => {
                // PROTO
                if pos >= blob.len() {
                    return Err("Truncated PROTO".to_string());
                }
                pos += 1;
            }
            0x95 => {
                // FRAME
                if pos + 8 > blob.len() {
                    return Err("Truncated FRAME".to_string());
                }
                pos += 8;
            }
            b'(' => stack.push(PickleVal::Mark),
            b'.' => {
                // STOP
                return stack
                    .pop()
                    .ok_or_else(|| "Empty stack at STOP".to_string());
            }
            b'0' => {
                // POP
                stack.pop();
            }
            b'1' => {
                // POP_MARK
                let _ = pop_to_mark(&mut stack)?;
            }
            b'2' => {
                // DUP
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
            }
            b'N' => stack.push(PickleVal::None),
            0x88 | 0x89 => stack.push(PickleVal::Bool),
            b'K' => {
                // BININT1
                if pos >= blob.len() {
                    return Err("Truncated BININT1".to_string());
                }
                stack.push(PickleVal::Int(blob[pos] as i64));
                pos += 1;
            }
            b'M' => {
                // BININT2
                if pos + 2 > blob.len() {
                    return Err("Truncated BININT2".to_string());
                }
                let v = u16::from_le_bytes([blob[pos], blob[pos + 1]]) as i64;
                stack.push(PickleVal::Int(v));
                pos += 2;
            }
            b'J' => {
                // BININT
                if pos + 4 > blob.len() {
                    return Err("Truncated BININT".to_string());
                }
                let v = i32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as i64;
                stack.push(PickleVal::Int(v));
                pos += 4;
            }
            0x8A => {
                // LONG1
                if pos >= blob.len() {
                    return Err("Truncated LONG1".to_string());
                }
                let n = blob[pos] as usize;
                pos += 1;
                if pos + n > blob.len() {
                    return Err("Truncated LONG1 payload".to_string());
                }
                let val = read_pickle_sint(&blob[pos..pos + n]);
                pos += n;
                stack.push(PickleVal::Int(val));
            }
            0x8B => {
                // LONG4
                if pos + 4 > blob.len() {
                    return Err("Truncated LONG4".to_string());
                }
                let n = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                if pos + n > blob.len() {
                    return Err("Truncated LONG4 payload".to_string());
                }
                let val = read_pickle_sint(&blob[pos..pos + n]);
                pos += n;
                stack.push(PickleVal::Int(val));
            }
            0x8C => {
                // SHORT_BINUNICODE
                if pos >= blob.len() {
                    return Err("Truncated SHORT_BINUNICODE".to_string());
                }
                let n = blob[pos] as usize;
                pos += 1;
                if pos + n > blob.len() {
                    return Err("Truncated SHORT_BINUNICODE payload".to_string());
                }
                let s = String::from_utf8_lossy(&blob[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'X' => {
                // BINUNICODE
                if pos + 4 > blob.len() {
                    return Err("Truncated BINUNICODE".to_string());
                }
                let n = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                if pos + n > blob.len() {
                    return Err("Truncated BINUNICODE payload".to_string());
                }
                let s = String::from_utf8_lossy(&blob[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            0x8D => {
                // BINUNICODE8
                if pos + 8 > blob.len() {
                    return Err("Truncated BINUNICODE8".to_string());
                }
                let n = u64::from_le_bytes(blob[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + n > blob.len() {
                    return Err("Truncated BINUNICODE8 payload".to_string());
                }
                let s = String::from_utf8_lossy(&blob[pos..pos + n]).into_owned();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'U' => {
                // SHORT_BINSTRING
                if pos >= blob.len() {
                    return Err("Truncated SHORT_BINSTRING".to_string());
                }
                let n = blob[pos] as usize;
                pos += 1;
                if pos + n > blob.len() {
                    return Err("Truncated SHORT_BINSTRING payload".to_string());
                }
                let s: String = blob[pos..pos + n].iter().map(|&b| b as char).collect();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'T' => {
                // BINSTRING
                if pos + 4 > blob.len() {
                    return Err("Truncated BINSTRING".to_string());
                }
                let n = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                if pos + n > blob.len() {
                    return Err("Truncated BINSTRING payload".to_string());
                }
                let s: String = blob[pos..pos + n].iter().map(|&b| b as char).collect();
                pos += n;
                stack.push(PickleVal::Str(s));
            }
            b'C' => {
                // SHORT_BINBYTES
                if pos >= blob.len() {
                    return Err("Truncated SHORT_BINBYTES".to_string());
                }
                let n = blob[pos] as usize;
                pos += 1;
                if pos + n > blob.len() {
                    return Err("Truncated SHORT_BINBYTES payload".to_string());
                }
                stack.push(PickleVal::Bytes(blob[pos..pos + n].to_vec()));
                pos += n;
            }
            b'B' => {
                // BINBYTES
                if pos + 4 > blob.len() {
                    return Err("Truncated BINBYTES".to_string());
                }
                let n = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                if pos + n > blob.len() {
                    return Err("Truncated BINBYTES payload".to_string());
                }
                stack.push(PickleVal::Bytes(blob[pos..pos + n].to_vec()));
                pos += n;
            }
            0x8E => {
                // BINBYTES8
                if pos + 8 > blob.len() {
                    return Err("Truncated BINBYTES8".to_string());
                }
                let n = u64::from_le_bytes(blob[pos..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + n > blob.len() {
                    return Err("Truncated BINBYTES8 payload".to_string());
                }
                stack.push(PickleVal::Bytes(blob[pos..pos + n].to_vec()));
                pos += n;
            }
            b'}' => stack.push(PickleVal::Dict(Vec::new())),
            b']' => stack.push(PickleVal::List(Vec::new())),
            b't' => {
                let items = pop_to_mark(&mut stack)?;
                stack.push(PickleVal::List(items));
            }
            0x85 => {
                let a = stack.pop().ok_or("TUPLE1 underflow")?;
                stack.push(PickleVal::List(vec![a]));
            }
            0x86 => {
                let b = stack.pop().ok_or("TUPLE2 underflow")?;
                let a = stack.pop().ok_or("TUPLE2 underflow")?;
                stack.push(PickleVal::List(vec![a, b]));
            }
            0x87 => {
                let c = stack.pop().ok_or("TUPLE3 underflow")?;
                let b = stack.pop().ok_or("TUPLE3 underflow")?;
                let a = stack.pop().ok_or("TUPLE3 underflow")?;
                stack.push(PickleVal::List(vec![a, b, c]));
            }
            b'a' => {
                // APPEND
                let val = stack.pop().ok_or("APPEND underflow")?;
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.push(val);
                } else {
                    return Err("APPEND target not list".to_string());
                }
            }
            b'e' => {
                // APPENDS
                let items = pop_to_mark(&mut stack)?;
                if let Some(PickleVal::List(list)) = stack.last_mut() {
                    list.extend(items);
                } else {
                    return Err("APPENDS target not list".to_string());
                }
            }
            b's' => {
                // SETITEM
                let val = stack.pop().ok_or("SETITEM underflow")?;
                let key = stack.pop().ok_or("SETITEM underflow")?;
                if let Some(PickleVal::Dict(d)) = stack.last_mut() {
                    d.push((key, val));
                } else {
                    return Err("SETITEM target not dict".to_string());
                }
            }
            b'u' => {
                // SETITEMS
                let items = pop_to_mark(&mut stack)?;
                if items.len() % 2 != 0 {
                    return Err("Odd SETITEMS length".to_string());
                }
                if let Some(PickleVal::Dict(d)) = stack.last_mut() {
                    let mut it = items.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        d.push((k, v));
                    }
                } else {
                    return Err("SETITEMS target not dict".to_string());
                }
            }
            b'q' => {
                // BINPUT
                if pos >= blob.len() {
                    return Err("Truncated BINPUT".to_string());
                }
                let idx = blob[pos] as usize;
                pos += 1;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(idx, top);
                }
            }
            b'r' => {
                // LONG_BINPUT
                if pos + 4 > blob.len() {
                    return Err("Truncated LONG_BINPUT".to_string());
                }
                let idx = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                if let Some(top) = stack.last().cloned() {
                    memo.insert(idx, top);
                }
            }
            0x94 => {
                // MEMOIZE
                let idx = memo.len();
                if let Some(top) = stack.last().cloned() {
                    memo.insert(idx, top);
                }
            }
            b'h' => {
                // BINGET
                if pos >= blob.len() {
                    return Err("Truncated BINGET".to_string());
                }
                let idx = blob[pos] as usize;
                pos += 1;
                let v = memo
                    .get(&idx)
                    .cloned()
                    .ok_or_else(|| format!("Missing memo {idx}"))?;
                stack.push(v);
            }
            b'j' => {
                // LONG_BINGET
                if pos + 4 > blob.len() {
                    return Err("Truncated LONG_BINGET".to_string());
                }
                let idx = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]])
                    as usize;
                pos += 4;
                let v = memo
                    .get(&idx)
                    .cloned()
                    .ok_or_else(|| format!("Missing memo {idx}"))?;
                stack.push(v);
            }
            other => {
                return Err(format!("Forbidden or unsupported pickle opcode {other:#x}"));
            }
        }
    }
    Err("Unexpected EOF before pickle STOP".to_string())
}

fn read_pickle_sint(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut val = 0u64;
    for (i, &b) in bytes.iter().enumerate().take(8) {
        val |= (b as u64) << (i * 8);
    }
    let bits = bytes.len().min(8) * 8;
    if bits < 64 && (val & (1u64 << (bits - 1))) != 0 {
        val |= !((1u64 << bits) - 1);
    }
    val as i64
}

fn is_ignored_renpy_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.split('/')
        .filter(|p| !p.is_empty())
        .any(|p| p.eq_ignore_ascii_case("renpy") || p.eq_ignore_ascii_case("tl"))
}

fn unescape_rpy_str(text: &str) -> String {
    text.replace("\\\"", "\"")
        .replace("\\'", "'")
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\\\", "\\")
}

fn strip_renpy_markup(text: &str) -> String {
    let s = unescape_rpy_str(text);
    let s = RENPY_RUBY_RE.replace_all(&s, "$1");
    let s = RENPY_TAG_RE.replace_all(&s, "");
    let s = RENPY_INTERP_RE.replace_all(&s, "");
    s.trim().to_string()
}

fn unpack_rpa(rpa_path: &Path, dest_dir: &Path) -> Result<(usize, usize)> {
    let rpa_name = rpa_path.file_name().unwrap_or_default().to_string_lossy();
    let fh = File::open(rpa_path)?;
    let mut rdr = BufReader::new(fh);
    let mut header_line = String::new();
    rdr.read_line(&mut header_line)?;
    let parts: Vec<&str> = header_line.split_whitespace().collect();
    if parts.is_empty() {
        return Err(VnccError::Extraction(format!("Empty RPA header in {rpa_name}")));
    }

    let (index_offset, key): (u64, u64) = if parts[0] == "RPA-3.0" && parts.len() >= 3 {
        let off = u64::from_str_radix(parts[1], 16)
            .map_err(|e| VnccError::Extraction(format!("Bad RPA-3.0 offset in {rpa_name}: {e}")))?;
        let k = u64::from_str_radix(parts[2], 16)
            .map_err(|e| VnccError::Extraction(format!("Bad RPA-3.0 key in {rpa_name}: {e}")))?;
        (off, k)
    } else if parts[0] == "RPA-2.0" && parts.len() >= 2 {
        let off = u64::from_str_radix(parts[1], 16)
            .map_err(|e| VnccError::Extraction(format!("Bad RPA-2.0 offset in {rpa_name}: {e}")))?;
        (off, 0)
    } else {
        return Err(VnccError::Extraction(format!(
            "Unsupported RPA format ({}) in {rpa_name}; unpack with rpatool and pass --from-extracted.",
            parts[0]
        )));
    };

    let mut fh = rdr.into_inner();
    fh.seek(SeekFrom::Start(index_offset))?;
    let mut comp_index = Vec::new();
    fh.read_to_end(&mut comp_index)?;

    let mut dec = ZlibDecoder::new(comp_index.as_slice());
    let mut raw_index = Vec::new();
    dec.read_to_end(&mut raw_index)
        .map_err(|e| VnccError::Extraction(format!("Failed reading RPA index in {rpa_name}: {e}")))?;

    let index_val = decode_rpa_pickle_index(&raw_index)
        .map_err(|e| VnccError::Extraction(format!("Failed reading RPA index in {rpa_name}: {e}")))?;
    let PickleVal::Dict(pairs) = index_val else {
        return Err(VnccError::Extraction(format!(
            "Unexpected RPA index type in {rpa_name}"
        )));
    };

    let mut rpy_count = 0usize;
    let mut rpyc_count = 0usize;
    for (k_val, entries_val) in pairs {
        let PickleVal::Str(rel_name) = k_val else {
            continue;
        };
        let norm = rel_name.replace('\\', "/");
        let norm = norm.trim_start_matches('/');
        if is_ignored_renpy_rel(norm) {
            continue;
        }
        let low = norm.to_ascii_lowercase();
        if !low.ends_with(".rpy") && !low.ends_with(".rpyc") {
            continue;
        }
        let PickleVal::List(entries) = entries_val else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }

        let safe_parts: Vec<&str> = norm
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }

        let mut full = Vec::new();
        for entry in entries {
            let PickleVal::List(fields) = entry else {
                continue;
            };
            if fields.len() < 2 {
                continue;
            }
            let PickleVal::Int(raw_off) = fields[0] else {
                continue;
            };
            let PickleVal::Int(raw_len) = fields[1] else {
                continue;
            };
            let offset = (raw_off as u64) ^ key;
            let length = ((raw_len as u64) ^ key) as usize;
            let prefix: Vec<u8> = match fields.get(2) {
                Some(PickleVal::Bytes(b)) => b.clone(),
                Some(PickleVal::Str(s)) => s.chars().map(|c| c as u8).collect(),
                _ => Vec::new(),
            };
            fh.seek(SeekFrom::Start(offset))?;
            let read_len = length.saturating_sub(prefix.len());
            let mut body = vec![0u8; read_len];
            fh.read_exact(&mut body)?;
            full.extend_from_slice(&prefix);
            full.extend_from_slice(&body);
        }

        let mut out_path = dest_dir.to_path_buf();
        for p in safe_parts {
            out_path.push(p);
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, full)?;
        if low.ends_with(".rpy") {
            rpy_count += 1;
        } else {
            rpyc_count += 1;
        }
    }

    Ok((rpy_count, rpyc_count))
}

pub struct RenPyPlugin;

impl EnginePlugin for RenPyPlugin {
    fn engine_id(&self) -> &'static str {
        "renpy"
    }

    fn display_name(&self) -> &'static str {
        "Ren'Py"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let has_renpy_dir = ctx.top_dirs.contains("renpy");
        let rpas = ctx.find_by_ext(".rpa");
        let rpys: Vec<_> = ctx
            .find_by_ext(".rpy")
            .into_iter()
            .filter(|p| {
                !is_ignored_renpy_rel(
                    &p.strip_prefix(&ctx.root)
                        .unwrap_or(p)
                        .to_string_lossy(),
                )
            })
            .collect();
        let rpycs: Vec<_> = ctx
            .find_by_ext(".rpyc")
            .into_iter()
            .filter(|p| {
                !is_ignored_renpy_rel(
                    &p.strip_prefix(&ctx.root)
                        .unwrap_or(p)
                        .to_string_lossy(),
                )
            })
            .collect();

        if !(has_renpy_dir || !rpas.is_empty() || !rpys.is_empty() || !rpycs.is_empty()) {
            return None;
        }
        let conf = if has_renpy_dir && (!rpas.is_empty() || !rpys.is_empty() || !rpycs.is_empty()) {
            0.97
        } else {
            0.90
        };
        Some(DetectResult {
            engine_id: self.engine_id().to_string(),
            display_name: self.display_name().to_string(),
            confidence: conf,
            reason: "Found Ren'Py directory / .rpa / .rpy(c) scripts".to_string(),
            warnings: Vec::new(),
        })
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("rpy"))
                && !is_ignored_renpy_rel(&rel_posix(script_dir, p))
        })
        .is_empty()
    }

    fn check_tools(&self) -> Vec<ToolStatus> {
        let path = find_tool("unrpyc");
        vec![ToolStatus {
            name: "unrpyc".to_string(),
            available: path.is_some(),
            path,
            note: "Optional tool to decompile .rpyc files when no .rpy source scripts exist."
                .to_string(),
        }]
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut rpy_count = 0usize;
        let mut rpyc_count = 0usize;

        let mut rpas = ctx.find_by_ext(".rpa");
        rpas.sort();
        for rpa in rpas {
            let (c1, c2) = unpack_rpa(&rpa, work_dir)?;
            rpy_count += c1;
            rpyc_count += c2;
        }

        for ext in [".rpy", ".rpyc"] {
            for p in ctx.find_by_ext(ext) {
                let rel = rel_posix(&ctx.root, &p);
                if is_ignored_renpy_rel(&rel) {
                    continue;
                }
                let dst = work_dir.join(&rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(&p, &dst)?;
                if ext == ".rpy" {
                    rpy_count += 1;
                } else {
                    rpyc_count += 1;
                }
            }
        }

        if rpy_count == 0 {
            if rpyc_count > 0 {
                if let Some(unrpyc) = find_tool("unrpyc") {
                    let cmd = vec![unrpyc, work_dir.to_string_lossy().into_owned()];
                    if let Ok(res) = run_tool(&cmd, None, Duration::from_secs(300)) {
                        if res.success() && self.can_parse_extracted(work_dir) {
                            return Ok(work_dir.to_path_buf());
                        }
                    }
                }
                return Err(VnccError::Extraction(
                    "Only compiled .rpyc files were found and `unrpyc` is unavailable or failed. Decompile .rpyc to .rpy externally and pass --from-extracted."
                        .to_string(),
                ));
            }
            return Err(VnccError::Extraction(format!(
                "No .rpy or .rpyc scripts found in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let rpy_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("rpy"))
                && !is_ignored_renpy_rel(&rel_posix(script_dir, p))
        });
        if rpy_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .rpy files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let read_jobs: Vec<(PathBuf, String)> = rpy_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();

        let read_one = |(p, rel): &(PathBuf, String)| -> std::result::Result<(String, String, Vec<(String, String)>), String> {
            let content = read_text_file(p).map_err(|e| format!("Failed reading {rel}: {e}"))?;
            let mut defs = Vec::new();
            for line in content.lines() {
                if let Some(caps) = DEFINE_CHAR_RE.captures(line) {
                    let var_name = caps[1].to_string();
                    let raw_disp = caps
                        .get(2)
                        .or_else(|| caps.get(3))
                        .map_or("", |m| m.as_str());
                    let disp = strip_renpy_markup(raw_disp);
                    if !disp.is_empty() {
                        defs.push((var_name, disp));
                    }
                }
            }
            Ok((rel.clone(), content, defs))
        };

        let loaded: Vec<_> = if read_jobs.len() >= 4 {
            read_jobs.par_iter().map(read_one).collect()
        } else {
            read_jobs.iter().map(read_one).collect()
        };

        let mut char_map: HashMap<String, String> = HashMap::new();
        let mut file_texts: Vec<(String, String)> = Vec::new();
        let mut warnings = Vec::new();
        for item in loaded {
            match item {
                Ok((rel, content, defs)) => {
                    for (k, v) in defs {
                        char_map.insert(k, v);
                    }
                    file_texts.push((rel, content));
                }
                Err(w) => warnings.push(w),
            }
        }

        let parse_one = |(rel, content): &(String, String)| -> Vec<ScriptUnit> {
            let extra = is_extra_script(rel);
            let mut out = Vec::new();
            let mut menu_indent: Option<usize> = None;

            for raw_line in content.lines() {
                let trimmed_start = raw_line.trim_start_matches([' ', '\t']);
                let indent = raw_line.len() - trimmed_start.len();
                let line = raw_line.trim();
                if line.is_empty() || trimmed_start.starts_with('#') {
                    continue;
                }

                if let Some(mi) = menu_indent {
                    if indent <= mi && !line.starts_with("menu") {
                        menu_indent = None;
                    }
                }
                if line == "menu:" || line.starts_with("menu ") {
                    menu_indent = Some(indent);
                    continue;
                }
                if let Some(mi) = menu_indent {
                    if indent > mi {
                        if let Some(caps) = MENU_CHOICE_RE.captures(line) {
                            let ch_txt = strip_renpy_markup(&caps[1]);
                            if !ch_txt.is_empty() && has_japanese(&ch_txt) {
                                out.push(
                                    ScriptUnit::ja(rel.clone(), UnitKind::Choice, ch_txt)
                                        .with_extra(extra),
                                );
                            }
                            continue;
                        }
                    }
                }

                const SKIP_KW: &[&str] = &[
                    "label ", "scene ", "show ", "hide ", "play ", "stop ", "jump ", "call ",
                    "return", "define ", "default ", "image ", "init ", "$", "python:", "screen ",
                ];
                if SKIP_KW.iter().any(|kw| line.starts_with(kw)) {
                    continue;
                }

                if let Some(caps) = SPEAKER_DIALOGUE_RE.captures(line) {
                    let raw_spk = caps
                        .get(2)
                        .map_or_else(|| caps[1].to_string(), |m| m.as_str().to_string());
                    let spk = char_map
                        .get(&raw_spk)
                        .cloned()
                        .unwrap_or_else(|| strip_renpy_markup(&raw_spk));
                    let dlg = strip_renpy_markup(&caps[3]);
                    if !spk.is_empty() && has_japanese(&spk) {
                        out.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Speaker, spk.clone())
                                .with_speaker(Some(spk.clone()))
                                .with_extra(extra),
                        );
                    }
                    if !dlg.is_empty() && has_japanese(&dlg) {
                        out.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Dialogue, dlg)
                                .with_speaker(if spk.is_empty() { None } else { Some(spk) })
                                .with_extra(extra),
                        );
                    }
                    continue;
                }

                if let Some(caps) = NARRATION_RE.captures(line) {
                    let nar = strip_renpy_markup(&caps[1]);
                    if !nar.is_empty() && has_japanese(&nar) {
                        out.push(
                            ScriptUnit::ja(rel.clone(), UnitKind::Narration, nar).with_extra(extra),
                        );
                    }
                }
            }
            out
        };

        let parsed: Vec<Vec<ScriptUnit>> = if file_texts.len() >= 4 {
            file_texts.par_iter().map(parse_one).collect()
        } else {
            file_texts.iter().map(parse_one).collect()
        };
        let mut units = Vec::new();
        for u in parsed {
            units.extend(u);
        }

        Ok(ParseResult {
            units,
            skipped: Vec::new(),
            warnings,
        })
    }
}

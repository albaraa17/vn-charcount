use rayon::prelude::*;
use regex::Regex;
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::counter::has_japanese;
use crate::engines::{collect_sorted_files, rel_posix, EnginePlugin};
use crate::error::{Result, VnccError};
use crate::models::{DetectResult, ParseResult, ScriptUnit, SkippedUnit, UnitKind};
use crate::utils::encoding::{decode_bytes, read_text_file};
use crate::utils::extra::is_extra_script;
use crate::utils::scan::ScanContext;

const SCRIPT_EXTS: &[&str] = &[".ast", ".lua"];
const NON_JA_LANGS: &[&str] = &["en", "cn", "zh", "ko", "tw", "es", "fr", "de", "ru"];
const IGNORED_INLINE_TAGS: &[&str] = &[
    "ruby",
    "/ruby",
    "rt2",
    "wait",
    "ex",
    "exfont",
    "/exfont",
    "font",
    "/font",
    "savetitle",
];

static PFS_EXT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\.pfs(?:\.\d{3})?$").unwrap());
static PFS_PART_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*\.pfs)\.(\d{3})$").unwrap());
static PFS_END_NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\d{3}$").unwrap());

#[derive(Debug, Clone, PartialEq, Eq)]
enum LuaKey {
    Str(String),
    Int(i64),
}

#[derive(Debug, Clone)]
enum LuaVal {
    Null,
    Bool(#[allow(dead_code)] bool),
    Int(i64),
    Float(#[allow(dead_code)] f64),
    Str(String),
    Table(LuaTable),
}

#[derive(Debug, Clone, Default)]
struct LuaTable {
    items: Vec<LuaVal>,
    kv: Vec<(LuaKey, LuaVal)>,
}

impl LuaTable {
    fn get_str(&self, key: &str) -> Option<&LuaVal> {
        self.kv
            .iter()
            .rev()
            .find_map(|(k, v)| match k {
                LuaKey::Str(s) if s == key => Some(v),
                _ => None,
            })
    }

    fn set_kv(&mut self, key: LuaKey, val: LuaVal) {
        if let Some((_, existing)) = self.kv.iter_mut().find(|(k, _)| k == &key) {
            *existing = val;
        } else {
            self.kv.push((key, val));
        }
    }
}

struct LuaParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    n: usize,
    pos: usize,
}

impl<'a> LuaParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            n: text.len(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.n {
            while self.pos < self.n && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
            if self.pos >= self.n {
                break;
            }
            if self.bytes[self.pos..].starts_with(b"--") {
                self.pos += 2;
                if let Some(long_eq) = self.match_long_bracket_open() {
                    let _ = self.read_long_bracket(long_eq);
                } else if let Some(nl_rel) = self.bytes[self.pos..].iter().position(|&b| b == b'\n')
                {
                    self.pos += nl_rel + 1;
                } else {
                    self.pos = self.n;
                }
                continue;
            }
            break;
        }
    }

    fn match_long_bracket_open(&mut self) -> Option<usize> {
        if self.pos >= self.n || self.bytes[self.pos] != b'[' {
            return None;
        }
        let mut j = self.pos + 1;
        while j < self.n && self.bytes[j] == b'=' {
            j += 1;
        }
        if j < self.n && self.bytes[j] == b'[' {
            let eq_count = j - (self.pos + 1);
            self.pos = j + 1;
            Some(eq_count)
        } else {
            None
        }
    }

    fn read_long_bracket(&mut self, eq_count: usize) -> String {
        if self.pos < self.n && self.bytes[self.pos] == b'\n' {
            self.pos += 1;
        } else if self.bytes[self.pos..].starts_with(b"\r\n") {
            self.pos += 2;
        }
        let mut closing = String::with_capacity(eq_count + 2);
        closing.push(']');
        for _ in 0..eq_count {
            closing.push('=');
        }
        closing.push(']');

        if let Some(rel_end) = self.text[self.pos..].find(&closing) {
            let end = self.pos + rel_end;
            let val = self.text[self.pos..end].to_string();
            self.pos = end + closing.len();
            val
        } else {
            let val = self.text[self.pos..].to_string();
            self.pos = self.n;
            val
        }
    }

    fn read_quoted_string(&mut self, quote: u8) -> String {
        let start_after = self.pos + 1;
        if start_after < self.n && self.bytes[start_after] == quote {
            self.pos = start_after + 1;
            return String::new();
        }

        // Fast path when no backslash escapes occur before the closing quote.
        let mut scan = start_after;
        while scan < self.n {
            let b = self.bytes[scan];
            if b == b'\\' {
                break;
            }
            if b == quote {
                let s = self.text[start_after..scan].to_string();
                self.pos = scan + 1;
                return s;
            }
            scan += 1;
        }

        let mut out = String::new();
        self.pos = start_after;
        while self.pos < self.n {
            let chunk_start = self.pos;
            while self.pos < self.n
                && self.bytes[self.pos] != quote
                && self.bytes[self.pos] != b'\\'
            {
                self.pos += 1;
            }
            if self.pos > chunk_start {
                out.push_str(&self.text[chunk_start..self.pos]);
            }
            if self.pos >= self.n {
                break;
            }
            let b = self.bytes[self.pos];
            if b == quote {
                self.pos += 1;
                break;
            }
            // Backslash escape
            self.pos += 1;
            if self.pos >= self.n {
                break;
            }
            let Some(esc) = self.text[self.pos..].chars().next() else {
                break;
            };
            self.pos += esc.len_utf8();
            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'a' => out.push('\x07'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0c'),
                'v' => out.push('\x0b'),
                '\\' | '"' | '\'' | '\n' => out.push(esc),
                'x' if self.pos + 2 <= self.n => {
                    let hx = &self.text[self.pos..self.pos + 2];
                    if hx.bytes().all(|c| c.is_ascii_hexdigit()) {
                        if let Ok(v) = u8::from_str_radix(hx, 16) {
                            out.push(v as char);
                            self.pos += 2;
                            continue;
                        }
                    }
                    out.push('x');
                }
                c if c.is_ascii_digit() => {
                    let mut digits = String::from(c);
                    for _ in 0..2 {
                        if self.pos < self.n && self.bytes[self.pos].is_ascii_digit() {
                            digits.push(self.bytes[self.pos] as char);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let val: u32 = digits.parse().unwrap_or(0);
                    out.push((val as u8) as char);
                }
                other => out.push(other),
            }
        }
        out
    }

    fn read_identifier(&mut self) -> String {
        let start = self.pos;
        if self.pos < self.n
            && (self.bytes[self.pos].is_ascii_alphabetic() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
            while self.pos < self.n
                && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
            {
                self.pos += 1;
            }
        }
        self.text[start..self.pos].to_string()
    }

    fn read_number(&mut self) -> LuaVal {
        let start = self.pos;
        if self.pos < self.n && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.n
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'.')
        {
            self.pos += 1;
        }
        let tok = &self.text[start..self.pos];
        let low = tok.to_ascii_lowercase();
        if low.starts_with("0x") {
            if let Ok(v) = i64::from_str_radix(&tok[2..], 16) {
                return LuaVal::Int(v);
            }
            return LuaVal::Int(0);
        }
        if low.starts_with("-0x") {
            if let Ok(v) = i64::from_str_radix(&tok[3..], 16) {
                return LuaVal::Int(-v);
            }
            return LuaVal::Int(0);
        }
        if low.contains('.') || low.contains('e') {
            return LuaVal::Float(tok.parse::<f64>().unwrap_or(0.0));
        }
        LuaVal::Int(tok.parse::<i64>().unwrap_or(0))
    }

    fn parse_value(&mut self) -> LuaVal {
        self.skip_ws_and_comments();
        if self.pos >= self.n {
            return LuaVal::Null;
        }
        let b = self.bytes[self.pos];
        if b == b'{' {
            return LuaVal::Table(self.parse_table());
        }
        if b == b'"' || b == b'\'' {
            return LuaVal::Str(self.read_quoted_string(b));
        }
        if b == b'[' {
            if let Some(eq) = self.match_long_bracket_open() {
                return LuaVal::Str(self.read_long_bracket(eq));
            }
        }
        if b.is_ascii_digit()
            || (b == b'-' && self.pos + 1 < self.n && self.bytes[self.pos + 1].is_ascii_digit())
        {
            return self.read_number();
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let ident = self.read_identifier();
            return match ident.as_str() {
                "true" => LuaVal::Bool(true),
                "false" => LuaVal::Bool(false),
                "nil" => LuaVal::Null,
                _ => LuaVal::Str(ident),
            };
        }
        if let Some(ch) = self.text[self.pos..].chars().next() {
            self.pos += ch.len_utf8();
        } else {
            self.pos = self.n;
        }
        LuaVal::Null
    }

    fn parse_table(&mut self) -> LuaTable {
        let mut tbl = LuaTable::default();
        self.pos += 1; // '{'
        while self.pos < self.n {
            self.skip_ws_and_comments();
            if self.pos >= self.n {
                break;
            }
            let b = self.bytes[self.pos];
            if b == b'}' {
                self.pos += 1;
                break;
            }
            if b == b',' || b == b';' {
                self.pos += 1;
                continue;
            }

            let saved = self.pos;
            if b == b'[' {
                if let Some(eq) = self.match_long_bracket_open() {
                    let val = self.read_long_bracket(eq);
                    tbl.items.push(LuaVal::Str(val));
                    continue;
                }
                self.pos += 1;
                let key_val = self.parse_value();
                self.skip_ws_and_comments();
                if self.pos < self.n && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                }
                self.skip_ws_and_comments();
                if self.pos < self.n && self.bytes[self.pos] == b'=' {
                    self.pos += 1;
                    let val = self.parse_value();
                    let lkey = match key_val {
                        LuaVal::Int(i) => Some(LuaKey::Int(i)),
                        LuaVal::Str(s) => Some(LuaKey::Str(s)),
                        _ => None,
                    };
                    if let Some(lk) = lkey {
                        tbl.set_kv(lk, val);
                    }
                    continue;
                }
                self.pos = saved;
            }

            if b.is_ascii_alphabetic() || b == b'_' {
                let ident = self.read_identifier();
                self.skip_ws_and_comments();
                if self.pos < self.n && self.bytes[self.pos] == b'=' {
                    self.pos += 1;
                    let val = self.parse_value();
                    tbl.set_kv(LuaKey::Str(ident), val);
                    continue;
                }
                self.pos = saved;
            }

            let val = self.parse_value();
            if !matches!(val, LuaVal::Null) {
                tbl.items.push(val);
            }
        }
        tbl
    }

    fn parse_root(&mut self) -> Vec<(String, LuaVal)> {
        let mut assignments = Vec::new();
        while self.pos < self.n {
            self.skip_ws_and_comments();
            if self.pos >= self.n {
                break;
            }
            let b = self.bytes[self.pos];
            if b.is_ascii_alphabetic() || b == b'_' {
                let ident = self.read_identifier();
                self.skip_ws_and_comments();
                if self.pos < self.n && self.bytes[self.pos] == b'=' {
                    self.pos += 1;
                    let val = self.parse_value();
                    if let Some((_, existing)) = assignments.iter_mut().find(|(k, _)| k == &ident) {
                        *existing = val;
                    } else {
                        assignments.push((ident, val));
                    }
                    continue;
                }
            }
            if let Some(ch) = self.text[self.pos..].chars().next() {
                self.pos += ch.len_utf8();
            } else {
                self.pos = self.n;
            }
        }
        assignments
    }
}

fn xor_bytes_cyclic(data: &mut [u8], key: &[u8]) {
    if key.is_empty() || data.is_empty() {
        return;
    }
    let klen = key.len();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % klen];
    }
}

fn is_standalone_pfs(path: &Path) -> bool {
    let Ok(mut fh) = File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 3];
    fh.read_exact(&mut buf).is_ok() && (&buf == b"pf6" || &buf == b"pf8")
}

fn pfs_overlay_sort_key(path: &Path) -> (String, String, usize, i64) {
    let parent = path
        .parent()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let low = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    if let Some(caps) = PFS_PART_RE.captures(&low) {
        let num = caps[2].parse::<i64>().unwrap_or(0);
        return (parent, caps[1].to_string(), 1, num);
    }
    (parent, low, 0, -1)
}

fn read_pfs_archive_entries_in_memory(pfs_path: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut volumes = vec![pfs_path.to_path_buf()];
    let base_name = pfs_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();

    if PFS_END_NUM_RE.is_match(&base_name) {
        if let Some((stem_part, idx_str)) = base_name.rsplit_once('.') {
            let mut idx = idx_str.parse::<usize>().unwrap_or(0) + 1;
            loop {
                let nxt = pfs_path.with_file_name(format!("{stem_part}.{idx:03}"));
                if !nxt.is_file() || is_standalone_pfs(&nxt) {
                    break;
                }
                volumes.push(nxt);
                idx += 1;
            }
        }
    } else {
        let mut idx = 0usize;
        loop {
            let nxt = pfs_path.with_file_name(format!("{base_name}.{idx:03}"));
            if !nxt.is_file() || is_standalone_pfs(&nxt) {
                break;
            }
            volumes.push(nxt);
            idx += 1;
        }
    }

    let mut fh = File::open(pfs_path)?;
    let mut head7 = [0u8; 7];
    if fh.read(&mut head7)? < 7 {
        return Err(VnccError::Extraction(format!(
            "Truncated PFS archive: {base_name}"
        )));
    }
    let magic = &head7[..3];
    if magic != b"pf6" && magic != b"pf8" {
        return Err(VnccError::Extraction(format!(
            "Unsupported PFS version {:?} in {base_name}; unpack externally and pass --from-extracted.",
            String::from_utf8_lossy(magic)
        )));
    }

    let index_size = u32::from_le_bytes([head7[3], head7[4], head7[5], head7[6]]) as usize;
    let mut index_bytes = vec![0u8; index_size];
    if fh.read(&mut index_bytes)? < index_size {
        return Err(VnccError::Extraction(format!(
            "Corrupt PFS index size in {base_name}"
        )));
    }

    let xor_key: Vec<u8> = if magic == b"pf8" {
        let mut hasher = Sha1::new();
        hasher.update(&index_bytes);
        hasher.finalize().to_vec()
    } else {
        Vec::new()
    };

    if index_bytes.len() < 4 {
        return Err(VnccError::Extraction(format!(
            "Failed to parse PFS index in {base_name}: truncated count"
        )));
    }
    let count = u32::from_le_bytes([index_bytes[0], index_bytes[1], index_bytes[2], index_bytes[3]])
        as usize;
    let mut pos = 4usize;
    let mut entries: Vec<(String, u64, usize)> = Vec::with_capacity(count.min(200_000));
    for _ in 0..count {
        if pos + 4 > index_bytes.len() {
            return Err(VnccError::Extraction(format!(
                "Failed to parse PFS index in {base_name}: truncated name length"
            )));
        }
        let name_len = u32::from_le_bytes([
            index_bytes[pos],
            index_bytes[pos + 1],
            index_bytes[pos + 2],
            index_bytes[pos + 3],
        ]) as usize;
        pos += 4;
        if pos + name_len + 12 > index_bytes.len() {
            return Err(VnccError::Extraction(format!(
                "Failed to parse PFS index in {base_name}: truncated entry"
            )));
        }
        let raw_name = &index_bytes[pos..pos + name_len];
        pos += name_len;
        let offset = u32::from_le_bytes([
            index_bytes[pos + 4],
            index_bytes[pos + 5],
            index_bytes[pos + 6],
            index_bytes[pos + 7],
        ]) as u64;
        let size = u32::from_le_bytes([
            index_bytes[pos + 8],
            index_bytes[pos + 9],
            index_bytes[pos + 10],
            index_bytes[pos + 11],
        ]) as usize;
        pos += 12;
        let rel_name = decode_bytes(raw_name)
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_string();
        entries.push((rel_name, offset, size));
    }

    drop(fh);
    let volume_sizes: Vec<u64> = volumes
        .iter()
        .map(|v| v.metadata().map_or(0, |m| m.len()))
        .collect();
    let mut vol_handles: Vec<Option<File>> = (0..volumes.len()).map(|_| None).collect();
    let mut out = Vec::new();

    for (rel_name, offset, size) in entries {
        let low = rel_name.to_ascii_lowercase();
        if !SCRIPT_EXTS.iter().any(|ext| low.ends_with(ext)) {
            continue;
        }
        let safe_parts: Vec<&str> = rel_name
            .split('/')
            .filter(|p| !p.is_empty() && *p != "." && *p != "..")
            .collect();
        if safe_parts.is_empty() {
            continue;
        }

        let mut remaining = size;
        let mut cur_offset = offset;
        let mut payload = Vec::with_capacity(size);

        for (vol_idx, &vol_size) in volume_sizes.iter().enumerate() {
            if cur_offset >= vol_size {
                cur_offset -= vol_size;
                continue;
            }
            let avail = (vol_size - cur_offset) as usize;
            let to_read = remaining.min(avail);
            if vol_handles[vol_idx].is_none() {
                vol_handles[vol_idx] = Some(File::open(&volumes[vol_idx])?);
            }
            let vfh = vol_handles[vol_idx].as_mut().unwrap();
            vfh.seek(SeekFrom::Start(cur_offset))?;
            let start_len = payload.len();
            payload.resize(start_len + to_read, 0);
            vfh.read_exact(&mut payload[start_len..])?;
            remaining -= to_read;
            cur_offset = 0;
            if remaining == 0 {
                break;
            }
        }

        if remaining > 0 {
            return Err(VnccError::Extraction(format!(
                "Missing multi-volume data while reading {rel_name} from {base_name}"
            )));
        }

        xor_bytes_cyclic(&mut payload, &xor_key);
        out.push((safe_parts.join("/"), payload));
    }

    Ok(out)
}

fn unpack_pfs_archive(pfs_path: &Path, dest_dir: &Path) -> Result<usize> {
    let entries = read_pfs_archive_entries_in_memory(pfs_path)?;
    let count = entries.len();
    for (rel_path, payload) in entries {
        let mut out_path = dest_dir.to_path_buf();
        for p in rel_path.split('/') {
            out_path.push(p);
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, &payload)?;
    }
    Ok(count)
}

fn extract_speaker_name(name_obj: Option<&LuaVal>) -> Option<String> {
    match name_obj? {
        LuaVal::Str(s) => {
            let t = s.trim();
            if t.is_empty() { None } else { Some(t.to_string()) }
        }
        LuaVal::Table(tbl) => {
            for key in ["ja", "name"] {
                if let Some(LuaVal::Str(v)) = tbl.get_str(key) {
                    let t = v.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            for item in &tbl.items {
                if let LuaVal::Str(v) = item {
                    let t = v.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn collect_inline_text(
    node: &LuaTable,
    buf: &mut String,
    rel: &str,
    skipped: &mut Vec<SkippedUnit>,
) {
    if let Some(LuaVal::Str(tag)) = node.items.first() {
        if IGNORED_INLINE_TAGS.contains(&tag.as_str()) {
            if tag == "ruby" {
                if let Some(LuaVal::Str(ruby_txt)) = node.get_str("text") {
                    if has_japanese(ruby_txt) {
                        skipped.push(SkippedUnit {
                            source_file: rel.to_string(),
                            text: ruby_txt.clone(),
                            reason: "artemis_ruby".to_string(),
                        });
                    }
                }
            }
            return;
        }
    }
    for item in &node.items {
        match item {
            LuaVal::Str(s) => buf.push_str(s),
            LuaVal::Table(sub) => collect_inline_text(sub, buf, rel, skipped),
            _ => {}
        }
    }
}

fn extract_text_branch(
    branch: &LuaVal,
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
    inherited_speaker: Option<&str>,
) {
    let LuaVal::Table(tbl) = branch else {
        return;
    };
    let all_tables = !tbl.items.is_empty() && tbl.items.iter().all(|x| matches!(x, LuaVal::Table(_)));
    let entries: Vec<&LuaTable> = if all_tables {
        tbl.items
            .iter()
            .filter_map(|x| match x {
                LuaVal::Table(t) => Some(t),
                _ => None,
            })
            .collect()
    } else {
        vec![tbl]
    };

    for entry in entries {
        let own_speaker = extract_speaker_name(entry.get_str("name"));
        if let Some(ref spk) = own_speaker {
            units.push(
                ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                    .with_speaker(Some(spk.clone()))
                    .with_extra(extra),
            );
        }
        let speaker = own_speaker
            .as_deref()
            .or(inherited_speaker)
            .map(ToString::to_string);

        let mut buf = String::new();
        collect_inline_text(entry, &mut buf, rel, skipped);
        let joined = buf.trim().to_string();
        if !joined.is_empty() && has_japanese(&joined) {
            let kind = if speaker.is_some() {
                UnitKind::Dialogue
            } else {
                UnitKind::Narration
            };
            units.push(
                ScriptUnit::ja(rel, kind, joined)
                    .with_speaker(speaker)
                    .with_extra(extra),
            );
        }
    }
}

fn log_non_ja_branch(branch: &LuaVal, rel: &str, lang: &str, skipped: &mut Vec<SkippedUnit>) {
    match branch {
        LuaVal::Str(s) => {
            if has_japanese(s) {
                skipped.push(SkippedUnit {
                    source_file: rel.to_string(),
                    text: s.clone(),
                    reason: format!("non_ja_{lang}"),
                });
            }
        }
        LuaVal::Table(tbl) => {
            for v in &tbl.items {
                log_non_ja_branch(v, rel, lang, skipped);
            }
            for (k, v) in &tbl.kv {
                if !matches!(k, LuaKey::Str(s) if s == "name") {
                    log_non_ja_branch(v, rel, lang, skipped);
                }
            }
        }
        _ => {}
    }
}

fn extract_select(select_tbl: &LuaTable, rel: &str, extra: bool, units: &mut Vec<ScriptUnit>) {
    let target = match select_tbl.get_str("ja") {
        Some(LuaVal::Table(t)) => t,
        Some(_) => return,
        None => select_tbl,
    };
    for item in &target.items {
        match item {
            LuaVal::Str(s) => {
                let t = s.trim();
                if !t.is_empty() && has_japanese(t) {
                    units.push(
                        ScriptUnit::ja(rel, UnitKind::Choice, t.to_string()).with_extra(extra),
                    );
                }
            }
            LuaVal::Table(sub_tbl) => {
                for sub in &sub_tbl.items {
                    if let LuaVal::Str(s) = sub {
                        let t = s.trim();
                        if !t.is_empty() && has_japanese(t) {
                            units.push(
                                ScriptUnit::ja(rel, UnitKind::Choice, t.to_string())
                                    .with_extra(extra),
                            );
                            break;
                        }
                    }
                }
                if let Some(LuaVal::Str(s)) = sub_tbl.get_str("text") {
                    let t = s.trim();
                    if !t.is_empty() && has_japanese(t) {
                        units.push(
                            ScriptUnit::ja(rel, UnitKind::Choice, t.to_string()).with_extra(extra),
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_ast_table(
    ast_tbl: &LuaTable,
    rel: &str,
    extra: bool,
    units: &mut Vec<ScriptUnit>,
    skipped: &mut Vec<SkippedUnit>,
) {
    if let Some(LuaVal::Table(top_text)) = ast_tbl.get_str("text") {
        let mut int_entries: Vec<(i64, &LuaVal)> = top_text
            .kv
            .iter()
            .filter_map(|(k, v)| match k {
                LuaKey::Int(i) => Some((*i, v)),
                _ => None,
            })
            .collect();
        int_entries.sort_by_key(|(k, _)| *k);

        let mut entries: Vec<&LuaVal> = int_entries.into_iter().map(|(_, v)| v).collect();
        for (k, v) in &top_text.kv {
            if matches!(k, LuaKey::Str(_)) {
                entries.push(v);
            }
        }
        for v in &top_text.items {
            entries.push(v);
        }

        for val in entries {
            let LuaVal::Table(entry) = val else {
                continue;
            };
            let outer_spk = extract_speaker_name(entry.get_str("name"));
            if let Some(ref spk) = outer_spk {
                units.push(
                    ScriptUnit::ja(rel, UnitKind::Speaker, spk.clone())
                        .with_speaker(Some(spk.clone()))
                        .with_extra(extra),
                );
            }
            if let Some(ja_branch) = entry.get_str("ja") {
                extract_text_branch(
                    ja_branch,
                    rel,
                    extra,
                    units,
                    skipped,
                    outer_spk.as_deref(),
                );
                for (lk, branch) in &entry.kv {
                    if let LuaKey::Str(lang_key) = lk {
                        let low = lang_key.to_ascii_lowercase();
                        if NON_JA_LANGS.contains(&low.as_str()) {
                            log_non_ja_branch(branch, rel, &low, skipped);
                        }
                    }
                }
            } else if !entry.items.is_empty() {
                extract_text_branch(
                    val,
                    rel,
                    extra,
                    units,
                    skipped,
                    outer_spk.as_deref(),
                );
            }
            if let Some(LuaVal::Table(sel)) = entry.get_str("select") {
                extract_select(sel, rel, extra, units);
            }
        }
    }

    let mut blocks: Vec<&LuaVal> = ast_tbl.items.iter().collect();
    for (k, v) in &ast_tbl.kv {
        if !matches!(k, LuaKey::Str(s) if s == "text") {
            blocks.push(v);
        }
    }

    for bval in blocks {
        let LuaVal::Table(block) = bval else {
            continue;
        };
        if let Some(text_val @ LuaVal::Table(text_tbl)) = block.get_str("text") {
            if let Some(ja_branch) = text_tbl.get_str("ja") {
                extract_text_branch(ja_branch, rel, extra, units, skipped, None);
                for (lk, branch) in &text_tbl.kv {
                    if let LuaKey::Str(lang_key) = lk {
                        let low = lang_key.to_ascii_lowercase();
                        if NON_JA_LANGS.contains(&low.as_str()) {
                            log_non_ja_branch(branch, rel, &low, skipped);
                        }
                    }
                }
            } else {
                extract_text_branch(text_val, rel, extra, units, skipped, None);
            }
        }
        if let Some(LuaVal::Table(sel)) = block.get_str("select") {
            extract_select(sel, rel, extra, units);
        }
        for item in &block.items {
            if let LuaVal::Table(sub) = item {
                if matches!(sub.items.first(), Some(LuaVal::Str(s)) if s == "select") {
                    extract_select(sub, rel, extra, units);
                }
            }
        }
    }
}

fn parse_ast_content(content: &str, rel: &str) -> (Vec<ScriptUnit>, Vec<SkippedUnit>) {
    let extra = is_extra_script(rel);
    let root = LuaParser::new(content).parse_root();
    let mut units = Vec::new();
    let mut skipped = Vec::new();
    if let Some((_, LuaVal::Table(ast_tbl))) = root.iter().find(|(k, _)| k == "ast") {
        extract_ast_table(ast_tbl, rel, extra, &mut units, &mut skipped);
    }
    (units, skipped)
}

fn parse_single_ast(ast_path: &Path, rel: String) -> std::result::Result<(Vec<ScriptUnit>, Vec<SkippedUnit>), String> {
    let content = read_text_file(ast_path).map_err(|e| format!("Failed parsing {rel}: {e}"))?;
    Ok(parse_ast_content(&content, &rel))
}

pub struct ArtemisPlugin;

impl EnginePlugin for ArtemisPlugin {
    fn engine_id(&self) -> &'static str {
        "artemis"
    }

    fn display_name(&self) -> &'static str {
        "Artemis Engine"
    }

    fn detect(&self, ctx: &ScanContext) -> Option<DetectResult> {
        let pfs_candidates: Vec<PathBuf> = ctx
            .rel_files
            .iter()
            .filter(|rel| {
                let low = rel.to_ascii_lowercase();
                low.ends_with(".pfs") || low.ends_with(".pfs.000")
            })
            .map(|rel| ctx.root.join(rel))
            .collect();

        for pfs in &pfs_candidates {
            let magic = ctx.peek_magic(pfs, 4);
            if magic.len() >= 3 && (&magic[..3] == b"pf8" || &magic[..3] == b"pf6") {
                let name = pfs.file_name().unwrap_or_default().to_string_lossy();
                let ver = String::from_utf8_lossy(&magic[..3]);
                return Some(DetectResult {
                    engine_id: self.engine_id().to_string(),
                    display_name: self.display_name().to_string(),
                    confidence: 0.97,
                    reason: format!("Found Artemis PFS archive ({name}, {ver})"),
                    warnings: Vec::new(),
                });
            }
        }
        if let Some(first) = pfs_candidates.first() {
            let name = first.file_name().unwrap_or_default().to_string_lossy();
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.88,
                reason: format!("Found .pfs archive ({name})"),
                warnings: Vec::new(),
            });
        }
        if !ctx.find_pe_markers(&[b"Artemis", b"artemis.ini"]).is_empty() {
            return Some(DetectResult {
                engine_id: self.engine_id().to_string(),
                display_name: self.display_name().to_string(),
                confidence: 0.80,
                reason: "Found Artemis marker in executable".to_string(),
                warnings: Vec::new(),
            });
        }
        None
    }

    fn can_parse_extracted(&self, script_dir: &Path) -> bool {
        !collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ast"))
        })
        .is_empty()
    }

    fn extract(&self, game_dir: &Path, work_dir: &Path) -> Result<PathBuf> {
        let ctx = ScanContext::new(game_dir);
        let mut archives: Vec<PathBuf> = ctx
            .rel_files
            .iter()
            .filter(|rel| PFS_EXT_RE.is_match(rel))
            .map(|rel| ctx.root.join(rel))
            .collect();
        archives.sort_by_cached_key(|p| pfs_overlay_sort_key(p));

        let mut extracted_total = 0usize;
        for arc in archives {
            let magic = ctx.peek_magic(&arc, 4);
            if magic.len() >= 3 && (&magic[..3] == b"pf6" || &magic[..3] == b"pf8") {
                extracted_total += unpack_pfs_archive(&arc, work_dir)?;
            }
        }

        if extracted_total == 0 {
            let loose_ast = ctx.find_by_ext(".ast");
            if !loose_ast.is_empty() {
                return Ok(game_dir.to_path_buf());
            }
            return Err(VnccError::Extraction(format!(
                "No .ast scripts extracted from Artemis archives in {}.",
                game_dir.display()
            )));
        }
        Ok(work_dir.to_path_buf())
    }

    fn parse(&self, script_dir: &Path) -> Result<ParseResult> {
        let ast_files = collect_sorted_files(script_dir, |p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ast"))
        });
        if ast_files.is_empty() {
            return Ok(ParseResult {
                warnings: vec![format!("No .ast files found in {}", script_dir.display())],
                ..Default::default()
            });
        }

        let jobs: Vec<(PathBuf, String)> = ast_files
            .into_iter()
            .map(|p| {
                let rel = rel_posix(script_dir, &p);
                (p, rel)
            })
            .collect();
        let total_weight: u64 = jobs
            .iter()
            .map(|(p, _)| p.metadata().map_or(0, |m| m.len()))
            .sum();

        let batch: Vec<_> = if jobs.len() >= 8 && total_weight >= 512 * 1024 {
            jobs.par_iter()
                .map(|(p, rel)| parse_single_ast(p, rel.clone()))
                .collect()
        } else {
            jobs.iter()
                .map(|(p, rel)| parse_single_ast(p, rel.clone()))
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        let mut warnings = Vec::new();
        for res in batch {
            match res {
                Ok((u, s)) => {
                    units.extend(u);
                    skipped.extend(s);
                }
                Err(w) => warnings.push(w),
            }
        }
        Ok(ParseResult {
            units,
            skipped,
            warnings,
        })
    }

    fn parse_game_in_memory(&self, game_dir: &Path) -> Option<Result<ParseResult>> {
        let ctx = ScanContext::new(game_dir);
        let mut archives: Vec<PathBuf> = ctx
            .rel_files
            .iter()
            .filter(|rel| PFS_EXT_RE.is_match(rel))
            .map(|rel| ctx.root.join(rel))
            .collect();
        archives.sort_by_cached_key(|p| pfs_overlay_sort_key(p));

        let mut extracted_total = 0usize;
        let mut entries_map: std::collections::HashMap<String, (String, Vec<u8>)> =
            std::collections::HashMap::new();

        for arc in archives {
            let magic = ctx.peek_magic(&arc, 4);
            if magic.len() >= 3 && (&magic[..3] == b"pf6" || &magic[..3] == b"pf8") {
                let Ok(items) = read_pfs_archive_entries_in_memory(&arc) else {
                    return None;
                };
                for (rel, payload) in items {
                    extracted_total += 1;
                    entries_map.insert(rel.to_ascii_lowercase(), (rel, payload));
                }
            }
        }

        if extracted_total == 0 {
            if !ctx.find_by_ext(".ast").is_empty() {
                return Some(self.parse(game_dir));
            }
            return None;
        }

        let mut ast_jobs: Vec<(String, Vec<u8>)> = entries_map
            .into_values()
            .filter(|(rel, _)| rel.to_ascii_lowercase().ends_with(".ast"))
            .collect();
        ast_jobs.sort_by(|a, b| a.0.cmp(&b.0));

        if ast_jobs.is_empty() {
            return Some(Ok(ParseResult {
                warnings: vec![format!("No .ast files found in {}", game_dir.display())],
                ..Default::default()
            }));
        }

        let total_weight: usize = ast_jobs.iter().map(|(_, b)| b.len()).sum();
        let batch: Vec<_> = if ast_jobs.len() >= 8 && total_weight >= 512 * 1024 {
            ast_jobs
                .par_iter()
                .map(|(rel, bytes)| parse_ast_content(&decode_bytes(bytes), rel))
                .collect()
        } else {
            ast_jobs
                .iter()
                .map(|(rel, bytes)| parse_ast_content(&decode_bytes(bytes), rel))
                .collect()
        };

        let mut units = Vec::new();
        let mut skipped = Vec::new();
        for (u, s) in batch {
            units.extend(u);
            skipped.extend(s);
        }

        Some(Ok(ParseResult {
            units,
            skipped,
            warnings: Vec::new(),
        }))
    }
}

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

use crate::models::{FileCount, GroupCount};

const COMPOUND_SCRIPT_EXTS: &[&str] = &[".txt.scn", ".scn.json", ".psb.json", ".dat.csv"];
const SCRIPT_EXTS: &[&str] = &[
    ".ast", ".bgi", ".cst", ".csv", ".dat", ".isf", ".json", ".ks", ".mjo", ".psb", ".rpy", ".s",
    ".scn", ".ss", ".txt", ".ws2", ".ybn",
];
const BRACKET_STRIP: &[char] = &[' ', '\t', '\u{3000}', '【', '】', '[', ']', '「', '」', '『', '』', '(', ')'];
const NOISE_SPEAKER_CHARS: &[char] = &['?', '？', '・', '…', ' ', '\u{3000}'];

static WORD_CHAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z\u{3040}-\u{309f}\u{30a0}-\u{30ff}\u{4e00}-\u{9fff}]").unwrap());
static DAY_THEN_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z]{1,3}\d+[_-]+([A-Za-z\u{3040}-\u{309f}\u{30a0}-\u{30ff}\u{4e00}-\u{9fff}]+)")
        .unwrap()
});
static ALPHA_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z\u{3040}-\u{309f}\u{30a0}-\u{30ff}\u{4e00}-\u{9fff}]+)").unwrap());
static PREFIX_DIGITS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z\u{3040}-\u{309f}\u{30a0}-\u{30ff}\u{4e00}-\u{9fff}]+?)(\d{4,})(?:$|[_-])")
        .unwrap()
});
static DELIM_SPLIT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[_-]+").unwrap());

/// Ordered map tracking insertion order for Python `dict`/`defaultdict(list)` parity.
struct OrderedGroups<'a> {
    index: HashMap<String, usize>,
    items: Vec<(String, Vec<&'a FileCount>)>,
}

impl<'a> OrderedGroups<'a> {
    fn new() -> Self {
        Self {
            index: HashMap::new(),
            items: Vec::new(),
        }
    }

    fn push(&mut self, key: String, fc: &'a FileCount) {
        if let Some(&idx) = self.index.get(&key) {
            self.items[idx].1.push(fc);
        } else {
            let idx = self.items.len();
            self.index.insert(key.clone(), idx);
            self.items.push((key, vec![fc]));
        }
    }
}

/// Clean bracketed/voice-annotated speaker labels into display names.
pub fn normalize_speaker_name(raw: Option<&str>) -> String {
    let Some(r) = raw else {
        return String::new();
    };
    let cut_ascii = r.split_once('@').map_or(r, |(a, _)| a);
    let cut_fw = cut_ascii.split_once('＠').map_or(cut_ascii, |(a, _)| a);
    let cleaned = cut_fw.trim_matches(BRACKET_STRIP);
    if cleaned.is_empty() || cleaned.chars().all(|c| NOISE_SPEAKER_CHARS.contains(&c)) {
        return String::new();
    }
    cleaned.to_string()
}

fn strip_script_ext(filename: &str) -> String {
    let low = filename.to_ascii_lowercase();
    for ext in COMPOUND_SCRIPT_EXTS {
        if low.ends_with(ext) {
            return filename[..filename.len() - ext.len()].to_string();
        }
    }
    if let Some(dot) = filename.rfind('.') {
        if dot > 0 {
            let ext_low = filename[dot..].to_ascii_lowercase();
            if SCRIPT_EXTS.contains(&ext_low.as_str()) {
                return filename[..dot].to_string();
            }
        }
    }
    filename.to_string()
}

struct DecomposedEntry<'a> {
    fc: &'a FileCount,
    rel_dir: String,
    stem: String,
}

fn decompose_paths<'a>(file_counts: &[&'a FileCount]) -> Vec<DecomposedEntry<'a>> {
    let mut split_dirs: Vec<Vec<String>> = Vec::with_capacity(file_counts.len());
    let mut filenames: Vec<String> = Vec::with_capacity(file_counts.len());

    for &fc in file_counts {
        let norm = fc.source_file.replace('\\', "/");
        let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            split_dirs.push(Vec::new());
            filenames.push(norm);
        } else {
            let dirs = if parts.len() > 1 {
                parts[..parts.len() - 1].iter().map(|s| (*s).to_string()).collect()
            } else {
                Vec::new()
            };
            split_dirs.push(dirs);
            filenames.push(parts[parts.len() - 1].to_string());
        }
    }

    let mut common_len = 0usize;
    if let Some(first_dirs) = split_dirs.first() {
        let min_dirs = split_dirs.iter().map(|d| d.len()).min().unwrap_or(0);
        for idx in 0..min_dirs {
            let seg = &first_dirs[idx];
            if split_dirs.iter().all(|d| &d[idx] == seg) {
                common_len += 1;
            } else {
                break;
            }
        }
    }

    file_counts
        .iter()
        .zip(split_dirs.iter())
        .zip(filenames.iter())
        .map(|((&fc, dirs), fname)| DecomposedEntry {
            fc,
            rel_dir: dirs[common_len..].join("/"),
            stem: strip_script_ext(fname),
        })
        .collect()
}

fn format_label(rel_dir: &str, base: &str, is_prefix: bool) -> String {
    let label = if is_prefix && !base.is_empty() && !base.ends_with('*') {
        format!("{base}*")
    } else {
        base.to_string()
    };
    if !rel_dir.is_empty() && !label.is_empty() {
        format!("{rel_dir}/{label}")
    } else if !rel_dir.is_empty() {
        rel_dir.to_string()
    } else if !label.is_empty() {
        label
    } else {
        "(root)".to_string()
    }
}

fn has_digit(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit() || ('０'..='９').contains(&c))
}

fn most_common_string(tokens: &[String]) -> Option<(String, usize)> {
    if tokens.is_empty() {
        return None;
    }
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for (idx, tok) in tokens.iter().enumerate() {
        counts
            .entry(tok.as_str())
            .and_modify(|(cnt, _)| *cnt += 1)
            .or_insert((1, idx));
    }
    counts
        .into_iter()
        .max_by(|(_, (c1, i1)), (_, (c2, i2))| c1.cmp(c2).then_with(|| i2.cmp(i1)))
        .map(|(tok, (cnt, _))| (tok.to_string(), cnt))
}

fn strategy_second_token_alpha<'a>(entries: &[DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>> {
    let matched = entries
        .iter()
        .filter(|e| DAY_THEN_ROUTE_RE.is_match(&e.stem))
        .count();
    if (matched as f64 / entries.len() as f64) < 0.50 {
        return None;
    }
    let mut groups = OrderedGroups::new();
    for e in entries {
        let key = if let Some(caps) = DAY_THEN_ROUTE_RE.captures(&e.stem) {
            format_label(&e.rel_dir, &caps[1], true)
        } else if let Some(caps) = ALPHA_PREFIX_RE.captures(&e.stem) {
            let m0 = caps.get(0).unwrap();
            let base = &caps[1];
            if !has_digit(&e.stem[..m0.end()]) {
                format_label(&e.rel_dir, base, base.len() < e.stem.len())
            } else if !e.rel_dir.is_empty() {
                e.rel_dir.clone()
            } else {
                e.stem.clone()
            }
        } else if !e.rel_dir.is_empty() {
            e.rel_dir.clone()
        } else {
            e.stem.clone()
        };
        groups.push(key, e.fc);
    }
    Some(groups)
}

fn strategy_delimiter_prefix<'a>(entries: &[DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>> {
    let mut first_toks: Vec<String> = Vec::new();
    let mut split_rows: Vec<(&DecomposedEntry<'a>, Vec<String>)> = Vec::with_capacity(entries.len());
    let mut valid_tokens = 0usize;

    for e in entries {
        let parts: Vec<String> = DELIM_SPLIT_RE
            .split(&e.stem)
            .filter(|p| !p.is_empty())
            .map(ToString::to_string)
            .collect();
        let tok0 = if parts.len() >= 2 { parts[0].as_str() } else { "" };
        let has_valid = !tok0.is_empty() && !has_digit(tok0) && WORD_CHAR_RE.is_match(tok0);
        if has_valid {
            valid_tokens += 1;
            first_toks.push(tok0.to_string());
        }
        split_rows.push((e, if has_valid { parts } else { Vec::new() }));
    }

    if (valid_tokens as f64 / entries.len() as f64) < 0.50 {
        return None;
    }

    let mut extend_common = false;
    let mut common_tok = String::new();
    if let Some((top_tok, top_cnt)) = most_common_string(&first_toks) {
        if (top_cnt as f64 / entries.len() as f64) >= 0.75 {
            extend_common = true;
            common_tok = top_tok;
        }
    }

    let mut groups = OrderedGroups::new();
    for (e, parts) in split_rows {
        let key = if !parts.is_empty() {
            let mut key_base = parts[0].clone();
            if extend_common
                && parts[0] == common_tok
                && parts.len() >= 3
                && !has_digit(&parts[1])
                && WORD_CHAR_RE.is_match(&parts[1])
            {
                key_base = format!("{}_{}", parts[0], parts[1]);
            }
            format_label(&e.rel_dir, &key_base, false)
        } else if let Some(caps) = ALPHA_PREFIX_RE.captures(&e.stem) {
            let base = &caps[1];
            format_label(&e.rel_dir, base, base.len() < e.stem.len())
        } else {
            let base = if e.rel_dir.is_empty() { &e.stem } else { &e.rel_dir };
            format_label(&e.rel_dir, base, false)
        };
        groups.push(key, e.fc);
    }
    Some(groups)
}

fn strategy_alpha_prefix<'a>(entries: &[DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>> {
    let mut groups = OrderedGroups::new();
    for e in entries {
        let key = if let Some(caps) = ALPHA_PREFIX_RE.captures(&e.stem) {
            let base = &caps[1];
            format_label(&e.rel_dir, base, base.len() < e.stem.len())
        } else if !e.rel_dir.is_empty() {
            e.rel_dir.clone()
        } else {
            e.stem.clone()
        };
        groups.push(key, e.fc);
    }
    Some(groups)
}

fn strategy_prefix_plus_digit<'a>(entries: &[DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>> {
    let prefixes: Vec<String> = entries
        .iter()
        .filter_map(|e| PREFIX_DIGITS_RE.captures(&e.stem).map(|c| c[1].to_string()))
        .collect();
    let (top_prefix, top_count) = most_common_string(&prefixes)?;
    if (top_count as f64 / entries.len() as f64) < 0.80 {
        return None;
    }

    let mut groups = OrderedGroups::new();
    for e in entries {
        let key = if let Some(caps) = PREFIX_DIGITS_RE.captures(&e.stem) {
            if caps[1] == top_prefix {
                let first_digit = caps[2].chars().next().unwrap_or('0');
                let base = format!("{}{}", &caps[1], first_digit);
                format_label(&e.rel_dir, &base, true)
            } else if !e.rel_dir.is_empty() {
                e.rel_dir.clone()
            } else {
                e.stem.clone()
            }
        } else if !e.rel_dir.is_empty() {
            e.rel_dir.clone()
        } else {
            e.stem.clone()
        };
        groups.push(key, e.fc);
    }
    Some(groups)
}

fn strategy_folder_only<'a>(entries: &[DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>> {
    let mut groups = OrderedGroups::new();
    for e in entries {
        let key = if e.rel_dir.is_empty() {
            "(root)".to_string()
        } else {
            e.rel_dir.clone()
        };
        groups.push(key, e.fc);
    }
    if !(2..=25).contains(&groups.items.len()) {
        return None;
    }
    Some(groups)
}

fn is_valid_partition(groups: &OrderedGroups<'_>, total_files: usize, total_chars: usize) -> bool {
    let num_groups = groups.items.len();
    let max_groups = 30.max(total_files / 2);
    if num_groups < 2 || num_groups > max_groups || total_chars == 0 {
        return false;
    }
    let non_zero_groups = groups
        .items
        .iter()
        .filter(|(_, fcs)| fcs.iter().map(|f| f.chars).sum::<usize>() > 0)
        .count();
    if non_zero_groups < 2 {
        return false;
    }
    let top_chars = groups
        .items
        .iter()
        .map(|(_, fcs)| fcs.iter().map(|f| f.chars).sum::<usize>())
        .max()
        .unwrap_or(0);
    if (top_chars as f64 / total_chars as f64) > 0.99 {
        return false;
    }
    let multi_files: usize = groups
        .items
        .iter()
        .filter(|(_, fcs)| fcs.len() >= 2)
        .map(|(_, fcs)| fcs.len())
        .sum();
    if total_files >= 4 && (multi_files as f64 / total_files as f64) < 0.50 {
        return false;
    }
    true
}

/// Speaker frequency table preserving insertion order for Python `Counter` tie-breaking.
#[derive(Default)]
pub struct SpeakerTally {
    index: HashMap<String, usize>,
    counts: Vec<(String, usize)>,
}

impl SpeakerTally {
    pub fn add(&mut self, name: &str, delta: usize) {
        if let Some(&idx) = self.index.get(name) {
            self.counts[idx].1 += delta;
        } else {
            let idx = self.counts.len();
            self.index.insert(name.to_string(), idx);
            self.counts.push((name.to_string(), delta));
        }
    }

    pub fn merge_from(&mut self, other: &SpeakerTally) {
        for (name, cnt) in &other.counts {
            self.add(name, *cnt);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn top_n(&self, n: usize) -> Vec<String> {
        let mut ranked: Vec<(usize, usize, &str)> = self
            .counts
            .iter()
            .enumerate()
            .map(|(idx, (name, cnt))| (*cnt, idx, name.as_str()))
            .collect();
        ranked.sort_by(|(c1, i1, _), (c2, i2, _)| c2.cmp(c1).then_with(|| i1.cmp(i2)));
        ranked
            .into_iter()
            .take(n)
            .map(|(_, _, s)| s.to_string())
            .collect()
    }
}

/// Heuristically cluster per-file counts into estimated routes/sections.
pub fn group_file_counts(
    file_counts: &[FileCount],
    speaker_counts_by_file: &HashMap<String, SpeakerTally>,
    include_extra: bool,
) -> Vec<GroupCount> {
    let active: Vec<&FileCount> = file_counts
        .iter()
        .filter(|fc| include_extra || !fc.is_extra)
        .collect();
    if active.len() <= 1 {
        return Vec::new();
    }

    let total_chars: usize = active.iter().map(|fc| fc.chars).sum();
    if total_chars == 0 {
        return Vec::new();
    }

    let entries = decompose_paths(&active);
    type StrategyFn = for<'a, 'b> fn(&'b [DecomposedEntry<'a>]) -> Option<OrderedGroups<'a>>;
    let strategies: [StrategyFn; 5] = [
        strategy_second_token_alpha,
        strategy_delimiter_prefix,
        strategy_alpha_prefix,
        strategy_prefix_plus_digit,
        strategy_folder_only,
    ];

    let mut chosen: Option<OrderedGroups<'_>> = None;
    for strat in strategies {
        if let Some(candidate) = strat(&entries) {
            if is_valid_partition(&candidate, active.len(), total_chars) {
                chosen = Some(candidate);
                break;
            }
        }
    }

    let Some(groups) = chosen else {
        return Vec::new();
    };

    let mut results: Vec<GroupCount> = Vec::with_capacity(groups.items.len());
    for (gname, fcs) in groups.items {
        let chars: usize = fcs.iter().map(|fc| fc.chars).sum();
        let dlg: usize = fcs.iter().map(|fc| fc.dialogue_chars).sum();
        let nar: usize = fcs.iter().map(|fc| fc.narration_chars).sum();
        let cho: usize = fcs.iter().map(|fc| fc.choice_chars).sum();
        let lines: usize = fcs.iter().map(|fc| fc.lines).sum();
        let share_pct = ((100.0 * chars as f64 / total_chars as f64) * 10.0).round() / 10.0;

        let mut combined_spk = SpeakerTally::default();
        for fc in &fcs {
            if let Some(sc) = speaker_counts_by_file.get(&fc.source_file) {
                combined_spk.merge_from(sc);
            }
        }
        let top_speakers = combined_spk.top_n(3);
        let is_extra = fcs.iter().all(|fc| fc.is_extra);

        results.push(GroupCount {
            group_name: gname,
            files: fcs.len(),
            chars,
            dialogue_chars: dlg,
            narration_chars: nar,
            choice_chars: cho,
            lines,
            share_pct,
            top_speakers,
            is_extra,
        });
    }

    results.sort_by(|a, b| {
        b.chars
            .cmp(&a.chars)
            .then_with(|| a.group_name.cmp(&b.group_name))
    });
    results
}

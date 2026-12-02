use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use crate::models::{
    CountProfile, CountReport, FileCount, ParseResult, SampleCounted, SampleSkipped, UnitKind,
};
use crate::utils::grouping::{group_file_counts, normalize_speaker_name, SpeakerTally};

static FURIGANA_BAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[｜|]([^《》\r\n]+?)《[^《》\r\n]+?》").expect("valid bar ruby regex"));

static FURIGANA_BRACKET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[([^/\[\]\r\n]+?)/([\u{3041}-\u{3096}\u{30A1}-\u{30F6}\u{30FC}\u{FF66}-\u{FF9F}\s]+?)\]")
        .expect("valid bracket ruby regex")
});

const WHOLE_LINE_QUOTES: &[(char, char)] = &[('『', '』'), ('（', '）'), ('“', '”')];

/// Return `true` if `ch` is a CJK ideograph or kanji-like iteration/mark character.
#[inline]
pub fn is_kanji(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x3005..=0x3007
            | 0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2EBEF
            | 0x30000..=0x323AF
    )
}

/// Return `true` if `ch` is Hiragana, Katakana, Halfwidth Katakana, or iteration kana.
#[inline]
pub fn is_kana(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x3041..=0x3096
            | 0x309D..=0x309F
            | 0x30A1..=0x30FA
            | 0x30FC..=0x30FF
            | 0xFF66..=0xFF9F
            | 0x31F0..=0x31FF
    )
}

/// Return `true` if `ch` is a countable Japanese character (kanji or kana).
#[inline]
pub fn is_jp_char(ch: char) -> bool {
    is_kanji(ch) || is_kana(ch)
}

/// Return `true` if `text` contains at least one Japanese character.
#[inline]
pub fn has_japanese(text: &str) -> bool {
    text.chars().any(is_jp_char)
}

/// Strip common inline furigana notations while keeping the base text.
pub fn strip_common_ruby(text: &str) -> Cow<'_, str> {
    if text.is_empty() {
        return Cow::Borrowed("");
    }
    let has_bar = text.contains('｜') || text.contains('|');
    let has_bracket = text.contains('[') && text.contains('/');
    if !has_bar && !has_bracket {
        return Cow::Borrowed(text);
    }
    let mut cur = if has_bar {
        FURIGANA_BAR_RE.replace_all(text, "$1").into_owned()
    } else {
        text.to_string()
    };
    if has_bracket && cur.contains('[') && cur.contains('/') {
        cur = FURIGANA_BRACKET_RE.replace_all(&cur, "$1").into_owned();
    }
    Cow::Owned(cur)
}

/// Classify a story text line as `UnitKind::Dialogue` or `UnitKind::Narration`.
pub fn classify_text_kind(
    text: &str,
    speaker: Option<&str>,
    has_speaker: bool,
) -> UnitKind {
    if has_speaker || speaker.is_some_and(|s| !s.trim().is_empty()) {
        return UnitKind::Dialogue;
    }
    let s = text.trim();
    if s.is_empty() {
        return UnitKind::Narration;
    }
    if s.starts_with('「') && (!s.contains('」') || s.ends_with('」')) {
        return UnitKind::Dialogue;
    }
    for &(open_q, close_q) in WHOLE_LINE_QUOTES {
        if s.starts_with(open_q) && s.ends_with(close_q) {
            return UnitKind::Dialogue;
        }
    }
    UnitKind::Narration
}

/// Count characters in a single normalized text string under the given profile.
pub fn count_chars_in_text(text: &str, profile: CountProfile, include_alnum: bool) -> usize {
    if text.is_empty() {
        return 0;
    }
    match profile {
        CountProfile::Raw => text.chars().filter(|c| !c.is_whitespace()).count(),
        CountProfile::Default | CountProfile::WithSpeakers => {
            if include_alnum {
                text.chars()
                    .filter(|&c| is_jp_char(c) || c.is_alphanumeric())
                    .count()
            } else {
                text.chars().filter(|&c| is_jp_char(c)).count()
            }
        }
    }
}

#[derive(Default)]
struct FileAccum {
    chars: usize,
    dialogue_chars: usize,
    narration_chars: usize,
    choice_chars: usize,
    speaker_chars: usize,
    lines: usize,
    is_extra: bool,
}

/// Compact unique-kanji tracker backed by an 8 KB BMP bitset (`U+0000..=U+FFFF`)
/// plus a small sorted fallback vector for non-BMP CJK Extension B+ ideographs.
struct KanjiSet {
    bmp: Box<[u64; 1024]>,
    non_bmp: Vec<u32>,
    count: usize,
}

impl KanjiSet {
    fn new() -> Self {
        Self {
            bmp: vec![0u64; 1024]
                .into_boxed_slice()
                .try_into()
                .expect("1024-word BMP bitset"),
            non_bmp: Vec::new(),
            count: 0,
        }
    }

    #[inline]
    fn insert(&mut self, ch: char) {
        let cp = ch as u32;
        if cp < 0x1_0000 {
            let word_idx = (cp >> 6) as usize;
            let bit = 1u64 << (cp & 63);
            let word = &mut self.bmp[word_idx];
            if (*word & bit) == 0 {
                *word |= bit;
                self.count += 1;
            }
        } else if !self.non_bmp.contains(&cp) {
            self.non_bmp.push(cp);
            self.count += 1;
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.count
    }
}

/// Aggregate normalized `ScriptUnit` entries into a canonical `CountReport`.
#[allow(clippy::too_many_arguments)]
pub fn count_parse_result(
    result: &ParseResult,
    engine_id: &str,
    engine_name: &str,
    input_path: &str,
    profile: CountProfile,
    include_extra: bool,
    include_alnum: bool,
    sample_size: usize,
) -> CountReport {
    let allow_speaker = profile == CountProfile::WithSpeakers;

    let mut main_chars = 0usize;
    let mut extra_chars = 0usize;
    let mut dialogue_chars = 0usize;
    let mut narration_chars = 0usize;
    let mut choice_chars = 0usize;
    let mut speaker_chars = 0usize;
    let mut line_count = 0usize;
    let mut kanji_set = KanjiSet::new();

    let mut per_file: HashMap<String, FileAccum> = HashMap::new();
    let mut sample_counted: Vec<SampleCounted> = Vec::new();
    let mut sample_skipped: Vec<SampleSkipped> = Vec::new();
    let mut dialogue_speakers: HashMap<String, SpeakerTally> = HashMap::new();
    let mut fallback_speakers: HashMap<String, SpeakerTally> = HashMap::new();

    for unit in &result.units {
        if unit.language != "ja" {
            continue;
        }
        if unit.kind == UnitKind::Speaker && (include_extra || !unit.is_extra) {
            let spk = normalize_speaker_name(Some(&unit.text));
            if !spk.is_empty() {
                fallback_speakers
                    .entry(unit.source_file.clone())
                    .or_default()
                    .add(&spk, 1);
            }
        }
        let allowed = matches!(
            unit.kind,
            UnitKind::Dialogue | UnitKind::Narration | UnitKind::Choice
        ) || (allow_speaker && unit.kind == UnitKind::Speaker);
        if !allowed {
            continue;
        }

        let cleaned = strip_common_ruby(&unit.text);
        let n = count_chars_in_text(&cleaned, profile, include_alnum);
        if n == 0 {
            continue;
        }

        if unit.kind == UnitKind::Dialogue && (include_extra || !unit.is_extra) {
            if let Some(raw_spk) = &unit.speaker {
                let spk = normalize_speaker_name(Some(raw_spk));
                if !spk.is_empty() {
                    dialogue_speakers
                        .entry(unit.source_file.clone())
                        .or_default()
                        .add(&spk, 1);
                }
            }
        }

        if unit.is_extra {
            extra_chars += n;
        } else {
            main_chars += n;
        }

        let fstats = per_file.entry(unit.source_file.clone()).or_default();
        fstats.is_extra = fstats.is_extra || unit.is_extra;
        fstats.chars += n;
        fstats.lines += 1;
        match unit.kind {
            UnitKind::Dialogue => fstats.dialogue_chars += n,
            UnitKind::Narration => fstats.narration_chars += n,
            UnitKind::Choice => fstats.choice_chars += n,
            UnitKind::Speaker => fstats.speaker_chars += n,
            _ => {}
        }

        if unit.is_extra && !include_extra {
            continue;
        }

        line_count += 1;
        match unit.kind {
            UnitKind::Dialogue => dialogue_chars += n,
            UnitKind::Narration => narration_chars += n,
            UnitKind::Choice => choice_chars += n,
            UnitKind::Speaker => speaker_chars += n,
            _ => {}
        }

        for ch in cleaned.chars() {
            if is_kanji(ch) {
                kanji_set.insert(ch);
            }
        }

        if sample_size > 0 && sample_counted.len() < sample_size {
            sample_counted.push(SampleCounted {
                file: unit.source_file.clone(),
                kind: unit.kind,
                text: cleaned.into_owned(),
                speaker: unit.speaker.clone().filter(|s| !s.is_empty()),
            });
        }
    }

    let mut skipped_jp_count = 0usize;
    for sk in &result.skipped {
        if !has_japanese(&sk.text) {
            continue;
        }
        skipped_jp_count += 1;
        if sample_size > 0 && sample_skipped.len() < sample_size {
            sample_skipped.push(SampleSkipped {
                file: sk.source_file.clone(),
                reason: sk.reason.clone(),
                text: sk.text.clone(),
            });
        }
    }

    let mut file_counts: Vec<FileCount> = per_file
        .into_iter()
        .map(|(source_file, stats)| FileCount {
            source_file,
            chars: stats.chars,
            dialogue_chars: stats.dialogue_chars,
            narration_chars: stats.narration_chars,
            choice_chars: stats.choice_chars,
            speaker_chars: stats.speaker_chars,
            lines: stats.lines,
            is_extra: stats.is_extra,
        })
        .collect();

    file_counts.sort_by(|a, b| {
        b.chars
            .cmp(&a.chars)
            .then_with(|| a.source_file.cmp(&b.source_file))
    });

    let mut speaker_counts_by_file: HashMap<String, SpeakerTally> = HashMap::new();
    for fc in &file_counts {
        if let Some(ds) = dialogue_speakers.remove(&fc.source_file) {
            if !ds.is_empty() {
                speaker_counts_by_file.insert(fc.source_file.clone(), ds);
                continue;
            }
        }
        if let Some(fs) = fallback_speakers.remove(&fc.source_file) {
            if !fs.is_empty() {
                speaker_counts_by_file.insert(fc.source_file.clone(), fs);
            }
        }
    }

    let group_counts = group_file_counts(&file_counts, &speaker_counts_by_file, include_extra);

    let total_chars = if include_extra {
        main_chars + extra_chars
    } else {
        main_chars
    };

    CountReport {
        engine_id: engine_id.to_string(),
        engine_name: engine_name.to_string(),
        input_path: input_path.to_string(),
        profile: profile.as_str().to_string(),
        total_chars,
        main_chars,
        extra_chars,
        dialogue_chars,
        narration_chars,
        choice_chars,
        speaker_chars,
        unique_kanji: kanji_set.len(),
        line_count,
        file_counts,
        group_counts,
        warnings: result.warnings.clone(),
        skipped_jp_count,
        sample_counted,
        sample_skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::KanjiSet;

    #[test]
    fn kanji_set_tracks_bmp_and_non_bmp_without_duplicates() {
        let mut ks = KanjiSet::new();
        for ch in ['漢', '字', '々', '漢', '字', '\u{20000}', '\u{20000}', '\u{30000}'] {
            ks.insert(ch);
        }
        assert_eq!(ks.len(), 5);
    }
}

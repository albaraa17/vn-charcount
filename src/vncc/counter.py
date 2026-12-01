"""Canonical Japanese character counter aligned with Jiten / JPDB / TMW rules."""

from __future__ import annotations

from collections import Counter, defaultdict
import re
from typing import Literal

from vncc.models import CountReport, FileCount, ParseResult
from vncc.utils.grouping import group_file_counts, normalize_speaker_name

CountProfile = Literal["default", "with-speakers", "raw"]
VALID_PROFILES: tuple[CountProfile, ...] = ("default", "with-speakers", "raw")

_FURIGANA_BAR_RE = re.compile(r"[｜|]([^《》\r\n]+?)《[^《》\r\n]+?》")
_FURIGANA_BRACKET_RE = re.compile(
    r"\[([^/\[\]\r\n]+?)/([ぁ-ゖァ-ヶーｦ-ﾟ\s]+?)\]"
)
_KANJI_RE = re.compile(
    r"[\u3005-\u3007\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF"
    r"\U00020000-\U0002EBEF\U00030000-\U000323AF]"
)
_JP_CHAR_CLASS = (
    r"\u3005-\u3007\u3041-\u3096\u309D-\u309F\u30A1-\u30FA\u30FC-\u30FF"
    r"\u31F0-\u31FF\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF\uFF66-\uFF9F"
    r"\U00020000-\U0002EBEF\U00030000-\U000323AF"
)
_JP_CHAR_RE = re.compile(f"[{_JP_CHAR_CLASS}]")
_NON_JP_RE = re.compile(f"[^{_JP_CHAR_CLASS}]+")
_NON_JP_OR_ALNUM_RE = re.compile(rf"(?:(?![{_JP_CHAR_CLASS}])[\W_])+")
_WHITESPACE_RE = re.compile(r"\s+")


def is_kanji(ch: str) -> bool:
    """Return True if ch is a CJK ideograph or kanji-like iteration/mark character."""
    cp = ord(ch)
    if cp in (0x3005, 0x3006, 0x3007):  # 々, 〆, 〇
        return True
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0xF900 <= cp <= 0xFAFF)
        or (0x20000 <= cp <= 0x2EBEF)
        or (0x30000 <= cp <= 0x323AF)
    )


def is_kana(ch: str) -> bool:
    """Return True if ch is Hiragana, Katakana, Halfwidth Katakana, or iteration kana."""
    cp = ord(ch)
    return (
        (0x3041 <= cp <= 0x3096)
        or (0x309D <= cp <= 0x309F)
        or (0x30A1 <= cp <= 0x30FA)
        or (0x30FC <= cp <= 0x30FF)
        or (0xFF66 <= cp <= 0xFF9F)
        or (0x31F0 <= cp <= 0x31FF)
    )


def is_jp_char(ch: str) -> bool:
    """Return True if ch is a countable Japanese character (kanji or kana)."""
    return is_kanji(ch) or is_kana(ch)


def has_japanese(text: str) -> bool:
    """Return True if text contains at least one Japanese character."""
    return bool(_JP_CHAR_RE.search(text))


def strip_common_ruby(text: str) -> str:
    """Strip common inline furigana notations while keeping the base text."""
    if not text:
        return ""
    cleaned = _FURIGANA_BAR_RE.sub(r"\1", text)
    cleaned = _FURIGANA_BRACKET_RE.sub(r"\1", cleaned)
    return cleaned


_WHOLE_LINE_QUOTES: tuple[tuple[str, str], ...] = (("『", "』"), ("（", "）"), ("“", "”"))


def classify_text_kind(
    text: str,
    *,
    speaker: str | None = None,
    has_speaker: bool = False,
) -> Literal["dialogue", "narration"]:
    """Classify a story text line as 'dialogue' or 'narration'."""
    if (speaker and speaker.strip()) or has_speaker:
        return "dialogue"
    s = text.strip()
    if not s:
        return "narration"
    if s.startswith("「") and ("」" not in s or s.endswith("」")):
        return "dialogue"
    for open_q, close_q in _WHOLE_LINE_QUOTES:
        if s.startswith(open_q) and s.endswith(close_q):
            return "dialogue"
    return "narration"


def count_chars_in_text(
    text: str,
    *,
    profile: CountProfile = "default",
    include_alnum: bool = True,
) -> int:
    """Count characters in a single normalized text string under the given profile."""
    if not text:
        return 0
    if profile == "raw":
        return len(_WHITESPACE_RE.sub("", text))
    if include_alnum:
        return len(_NON_JP_OR_ALNUM_RE.sub("", text))
    return len(_NON_JP_RE.sub("", text))


def count_parse_result(
    result: ParseResult,
    *,
    engine_id: str,
    engine_name: str,
    input_path: str,
    profile: CountProfile = "default",
    include_extra: bool = False,
    include_alnum: bool = True,
    sample_size: int = 0,
) -> CountReport:
    """Aggregate normalized ScriptUnits into a canonical CountReport."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {VALID_PROFILES}")

    allowed_kinds = {"dialogue", "narration", "choice"}
    if profile == "with-speakers":
        allowed_kinds.add("speaker")

    main_chars = 0
    extra_chars = 0
    dialogue_chars = 0
    narration_chars = 0
    choice_chars = 0
    speaker_chars = 0
    line_count = 0
    kanji_set: set[str] = set()

    per_file: dict[str, dict[str, int | bool]] = defaultdict(
        lambda: {
            "chars": 0,
            "dialogue_chars": 0,
            "narration_chars": 0,
            "choice_chars": 0,
            "speaker_chars": 0,
            "lines": 0,
            "is_extra": False,
        }
    )

    sample_counted: list[dict[str, str]] = []
    sample_skipped: list[dict[str, str]] = []
    dialogue_speakers: dict[str, Counter[str]] = defaultdict(Counter)
    fallback_speakers: dict[str, Counter[str]] = defaultdict(Counter)

    for unit in result.units:
        if unit.language != "ja":
            continue
        if unit.kind == "speaker" and (include_extra or not unit.is_extra):
            spk = normalize_speaker_name(unit.text)
            if spk:
                fallback_speakers[unit.source_file][spk] += 1
        if unit.kind not in allowed_kinds:
            continue

        cleaned = strip_common_ruby(unit.text)
        n = count_chars_in_text(cleaned, profile=profile, include_alnum=include_alnum)
        if n <= 0:
            continue

        if unit.kind == "dialogue" and unit.speaker and (include_extra or not unit.is_extra):
            spk = normalize_speaker_name(unit.speaker)
            if spk:
                dialogue_speakers[unit.source_file][spk] += 1

        if unit.is_extra:
            extra_chars += n
        else:
            main_chars += n

        fstats = per_file[unit.source_file]
        fstats["is_extra"] = bool(fstats["is_extra"] or unit.is_extra)
        fstats["chars"] = int(fstats["chars"]) + n
        fstats["lines"] = int(fstats["lines"]) + 1
        if unit.kind == "dialogue":
            fstats["dialogue_chars"] = int(fstats["dialogue_chars"]) + n
        elif unit.kind == "narration":
            fstats["narration_chars"] = int(fstats["narration_chars"]) + n
        elif unit.kind == "choice":
            fstats["choice_chars"] = int(fstats["choice_chars"]) + n
        elif unit.kind == "speaker":
            fstats["speaker_chars"] = int(fstats["speaker_chars"]) + n

        if unit.is_extra and not include_extra:
            continue

        line_count += 1
        if unit.kind == "dialogue":
            dialogue_chars += n
        elif unit.kind == "narration":
            narration_chars += n
        elif unit.kind == "choice":
            choice_chars += n
        elif unit.kind == "speaker":
            speaker_chars += n

        kanji_set.update(_KANJI_RE.findall(cleaned))

        if sample_size > 0 and len(sample_counted) < sample_size:
            entry = {
                "file": unit.source_file,
                "kind": unit.kind,
                "text": cleaned,
            }
            if unit.speaker:
                entry["speaker"] = unit.speaker
            sample_counted.append(entry)

    skipped_jp_count = 0
    for sk in result.skipped:
        if not has_japanese(sk.text):
            continue
        skipped_jp_count += 1
        if sample_size > 0 and len(sample_skipped) < sample_size:
            sample_skipped.append(
                {
                    "file": sk.source_file,
                    "reason": sk.reason,
                    "text": sk.text,
                }
            )

    file_counts = [
        FileCount(
            source_file=fname,
            chars=int(stats["chars"]),
            dialogue_chars=int(stats["dialogue_chars"]),
            narration_chars=int(stats["narration_chars"]),
            choice_chars=int(stats["choice_chars"]),
            speaker_chars=int(stats["speaker_chars"]),
            lines=int(stats["lines"]),
            is_extra=bool(stats["is_extra"]),
        )
        for fname, stats in sorted(
            per_file.items(), key=lambda item: (-int(item[1]["chars"]), item[0])
        )
    ]

    speaker_counts_by_file = {
        fc.source_file: dialogue_speakers[fc.source_file] or fallback_speakers[fc.source_file]
        for fc in file_counts
        if dialogue_speakers.get(fc.source_file) or fallback_speakers.get(fc.source_file)
    }
    group_counts = group_file_counts(
        file_counts,
        speaker_counts_by_file,
        include_extra=include_extra,
    )

    total_chars = main_chars + extra_chars if include_extra else main_chars

    return CountReport(
        engine_id=engine_id,
        engine_name=engine_name,
        input_path=input_path,
        profile=profile,
        total_chars=total_chars,
        main_chars=main_chars,
        extra_chars=extra_chars,
        dialogue_chars=dialogue_chars,
        narration_chars=narration_chars,
        choice_chars=choice_chars,
        speaker_chars=speaker_chars,
        unique_kanji=len(kanji_set),
        line_count=line_count,
        file_counts=file_counts,
        group_counts=group_counts,
        warnings=list(result.warnings),
        skipped_jp_count=skipped_jp_count,
        sample_counted=sample_counted,
        sample_skipped=sample_skipped,
    )

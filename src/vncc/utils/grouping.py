"""Heuristic per-route / per-section script grouping and dominant-speaker hints."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
import re

from vncc.models import FileCount, GroupCount

_COMPOUND_SCRIPT_EXTS = (".txt.scn", ".scn.json", ".psb.json", ".dat.csv")
_SCRIPT_EXTS = frozenset(
    {
        ".ast",
        ".bgi",
        ".cst",
        ".csv",
        ".dat",
        ".isf",
        ".json",
        ".ks",
        ".mjo",
        ".psb",
        ".rpy",
        ".s",
        ".scn",
        ".ss",
        ".txt",
        ".ws2",
        ".ybn",
    }
)
_WORD_CHAR_RE = re.compile(r"[A-Za-z\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]")
_DAY_THEN_ROUTE_RE = re.compile(
    r"^[A-Za-z]{1,3}\d+[_-]+([A-Za-z\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]+)"
)
_ALPHA_PREFIX_RE = re.compile(r"^([A-Za-z\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]+)")
_PREFIX_DIGITS_RE = re.compile(
    r"^([A-Za-z\u3040-\u309f\u30a0-\u30ff\u4e00-\u9fff]+?)(\d{4,})(?:$|[_-])"
)
_BRACKET_STRIP = " \t\u3000【】[]「」『』()"
_NOISE_SPEAKER_CHARS = frozenset({"?", "？", "・", "…", " ", "\u3000"})


def normalize_speaker_name(raw: str | None) -> str:
    """Clean bracketed/voice-annotated speaker labels into display names."""
    if not raw:
        return ""
    cleaned = raw.split("@", 1)[0].split("＠", 1)[0].strip(_BRACKET_STRIP)
    if not cleaned or all(ch in _NOISE_SPEAKER_CHARS for ch in cleaned):
        return ""
    return cleaned


def _strip_script_ext(filename: str) -> str:
    low = filename.lower()
    for ext in _COMPOUND_SCRIPT_EXTS:
        if low.endswith(ext):
            return filename[: -len(ext)]
    dot = filename.rfind(".")
    if dot > 0 and filename[dot:].lower() in _SCRIPT_EXTS:
        return filename[:dot]
    return filename


def _decompose_paths(file_counts: Sequence[FileCount]) -> list[tuple[FileCount, str, str]]:
    """Strip common leading directory segments and extensions -> ``(fc, rel_dir, stem)``."""
    split_dirs = []
    filenames = []
    for fc in file_counts:
        norm = fc.source_file.replace("\\", "/")
        parts = [p for p in norm.split("/") if p]
        dirs = parts[:-1] if len(parts) > 1 else []
        split_dirs.append(dirs)
        filenames.append(parts[-1] if parts else norm)

    common_len = 0
    if split_dirs:
        min_dirs = min(len(d) for d in split_dirs)
        for idx in range(min_dirs):
            seg = split_dirs[0][idx]
            if all(d[idx] == seg for d in split_dirs):
                common_len += 1
            else:
                break

    return [
        (fc, "/".join(dirs[common_len:]), _strip_script_ext(fname))
        for fc, dirs, fname in zip(file_counts, split_dirs, filenames, strict=True)
    ]


def _format_label(rel_dir: str, base: str, is_prefix: bool) -> str:
    label = f"{base}*" if (is_prefix and base and not base.endswith("*")) else base
    if rel_dir and label:
        return f"{rel_dir}/{label}"
    return rel_dir or label or "(root)"


def _strategy_second_token_alpha(
    entries: Sequence[tuple[FileCount, str, str]],
) -> dict[str, list[FileCount]] | None:
    matched = sum(1 for _, _, stem in entries if _DAY_THEN_ROUTE_RE.match(stem))
    if matched / len(entries) < 0.50:
        return None
    groups: dict[str, list[FileCount]] = defaultdict(list)
    for fc, rel_dir, stem in entries:
        m = _DAY_THEN_ROUTE_RE.match(stem)
        if m:
            key = _format_label(rel_dir, m.group(1), is_prefix=True)
        else:
            m_alpha = _ALPHA_PREFIX_RE.match(stem)
            if m_alpha and not any(ch.isdigit() for ch in stem[: m_alpha.end()]):
                base = m_alpha.group(1)
                key = _format_label(rel_dir, base, is_prefix=len(base) < len(stem))
            else:
                key = rel_dir or stem
        groups[key].append(fc)
    return groups


def _strategy_delimiter_prefix(
    entries: Sequence[tuple[FileCount, str, str]],
) -> dict[str, list[FileCount]] | None:
    first_toks: list[str] = []
    split_rows: list[tuple[FileCount, str, str, list[str]]] = []
    valid_tokens = 0
    for fc, rel_dir, stem in entries:
        parts = [p for p in re.split(r"[_-]+", stem) if p]
        tok0 = parts[0] if len(parts) >= 2 else ""
        has_valid_tok0 = bool(tok0 and not any(ch.isdigit() for ch in tok0) and _WORD_CHAR_RE.search(tok0))
        if has_valid_tok0:
            valid_tokens += 1
            first_toks.append(tok0)
        split_rows.append((fc, rel_dir, stem, parts if has_valid_tok0 else []))

    if valid_tokens / len(entries) < 0.50:
        return None

    # If one leading word covers >=75% of files (e.g. route_a_01 / route_b_01), include sub-token 1.
    extend_common = False
    common_tok = ""
    if first_toks:
        top_tok, top_cnt = Counter(first_toks).most_common(1)[0]
        if top_cnt / len(entries) >= 0.75:
            extend_common = True
            common_tok = top_tok

    groups: dict[str, list[FileCount]] = defaultdict(list)
    for fc, rel_dir, stem, parts in split_rows:
        if parts:
            key_base = parts[0]
            if (
                extend_common
                and parts[0] == common_tok
                and len(parts) >= 3
                and not any(ch.isdigit() for ch in parts[1])
                and _WORD_CHAR_RE.search(parts[1])
            ):
                key_base = f"{parts[0]}_{parts[1]}"
            groups[_format_label(rel_dir, key_base, is_prefix=False)].append(fc)
        else:
            m_alpha = _ALPHA_PREFIX_RE.match(stem)
            base = m_alpha.group(1) if m_alpha else (rel_dir or stem)
            groups[
                _format_label(rel_dir, base, is_prefix=bool(m_alpha and len(base) < len(stem)))
            ].append(fc)
    return groups


def _strategy_alpha_prefix(
    entries: Sequence[tuple[FileCount, str, str]],
) -> dict[str, list[FileCount]] | None:
    groups: dict[str, list[FileCount]] = defaultdict(list)
    for fc, rel_dir, stem in entries:
        m = _ALPHA_PREFIX_RE.match(stem)
        if m:
            base = m.group(1)
            key = _format_label(rel_dir, base, is_prefix=len(base) < len(stem))
        else:
            key = rel_dir or stem
        groups[key].append(fc)
    return groups


def _strategy_prefix_plus_digit(
    entries: Sequence[tuple[FileCount, str, str]],
) -> dict[str, list[FileCount]] | None:
    prefixes: list[str] = []
    for _, _, stem in entries:
        m = _PREFIX_DIGITS_RE.match(stem)
        if m:
            prefixes.append(m.group(1))
    if not prefixes:
        return None
    top_prefix, top_count = Counter(prefixes).most_common(1)[0]
    if top_count / len(entries) < 0.80:
        return None

    groups: dict[str, list[FileCount]] = defaultdict(list)
    for fc, rel_dir, stem in entries:
        m = _PREFIX_DIGITS_RE.match(stem)
        if m and m.group(1) == top_prefix:
            base = f"{m.group(1)}{m.group(2)[0]}"
            key = _format_label(rel_dir, base, is_prefix=True)
        else:
            key = rel_dir or stem
        groups[key].append(fc)
    return groups


def _strategy_folder_only(
    entries: Sequence[tuple[FileCount, str, str]],
) -> dict[str, list[FileCount]] | None:
    groups: dict[str, list[FileCount]] = defaultdict(list)
    for fc, rel_dir, _ in entries:
        groups[rel_dir or "(root)"].append(fc)
    if not (2 <= len(groups) <= 25):
        return None
    return groups


_STRATEGIES: tuple[
    Callable[[Sequence[tuple[FileCount, str, str]]], dict[str, list[FileCount]] | None], ...
] = (
    _strategy_second_token_alpha,
    _strategy_delimiter_prefix,
    _strategy_alpha_prefix,
    _strategy_prefix_plus_digit,
    _strategy_folder_only,
)


def _is_valid_partition(
    groups: dict[str, list[FileCount]],
    total_files: int,
    total_chars: int,
) -> bool:
    num_groups = len(groups)
    max_groups = max(30, total_files // 2)
    if num_groups < 2 or num_groups > max_groups or total_chars <= 0:
        return False
    non_zero_groups = sum(1 for fcs in groups.values() if sum(fc.chars for fc in fcs) > 0)
    if non_zero_groups < 2:
        return False
    top_chars = max(sum(fc.chars for fc in fcs) for fcs in groups.values())
    if top_chars / total_chars > 0.99:
        return False
    multi_files = sum(len(fcs) for fcs in groups.values() if len(fcs) >= 2)
    if total_files >= 4 and (multi_files / total_files) < 0.50:
        return False
    return True


def group_file_counts(
    file_counts: Sequence[FileCount],
    speaker_counts_by_file: Mapping[str, Counter[str]] | None = None,
    *,
    include_extra: bool = False,
) -> list[GroupCount]:
    """Heuristically cluster per-file counts into estimated routes/sections."""
    active = [fc for fc in file_counts if include_extra or not fc.is_extra]
    if len(active) <= 1:
        return []

    total_chars = sum(fc.chars for fc in active)
    if total_chars <= 0:
        return []

    entries = _decompose_paths(active)
    chosen: dict[str, list[FileCount]] | None = None
    for strategy in _STRATEGIES:
        candidate = strategy(entries)
        if candidate is not None and _is_valid_partition(candidate, len(active), total_chars):
            chosen = candidate
            break

    if chosen is None:
        return []

    results: list[GroupCount] = []
    for gname, fcs in chosen.items():
        chars = sum(fc.chars for fc in fcs)
        dlg = sum(fc.dialogue_chars for fc in fcs)
        nar = sum(fc.narration_chars for fc in fcs)
        cho = sum(fc.choice_chars for fc in fcs)
        lines = sum(fc.lines for fc in fcs)
        share_pct = round(100.0 * chars / total_chars, 1)

        top_speakers: list[str] = []
        if speaker_counts_by_file:
            combined_spk: Counter[str] = Counter()
            for fc in fcs:
                sc = speaker_counts_by_file.get(fc.source_file)
                if sc:
                    combined_spk.update(sc)
            top_speakers = [name for name, _ in combined_spk.most_common(3)]

        results.append(
            GroupCount(
                group_name=gname,
                files=len(fcs),
                chars=chars,
                dialogue_chars=dlg,
                narration_chars=nar,
                choice_chars=cho,
                lines=lines,
                share_pct=share_pct,
                top_speakers=top_speakers,
                is_extra=all(fc.is_extra for fc in fcs),
            )
        )

    results.sort(key=lambda g: (-g.chars, g.group_name))
    return results

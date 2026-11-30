"""Heuristics for identifying non-story / extra / debug / system script files."""

from __future__ import annotations

import re

_EXTRA_DIR_NAMES = frozenset(
    {
        "debug",
        "test",
        "tests",
        "staff",
        "omake",
        "extra",
        "extras",
        "trial",
        "system",
        "config",
        "macro",
        "macros",
        "init",
        "backup",
        "bak",
        "unused",
        "credits",
        "gallery",
        "sample",
        "samples",
    }
)

_EXTRA_EXACT_STEMS = frozenset(
    {
        "debug",
        "test",
        "tests",
        "sample",
        "samples",
        "staff",
        "staffroll",
        "omake",
        "extra",
        "trial",
        "system",
        "config",
        "macro",
        "macros",
        "init",
        "initialize",
        "first",
        "title",
        "ending",
        "credits",
        "credit",
        "backup",
        "bak",
        "unused",
        "cgmode",
        "bgmmode",
        "scenemode",
        "soundmode",
        "replay",
        "tips",
        "glossary",
        "atogaki",
    }
)

_TOKEN_PREFIX_RE = re.compile(
    r"^(?:"
    r"debug|test|sample|staff|staffroll|omake|trial|config|macro|macros|init|"
    r"credits|backup|unused|bak|sys|atogaki"
    r")(?:[_\-.\d].*)?$",
    re.IGNORECASE,
)

_TOKEN_SUFFIX_RE = re.compile(
    r"^.*[_\-.\d](?:"
    r"debug|test|sample|staff|staffroll|omake|trial|config|macro|macros|init|"
    r"credits|backup|unused|bak|system|title|ending|atogaki"
    r")(?:\d*)?$",
    re.IGNORECASE,
)

_JP_EXTRA_SUBSTRINGS = ("あとがき", "台本", "タグ付き")

_SYSTEM_COMPOUND_RE = re.compile(
    r"^system(?:[_\-.](?:menu|init|config|msg|ui|save|load|voice|sound|font))?$",
    re.IGNORECASE,
)


def is_extra_script(rel_path: str) -> bool:
    """Return True if a relative script path looks like system/debug/omake/unused content."""
    normalized = rel_path.replace("\\", "/").strip("/")
    if not normalized:
        return False
    parts = [p for p in normalized.split("/") if p]
    dirs = parts[:-1]
    filename = parts[-1]

    for d in dirs:
        if d.lower() in _EXTRA_DIR_NAMES:
            return True

    stem = filename
    for ext in (".dat.csv", ".scn.json", ".psb.json"):
        if stem.lower().endswith(ext):
            stem = stem[: -len(ext)]
            break
    else:
        if "." in stem:
            stem = stem.rsplit(".", 1)[0]

    low_stem = stem.lower()
    if low_stem in _EXTRA_EXACT_STEMS:
        return True
    if _SYSTEM_COMPOUND_RE.match(low_stem):
        return True
    if _TOKEN_PREFIX_RE.match(low_stem) or _TOKEN_SUFFIX_RE.match(low_stem):
        return True
    if any(sub in stem for sub in _JP_EXTRA_SUBSTRINGS):
        return True
    return False

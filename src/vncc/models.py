"""Shared data models and exceptions for vn-charcount."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

UnitKind = Literal["dialogue", "narration", "choice", "speaker", "ui", "other"]


class ExtractionError(RuntimeError):
    """Raised when an archive cannot be unpacked automatically."""


@dataclass(slots=True)
class ToolStatus:
    name: str
    available: bool
    path: str | None = None
    note: str = ""


@dataclass(slots=True)
class DetectResult:
    engine_id: str
    display_name: str
    confidence: float
    reason: str
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScriptUnit:
    source_file: str
    kind: UnitKind
    text: str
    speaker: str | None = None
    language: str = "ja"
    is_extra: bool = False


@dataclass(slots=True)
class SkippedUnit:
    source_file: str
    text: str
    reason: str


@dataclass(slots=True)
class ParseResult:
    units: list[ScriptUnit] = field(default_factory=list)
    skipped: list[SkippedUnit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class FileCount:
    source_file: str
    chars: int
    dialogue_chars: int
    narration_chars: int
    choice_chars: int
    speaker_chars: int
    lines: int
    is_extra: bool = False


@dataclass(slots=True)
class GroupCount:
    group_name: str
    files: int
    chars: int
    dialogue_chars: int
    narration_chars: int
    choice_chars: int
    lines: int
    share_pct: float
    top_speakers: list[str] = field(default_factory=list)
    is_extra: bool = False


@dataclass(slots=True)
class CountReport:
    engine_id: str
    engine_name: str
    input_path: str
    profile: str
    total_chars: int
    main_chars: int
    extra_chars: int
    dialogue_chars: int
    narration_chars: int
    choice_chars: int
    speaker_chars: int
    unique_kanji: int
    line_count: int
    file_counts: list[FileCount] = field(default_factory=list)
    group_counts: list[GroupCount] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped_jp_count: int = 0
    sample_counted: list[dict[str, str]] = field(default_factory=list)
    sample_skipped: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

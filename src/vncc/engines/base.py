"""Abstract base class for VN engine plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from vncc.models import DetectResult, ParseResult, ToolStatus
from vncc.utils.scan import ScanContext


class EnginePlugin(ABC):
    """Contract implemented by every Visual Novel engine backend."""

    engine_id: str
    display_name: str

    @abstractmethod
    def detect(self, ctx: ScanContext) -> DetectResult | None:
        """Inspect a game directory (file layout + PE metadata) without extracting."""

    def can_parse_extracted(self, script_dir: Path) -> bool:
        """Return True if this plugin recognizes an already-extracted script folder."""
        return False

    @abstractmethod
    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        """Unpack archives into work_dir and return the directory containing scripts."""

    @abstractmethod
    def parse(self, script_dir: Path) -> ParseResult:
        """Parse extracted scripts into normalized ScriptUnits."""

    def check_tools(self) -> list[ToolStatus]:
        """Report availability of optional/external tools required by this plugin."""
        return []

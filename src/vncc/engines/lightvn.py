"""Light.vn plugin (.mcdat detector + Light.vn script .txt parser)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil

from vncc.counter import has_japanese
from vncc.engines.base import EnginePlugin
from vncc.models import DetectResult, ExtractionError, ParseResult, ScriptUnit, SkippedUnit
from vncc.utils.encoding import read_text_file
from vncc.utils.extra import is_extra_script
from vncc.utils.scan import ScanContext

_LIGHTVN_SPEAKER_QUOTE_RE = re.compile(r"^([^\s「『（]{1,20})(「.*|『.*)$")
_LIGHTVN_CMD_PREFIXES = (
    "~",
    "bg ",
    "bgm ",
    "se ",
    "chara ",
    "wait ",
    "fade",
    "jump ",
    "call ",
    "label ",
    "var ",
    "if ",
)


class LightVnPlugin(EnginePlugin):
    engine_id = "lightvn"
    display_name = "Light.vn"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        mcdats = ctx.find_by_ext(".mcdat")
        has_light_exe = ctx.has_name("LightTests.exe") or bool(
            ctx.find_pe_markers([b"Light.vn", b"LightVN"])
        )
        if mcdats and has_light_exe:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.94,
                reason="Found Light.vn runtime and .mcdat archives",
                warnings=[
                    "Light.vn .mcdat archives are encrypted; unpack Data/Scripts externally and pass --from-extracted."
                ],
            )
        if ctx.glob_rel("data/scripts/*.txt") and has_light_exe:
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.92,
                reason="Found Light.vn runtime with loose Data/Scripts/*.txt",
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        for p in sorted(script_dir.rglob("*.txt"))[:15]:
            try:
                lines = read_text_file(p).splitlines()[:40]
            except OSError:
                continue
            has_cmd = any(l.lstrip().startswith(("~", "chara ", "bg ")) for l in lines)
            if has_cmd and any(has_japanese(l) for l in lines):
                return True
        return False

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        ctx = ScanContext(game_dir)
        scripts = ctx.glob_rel("data/scripts/*.txt") or ctx.glob_rel("data/scripts/**/*.txt")
        if scripts:
            for p in scripts:
                dst = work_dir / p.relative_to(ctx.root)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
            return work_dir

        raise ExtractionError(
            "Light.vn .mcdat archives are encrypted; unpack Data/Scripts externally and pass --from-extracted."
        )

    def parse(self, script_dir: Path) -> ParseResult:
        txt_files = sorted(script_dir.rglob("*.txt"))
        if not txt_files:
            return ParseResult(warnings=[f"No Light.vn .txt scripts found in {script_dir}"])

        units: list[ScriptUnit] = []
        skipped: list[SkippedUnit] = []

        for p in txt_files:
            rel = p.relative_to(script_dir).as_posix()
            extra = is_extra_script(rel)
            content = read_text_file(p)
            for raw_line in content.splitlines():
                line = raw_line.strip()
                if not line or line.startswith((";", "//", "#")):
                    continue
                if line.lower().startswith(_LIGHTVN_CMD_PREFIXES):
                    if line.lower().startswith(("~choice", "~select")) and has_japanese(line):
                        for opt in re.findall(r'"([^"]+)"', line):
                            if has_japanese(opt):
                                units.append(
                                    ScriptUnit(
                                        source_file=rel, kind="choice", text=opt, is_extra=extra
                                    )
                                )
                    elif has_japanese(line):
                        skipped.append(
                            SkippedUnit(source_file=rel, text=line, reason="lightvn_cmd")
                        )
                    continue

                m_sq = _LIGHTVN_SPEAKER_QUOTE_RE.match(line)
                if m_sq:
                    spk = m_sq.group(1).strip()
                    dlg = m_sq.group(2).strip()
                    units.append(
                        ScriptUnit(
                            source_file=rel, kind="speaker", text=spk, speaker=spk, is_extra=extra
                        )
                    )
                    if has_japanese(dlg):
                        units.append(
                            ScriptUnit(
                                source_file=rel,
                                kind="dialogue",
                                text=dlg,
                                speaker=spk,
                                is_extra=extra,
                            )
                        )
                    continue

                if has_japanese(line):
                    kind = "dialogue" if line.startswith(("「", "『")) else "narration"
                    units.append(
                        ScriptUnit(source_file=rel, kind=kind, text=line, is_extra=extra)  # type: ignore[arg-type]
                    )

        return ParseResult(units=units, skipped=skipped)

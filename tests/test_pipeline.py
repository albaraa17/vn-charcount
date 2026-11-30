"""Integration tests for ScanContext, engine registry, pipeline, and CLI."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from typer.testing import CliRunner

from vncc.cli import app
from vncc.detector import detect_engines
from vncc.engines import EnginePlugin, register_engine, unregister_engine
from vncc.models import DetectResult, ParseResult, ScriptUnit
from vncc.pipeline import run_count
from vncc.utils.scan import ScanContext


class _DummyPlugin(EnginePlugin):
    engine_id = "_test_dummy"
    display_name = "Test Dummy Engine"

    def detect(self, ctx: ScanContext) -> DetectResult | None:
        if ctx.has_name("dummy.marker"):
            markers = ctx.find_pe_markers([b"DUMMY_ENGINE_MAGIC"])
            note = "PE match" if markers else "Marker match"
            return DetectResult(
                engine_id=self.engine_id,
                display_name=self.display_name,
                confidence=0.99,
                reason=note,
            )
        return None

    def can_parse_extracted(self, script_dir: Path) -> bool:
        return any(script_dir.glob("*.dummy"))

    def extract(self, game_dir: Path, work_dir: Path) -> Path:
        for src in game_dir.glob("*.dummy"):
            (work_dir / src.name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        return work_dir

    def parse(self, script_dir: Path) -> ParseResult:
        units: list[ScriptUnit] = []
        for p in sorted(script_dir.glob("*.dummy")):
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    units.append(ScriptUnit(source_file=p.name, kind="dialogue", text=line.strip()))
        return ParseResult(units=units)


class PipelineAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        register_engine(_DummyPlugin())

    def tearDown(self) -> None:
        unregister_engine("_test_dummy")

    def test_scan_context_and_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dummy.marker").write_text("ok", encoding="utf-8")
            (root / "game.exe").write_bytes(b"MZ" + b"\x00" * 32 + b"DUMMY_ENGINE_MAGIC")
            (root / "scene1.dummy").write_text("「こんにちは！」\n元気ですか？\n", encoding="utf-8")

            matches = detect_engines(root)
            self.assertTrue(matches)
            self.assertEqual(matches[0].engine_id, "_test_dummy")
            self.assertEqual(matches[0].reason, "PE match")

            report = run_count(root)
            self.assertEqual(report.engine_id, "_test_dummy")
            # こんにちは (5) + 元気ですか (5) = 10
            self.assertEqual(report.total_chars, 10)

            report_ext = run_count(root, from_extracted=True)
            self.assertEqual(report_ext.total_chars, 10)

            runner = CliRunner()
            json_path = root / "out.json"
            res = runner.invoke(app, ["count", str(root), "--json", str(json_path)])
            self.assertEqual(res.exit_code, 0, res.output)
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_chars"], 10)

            det_res = runner.invoke(app, ["detect", str(root)])
            self.assertEqual(det_res.exit_code, 0, det_res.output)
            self.assertIn("_test_dummy", det_res.output)

            doc_res = runner.invoke(app, ["doctor"])
            self.assertEqual(doc_res.exit_code, 0, doc_res.output)


if __name__ == "__main__":
    unittest.main()

"""Qt background worker thread for running VN character counts without freezing the UI."""

from __future__ import annotations

from pathlib import Path
import threading
import time

from PySide6.QtCore import QObject, QThread, Signal

from vncc.gui.logic import CountOptions
from vncc.pipeline import run_count


class CountWorker(QThread):
    """Sequential batch runner executing ``run_count`` in a background Qt thread."""

    job_started = Signal(int)
    job_finished = Signal(int, object, float)
    job_failed = Signal(int, str, float)
    job_cancelled = Signal(int)
    batch_finished = Signal()

    def __init__(
        self,
        jobs: list[tuple[int, Path]],
        options: CountOptions,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._jobs = list(jobs)
        self._options = options
        self._stop_event = threading.Event()

    def request_stop(self) -> None:
        """Signal the worker to stop before starting the next queued VN."""
        self._stop_event.set()

    def run(self) -> None:
        try:
            for job_id, path in self._jobs:
                if self._stop_event.is_set() or self.isInterruptionRequested():
                    self.job_cancelled.emit(job_id)
                    continue

                self.job_started.emit(job_id)
                t0 = time.perf_counter()
                try:
                    report = run_count(
                        path,
                        engine_id=self._options.engine_id,
                        from_extracted=self._options.from_extracted,
                        profile=self._options.profile,
                        include_extra=self._options.include_extra,
                        include_alnum=self._options.include_alnum,
                        sample_size=self._options.sample_size,
                        unpacker=self._options.unpacker,
                    )
                except Exception as exc:
                    elapsed = time.perf_counter() - t0
                    self.job_failed.emit(job_id, str(exc) or exc.__class__.__name__, elapsed)
                else:
                    elapsed = time.perf_counter() - t0
                    self.job_finished.emit(job_id, report, elapsed)
        finally:
            self.batch_finished.emit()

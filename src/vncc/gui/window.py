"""PySide6 desktop main window for vn-charcount."""

from __future__ import annotations

from collections.abc import Sequence
import json
import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QCloseEvent, QDesktopServices, QDragEnterEvent, QDragLeaveEvent, QDropEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vncc.counter import VALID_PROFILES
from vncc.engines import list_engines
from vncc.extractors import VALID_UNPACKERS
from vncc.gui.logic import (
    CountOptions,
    JobRecord,
    discover_child_vn_folders,
    export_reports_csv,
    export_reports_json,
    format_summary_text,
    normalize_dropped_paths,
)
from vncc.gui.worker import CountWorker
from vncc.models import CountReport

COL_FOLDER = 0
COL_STATUS = 1
COL_ENGINE = 2
COL_TOTAL = 3
COL_MAIN = 4
COL_EXTRA = 5
COL_DIALOGUE = 6
COL_NARRATION = 7
COL_CHOICES = 8
COL_KANJI = 9
COL_LINES = 10
COL_TIME = 11

RESULT_COLUMNS = [
    "Folder",
    "Status",
    "Engine",
    "Total Chars",
    "Main",
    "Extra",
    "Dialogue",
    "Narration",
    "Choices",
    "Unique Kanji",
    "Lines",
    "Time",
]

FILE_COLUMNS = [
    "File",
    "Chars",
    "Dialogue",
    "Narration",
    "Choices",
    "Lines",
    "Extra",
]

GROUP_COLUMNS = [
    "Group",
    "Files",
    "Chars",
    "Share",
    "Dialogue",
    "Narration",
    "Lines",
    "Top Speakers",
]

JOB_ID_ROLE = Qt.ItemDataRole.UserRole + 1

DARK_STYLESHEET = """
QMainWindow, QWidget {
    background-color: #14161b;
    color: #e6e9ef;
    font-family: "Segoe UI", "Yu Gothic UI", "Meiryo UI", sans-serif;
    font-size: 10pt;
}
QFrame#DropBanner {
    background-color: #1c2028;
    border: 2px dashed #3a4252;
    border-radius: 8px;
}
QFrame#DropBanner[dragActive="true"] {
    background-color: #1e2a3f;
    border: 2px dashed #5b8def;
}
QLabel#DropTitle {
    color: #cfd6e4;
    font-size: 11pt;
    font-weight: 600;
}
QLabel#DropHint {
    color: #8b94a7;
    font-size: 9pt;
}
QFrame#OptionsBar {
    background-color: #1a1d24;
    border: 1px solid #282d38;
    border-radius: 6px;
}
QPushButton {
    background-color: #242936;
    color: #e6e9ef;
    border: 1px solid #343b4c;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: 500;
}
QPushButton:hover {
    background-color: #2d3444;
    border-color: #4b556b;
}
QPushButton:disabled {
    background-color: #1c1f26;
    color: #666d7c;
    border-color: #262a33;
}
QPushButton#PrimaryBtn {
    background-color: #3664c4;
    border-color: #4d7ee3;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#PrimaryBtn:hover {
    background-color: #4172d6;
}
QPushButton#PrimaryBtn[stopMode="true"] {
    background-color: #b83b3b;
    border-color: #d14d4d;
}
QPushButton#PrimaryBtn[stopMode="true"]:hover {
    background-color: #ca4646;
}
QComboBox, QSpinBox, QLineEdit {
    background-color: #1f232c;
    color: #e6e9ef;
    border: 1px solid #323846;
    border-radius: 4px;
    padding: 4px 8px;
}
QComboBox::drop-down {
    border: none;
}
QTableWidget {
    background-color: #181b21;
    alternate-background-color: #1c2028;
    gridline-color: #262b36;
    border: 1px solid #282d38;
    border-radius: 6px;
    selection-background-color: #2c4775;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #20242d;
    color: #b8c0d0;
    border: none;
    border-right: 1px solid #2b313d;
    border-bottom: 1px solid #2b313d;
    padding: 6px 8px;
    font-weight: 600;
}
QTabWidget::pane {
    border: 1px solid #282d38;
    background-color: #181b21;
    border-radius: 6px;
}
QTabBar::tab {
    background-color: #1e222a;
    color: #9ba3b4;
    padding: 6px 14px;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
    margin-right: 2px;
}
QTabBar::tab:selected {
    background-color: #2a303c;
    color: #ffffff;
    font-weight: 600;
}
QPlainTextEdit {
    background-color: #14171c;
    color: #dce1ec;
    border: 1px solid #262b36;
    border-radius: 4px;
    font-family: "Consolas", "Yu Gothic UI", monospace;
    font-size: 9.5pt;
}
QProgressBar {
    background-color: #1f232c;
    border: 1px solid #2e3442;
    border-radius: 4px;
    text-align: center;
    min-width: 170px;
    max-height: 16px;
}
QProgressBar::chunk {
    background-color: #3b6fd8;
    border-radius: 3px;
}
QStatusBar {
    background-color: #181b21;
    border-top: 1px solid #282d38;
}
"""


class NumericTableItem(QTableWidgetItem):
    """QTableWidgetItem storing numeric sort keys in ``Qt.ItemDataRole.UserRole``."""

    def __init__(self, display: str, sort_value: float | int | None = None) -> None:
        super().__init__(display)
        self.setData(Qt.ItemDataRole.UserRole, sort_value)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        a = self.data(Qt.ItemDataRole.UserRole)
        b = other.data(Qt.ItemDataRole.UserRole)
        if a is None and b is None:
            return super().__lt__(other)
        if a is None:
            return True
        if b is None:
            return False
        return float(a) < float(b)


class MainWindow(QMainWindow):
    """Main PySide6 window supporting drag-and-drop, library scanning, and exports."""

    def __init__(self, initial_paths: Sequence[Path] | None = None) -> None:
        super().__init__()
        self.setWindowTitle("VN Character Counter (vncc)")
        self.resize(1180, 760)
        self.setAcceptDrops(True)

        self._records: dict[int, JobRecord] = {}
        self._next_job_id = 1
        self._worker: CountWorker | None = None
        self._batch_total = 0
        self._batch_done = 0
        self._batch_errors = 0
        self._active_job_name = ""

        self._build_ui()
        self._refresh_status_bar()

        if initial_paths:
            normalized = normalize_dropped_paths(initial_paths)
            if normalized:
                self.add_folders(normalized, auto_start=False)
                QTimer.singleShot(0, self.start_counting)

    def _build_ui(self) -> None:
        central = QWidget(self)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 12, 12, 8)
        root.setSpacing(8)

        # Top drop banner
        self.drop_banner = QFrame(self)
        self.drop_banner.setObjectName("DropBanner")
        self.drop_banner.setProperty("dragActive", False)
        banner_layout = QVBoxLayout(self.drop_banner)
        banner_layout.setContentsMargins(14, 10, 14, 10)
        banner_layout.setSpacing(2)
        title_lbl = QLabel("Drop VN folders here — or click Add Folder / Scan Library", self.drop_banner)
        title_lbl.setObjectName("DropTitle")
        title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint_lbl = QLabel(
            "Archives are unpacked strictly in temporary directories; game folders are never modified.",
            self.drop_banner,
        )
        hint_lbl.setObjectName("DropHint")
        hint_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        banner_layout.addWidget(title_lbl)
        banner_layout.addWidget(hint_lbl)
        root.addWidget(self.drop_banner)

        # Action toolbar
        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.add_folder_btn = QPushButton("Add Folder...", self)
        self.scan_library_btn = QPushButton("Scan Library...", self)
        self.count_stop_btn = QPushButton("Count", self)
        self.count_stop_btn.setObjectName("PrimaryBtn")
        self.count_stop_btn.setProperty("stopMode", False)
        self.clear_btn = QPushButton("Clear", self)
        self.export_csv_btn = QPushButton("Export CSV", self)
        self.export_json_btn = QPushButton("Export JSON", self)

        self.add_folder_btn.clicked.connect(self._on_add_folder_clicked)
        self.scan_library_btn.clicked.connect(self._on_scan_library_clicked)
        self.count_stop_btn.clicked.connect(self._on_count_or_stop_clicked)
        self.clear_btn.clicked.connect(self._on_clear_clicked)
        self.export_csv_btn.clicked.connect(self._on_export_csv_clicked)
        self.export_json_btn.clicked.connect(self._on_export_json_clicked)

        for btn in (
            self.add_folder_btn,
            self.scan_library_btn,
            self.count_stop_btn,
            self.clear_btn,
        ):
            btn_row.addWidget(btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.export_csv_btn)
        btn_row.addWidget(self.export_json_btn)
        root.addLayout(btn_row)

        # Compact options bar
        opts_frame = QFrame(self)
        opts_frame.setObjectName("OptionsBar")
        opts_layout = QHBoxLayout(opts_frame)
        opts_layout.setContentsMargins(10, 6, 10, 6)
        opts_layout.setSpacing(10)

        self.engine_combo = QComboBox(opts_frame)
        self.engine_combo.addItem("Auto-detect", None)
        for plugin in sorted(list_engines(), key=lambda p: p.engine_id):
            self.engine_combo.addItem(f"{plugin.engine_id} — {plugin.display_name}", plugin.engine_id)

        self.profile_combo = QComboBox(opts_frame)
        for prof in VALID_PROFILES:
            self.profile_combo.addItem(prof, prof)

        self.unpacker_combo = QComboBox(opts_frame)
        for mode in VALID_UNPACKERS:
            self.unpacker_combo.addItem(mode, mode)

        self.include_extra_cb = QCheckBox("Include Extra", opts_frame)
        self.include_alnum_cb = QCheckBox("Include Alnum", opts_frame)
        self.include_alnum_cb.setChecked(True)
        self.from_extracted_cb = QCheckBox("From Extracted", opts_frame)

        self.samples_spin = QSpinBox(opts_frame)
        self.samples_spin.setRange(0, 50)
        self.samples_spin.setValue(10)

        opts_layout.addWidget(QLabel("Engine:", opts_frame))
        opts_layout.addWidget(self.engine_combo)
        opts_layout.addWidget(QLabel("Profile:", opts_frame))
        opts_layout.addWidget(self.profile_combo)
        opts_layout.addWidget(QLabel("Unpacker:", opts_frame))
        opts_layout.addWidget(self.unpacker_combo)
        opts_layout.addWidget(self.include_extra_cb)
        opts_layout.addWidget(self.include_alnum_cb)
        opts_layout.addWidget(self.from_extracted_cb)
        opts_layout.addWidget(QLabel("Samples:", opts_frame))
        opts_layout.addWidget(self.samples_spin)
        opts_layout.addStretch(1)
        root.addWidget(opts_frame)

        # Splitter: Results table (top) + Details tabs (bottom)
        splitter = QSplitter(Qt.Orientation.Vertical, self)

        self.results_table = QTableWidget(0, len(RESULT_COLUMNS), splitter)
        self.results_table.setHorizontalHeaderLabels(RESULT_COLUMNS)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setSortingEnabled(True)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.results_table.customContextMenuRequested.connect(self._on_table_context_menu)
        self.results_table.itemSelectionChanged.connect(self._refresh_detail_tabs)

        rheader = self.results_table.horizontalHeader()
        rheader.setSectionResizeMode(COL_FOLDER, QHeaderView.ResizeMode.Stretch)
        for col in range(COL_STATUS, len(RESULT_COLUMNS)):
            rheader.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)

        # Bottom detail tabs
        self.detail_tabs = QTabWidget(splitter)

        # Tab 1: Summary
        summary_tab = QWidget(self.detail_tabs)
        summary_layout = QVBoxLayout(summary_tab)
        summary_layout.setContentsMargins(8, 8, 8, 8)
        summary_layout.setSpacing(6)
        self.summary_edit = QPlainTextEdit(summary_tab)
        self.summary_edit.setReadOnly(True)
        copy_sum_row = QHBoxLayout()
        copy_sum_row.addStretch(1)
        self.copy_summary_btn = QPushButton("Copy Summary", summary_tab)
        self.copy_summary_btn.clicked.connect(self._on_copy_selected_summary)
        copy_sum_row.addWidget(self.copy_summary_btn)
        summary_layout.addWidget(self.summary_edit)
        summary_layout.addLayout(copy_sum_row)
        self.detail_tabs.addTab(summary_tab, "Summary")

        # Tab 2: Groups (Est.)
        groups_tab = QWidget(self.detail_tabs)
        groups_layout = QVBoxLayout(groups_tab)
        groups_layout.setContentsMargins(8, 8, 8, 8)
        groups_layout.setSpacing(6)
        self.groups_hint_label = QLabel(
            "Heuristic grouping by folder & filename prefix (not exact for all engines).",
            groups_tab,
        )
        self.groups_hint_label.setObjectName("DropHint")
        self.groups_table = QTableWidget(0, len(GROUP_COLUMNS), groups_tab)
        self.groups_table.setHorizontalHeaderLabels(GROUP_COLUMNS)
        self.groups_table.setAlternatingRowColors(True)
        self.groups_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.groups_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        gheader = self.groups_table.horizontalHeader()
        for col in range(len(GROUP_COLUMNS) - 1):
            gheader.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        gheader.setSectionResizeMode(len(GROUP_COLUMNS) - 1, QHeaderView.ResizeMode.Stretch)
        gheader.setSortIndicator(2, Qt.SortOrder.DescendingOrder)
        self.groups_table.setSortingEnabled(True)
        self.groups_table.verticalHeader().setVisible(False)
        groups_layout.addWidget(self.groups_hint_label)
        groups_layout.addWidget(self.groups_table)
        self.detail_tabs.addTab(groups_tab, "Groups (Est.)")

        # Tab 3: Files
        files_tab = QWidget(self.detail_tabs)
        files_layout = QVBoxLayout(files_tab)
        files_layout.setContentsMargins(8, 8, 8, 8)
        files_layout.setSpacing(6)
        self.file_filter_edit = QLineEdit(files_tab)
        self.file_filter_edit.setPlaceholderText("Filter files...")
        self.file_filter_edit.textChanged.connect(self._refresh_files_tab)
        self.files_subtotal_label = QLabel("", files_tab)
        self.files_subtotal_label.setObjectName("DropHint")
        self.files_table = QTableWidget(0, len(FILE_COLUMNS), files_tab)
        self.files_table.setHorizontalHeaderLabels(FILE_COLUMNS)
        self.files_table.setAlternatingRowColors(True)
        self.files_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.files_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.files_table.setSortingEnabled(True)
        self.files_table.verticalHeader().setVisible(False)
        fheader = self.files_table.horizontalHeader()
        fheader.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, len(FILE_COLUMNS)):
            fheader.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        fheader.setSortIndicator(1, Qt.SortOrder.DescendingOrder)
        files_layout.addWidget(self.file_filter_edit)
        files_layout.addWidget(self.files_subtotal_label)
        files_layout.addWidget(self.files_table)
        self.detail_tabs.addTab(files_tab, "Files")

        # Tab 3: Samples
        samples_tab = QWidget(self.detail_tabs)
        samples_layout = QVBoxLayout(samples_tab)
        samples_layout.setContentsMargins(8, 8, 8, 8)
        samples_layout.setSpacing(6)
        samples_split = QSplitter(Qt.Orientation.Horizontal, samples_tab)

        counted_box = QWidget(samples_split)
        counted_v = QVBoxLayout(counted_box)
        counted_v.setContentsMargins(0, 0, 4, 0)
        counted_v.addWidget(QLabel("Sample Counted Lines:", counted_box))
        self.sample_counted_edit = QPlainTextEdit(counted_box)
        self.sample_counted_edit.setReadOnly(True)
        counted_v.addWidget(self.sample_counted_edit)

        skipped_box = QWidget(samples_split)
        skipped_v = QVBoxLayout(skipped_box)
        skipped_v.setContentsMargins(4, 0, 0, 0)
        skipped_v.addWidget(QLabel("Sample Skipped Japanese Lines:", skipped_box))
        self.sample_skipped_edit = QPlainTextEdit(skipped_box)
        self.sample_skipped_edit.setReadOnly(True)
        skipped_v.addWidget(self.sample_skipped_edit)

        samples_layout.addWidget(samples_split)
        self.detail_tabs.addTab(samples_tab, "Samples")

        # Tab 4: Warnings / Errors
        warn_tab = QWidget(self.detail_tabs)
        warn_layout = QVBoxLayout(warn_tab)
        warn_layout.setContentsMargins(8, 8, 8, 8)
        self.warnings_edit = QPlainTextEdit(warn_tab)
        self.warnings_edit.setReadOnly(True)
        warn_layout.addWidget(self.warnings_edit)
        self.detail_tabs.addTab(warn_tab, "Warnings / Errors")

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, stretch=1)

        self.setCentralWidget(central)

        # Status bar
        status_bar = QStatusBar(self)
        self.status_label = QLabel("Ready", self)
        self.progress_bar = QProgressBar(self)
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        status_bar.addWidget(self.status_label, stretch=1)
        status_bar.addPermanentWidget(self.progress_bar)
        self.setStatusBar(status_bar)

    # ---- Public API ----

    def current_options(self) -> CountOptions:
        """Read the current options bar widgets into a ``CountOptions`` snapshot."""
        return CountOptions(
            engine_id=self.engine_combo.currentData(),
            from_extracted=self.from_extracted_cb.isChecked(),
            profile=self.profile_combo.currentData(),
            include_extra=self.include_extra_cb.isChecked(),
            include_alnum=self.include_alnum_cb.isChecked(),
            unpacker=self.unpacker_combo.currentData(),
            sample_size=self.samples_spin.value(),
        )

    def add_folders(self, paths: Sequence[Path], *, auto_start: bool = False) -> int:
        """Queue existing directories not yet present in the table; returns count added."""
        normalized = normalize_dropped_paths(paths)
        existing_paths = {rec.path for rec in self._records.values()}
        added_ids: list[int] = []

        was_sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        try:
            for folder in normalized:
                if folder in existing_paths:
                    continue
                existing_paths.add(folder)
                job_id = self._next_job_id
                self._next_job_id += 1
                rec = JobRecord(job_id=job_id, path=folder, status="Queued")
                self._records[job_id] = rec
                row = self.results_table.rowCount()
                self.results_table.insertRow(row)
                self._populate_row(row, rec)
                added_ids.append(job_id)
        finally:
            self.results_table.setSortingEnabled(was_sorting)

        if added_ids and self.results_table.currentRow() < 0:
            first_row = self._find_row_by_job_id(added_ids[0])
            if first_row is not None:
                self.results_table.selectRow(first_row)

        self._refresh_status_bar()
        if auto_start and added_ids and self._worker is None:
            self.start_counting(added_ids)
        return len(added_ids)

    def start_counting(self, job_ids: Sequence[int] | None = None) -> None:
        """Start counting target jobs in a background ``CountWorker`` thread."""
        if self._worker is not None:
            return

        if job_ids is not None:
            targets = [self._records[jid] for jid in job_ids if jid in self._records]
        else:
            ordered = self._ordered_records()
            targets = [r for r in ordered if r.status in ("Queued", "Cancelled", "Error")]
            if not targets:
                sel_ids = self._selected_job_ids()
                if sel_ids:
                    targets = [self._records[jid] for jid in sel_ids if jid in self._records]
                else:
                    targets = ordered

        if not targets:
            return

        was_sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        try:
            for rec in targets:
                rec.status = "Queued"
                rec.error = ""
                rec.elapsed_seconds = None
                rec.report = None
                row = self._find_row_by_job_id(rec.job_id)
                if row is not None:
                    self._populate_row(row, rec)
        finally:
            self.results_table.setSortingEnabled(was_sorting)

        self._batch_total = len(targets)
        self._batch_done = 0
        self._batch_errors = 0
        self._active_job_name = ""

        worker_jobs = [(rec.job_id, rec.path) for rec in targets]
        self._worker = CountWorker(worker_jobs, self.current_options(), parent=self)
        self._worker.job_started.connect(self._on_job_started)
        self._worker.job_finished.connect(self._on_job_finished)
        self._worker.job_failed.connect(self._on_job_failed)
        self._worker.job_cancelled.connect(self._on_job_cancelled)
        self._worker.batch_finished.connect(self._on_batch_finished)

        self._set_running_ui(True)
        self._refresh_detail_tabs()
        self._refresh_status_bar()
        self._worker.start()

    def stop_counting(self) -> None:
        """Request early cancellation of any active batch before the next VN."""
        if self._worker is not None:
            self._worker.request_stop()
            self._worker.requestInterruption()
            self.status_label.setText("Stopping after current VN finishes...")

    # ---- Drag & Drop ----

    def _set_drop_highlight(self, active: bool) -> None:
        if self.drop_banner.property("dragActive") != active:
            self.drop_banner.setProperty("dragActive", active)
            self.drop_banner.style().unpolish(self.drop_banner)
            self.drop_banner.style().polish(self.drop_banner)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        mime = event.mimeData()
        if mime.hasUrls() and any(u.isLocalFile() for u in mime.urls()):
            self._set_drop_highlight(True)
            event.acceptProposedAction()
            return
        event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:  # noqa: N802
        self._set_drop_highlight(False)
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        self._set_drop_highlight(False)
        mime = event.mimeData()
        if not mime.hasUrls():
            event.ignore()
            return
        raw_paths = [Path(u.toLocalFile()) for u in mime.urls() if u.isLocalFile()]
        folders = normalize_dropped_paths(raw_paths)
        if not folders:
            event.ignore()
            return
        self.add_folders(folders, auto_start=(self._worker is None))
        event.acceptProposedAction()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        if self._worker is not None and self._worker.isRunning():
            self.stop_counting()
            self._worker.wait(3000)
        event.accept()

    # ---- Table helpers ----

    def _find_row_by_job_id(self, job_id: int) -> int | None:
        for row in range(self.results_table.rowCount()):
            item = self.results_table.item(row, COL_FOLDER)
            if item is not None and item.data(JOB_ID_ROLE) == job_id:
                return row
        return None

    def _ordered_records(self) -> list[JobRecord]:
        records: list[JobRecord] = []
        for row in range(self.results_table.rowCount()):
            item = self.results_table.item(row, COL_FOLDER)
            if item is not None:
                rec = self._records.get(item.data(JOB_ID_ROLE))
                if rec is not None:
                    records.append(rec)
        return records

    def _selected_job_ids(self) -> list[int]:
        ids: list[int] = []
        seen: set[int] = set()
        for idx in self.results_table.selectionModel().selectedRows():
            item = self.results_table.item(idx.row(), COL_FOLDER)
            if item is not None:
                jid = item.data(JOB_ID_ROLE)
                if isinstance(jid, int) and jid not in seen:
                    seen.add(jid)
                    ids.append(jid)
        return ids

    def _selected_record(self) -> JobRecord | None:
        sel = self._selected_job_ids()
        if not sel:
            return None
        return self._records.get(sel[0])

    def _populate_row(self, row: int, rec: JobRecord) -> None:
        folder_name = rec.path.name or str(rec.path)
        folder_item = QTableWidgetItem(folder_name)
        folder_item.setToolTip(str(rec.path))
        folder_item.setData(JOB_ID_ROLE, rec.job_id)

        status_item = QTableWidgetItem(rec.status)
        if rec.error:
            status_item.setToolTip(rec.error)

        rep = rec.report
        engine_text = f"{rep.engine_id}" if rep else ""
        engine_item = QTableWidgetItem(engine_text)
        if rep:
            engine_item.setToolTip(rep.engine_name)

        def num_item(val: int | None) -> NumericTableItem:
            if val is None:
                it = NumericTableItem("", None)
            else:
                it = NumericTableItem(f"{val:,}", val)
            it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return it

        if rec.elapsed_seconds is not None:
            time_item = NumericTableItem(f"{rec.elapsed_seconds:.2f}s", rec.elapsed_seconds)
        else:
            time_item = NumericTableItem("", None)
        time_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        items = [
            folder_item,
            status_item,
            engine_item,
            num_item(rep.total_chars if rep else None),
            num_item(rep.main_chars if rep else None),
            num_item(rep.extra_chars if rep else None),
            num_item(rep.dialogue_chars if rep else None),
            num_item(rep.narration_chars if rep else None),
            num_item(rep.choice_chars if rep else None),
            num_item(rep.unique_kanji if rep else None),
            num_item(rep.line_count if rep else None),
            time_item,
        ]
        for col, item in enumerate(items):
            self.results_table.setItem(row, col, item)

    def _update_row_record(self, rec: JobRecord) -> None:
        was_sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        try:
            row = self._find_row_by_job_id(rec.job_id)
            if row is not None:
                self._populate_row(row, rec)
        finally:
            self.results_table.setSortingEnabled(was_sorting)

        sel = self._selected_record()
        if sel is not None and sel.job_id == rec.job_id:
            self._refresh_detail_tabs()

    # ---- Worker slots ----

    def _on_job_started(self, job_id: int) -> None:
        rec = self._records.get(job_id)
        if rec is None:
            return
        rec.status = "Counting..."
        self._active_job_name = rec.path.name or str(rec.path)
        self._update_row_record(rec)
        self._refresh_status_bar()

    def _on_job_finished(self, job_id: int, report: CountReport, elapsed: float) -> None:
        rec = self._records.get(job_id)
        if rec is None:
            return
        rec.status = "Done"
        rec.report = report
        rec.elapsed_seconds = elapsed
        rec.error = ""
        self._batch_done += 1
        self._update_row_record(rec)
        self._refresh_status_bar()

    def _on_job_failed(self, job_id: int, error_str: str, elapsed: float) -> None:
        rec = self._records.get(job_id)
        if rec is None:
            return
        rec.status = "Error"
        rec.report = None
        rec.elapsed_seconds = elapsed
        rec.error = error_str
        self._batch_done += 1
        self._batch_errors += 1
        self._update_row_record(rec)
        self._refresh_status_bar()

    def _on_job_cancelled(self, job_id: int) -> None:
        rec = self._records.get(job_id)
        if rec is None:
            return
        rec.status = "Cancelled"
        self._batch_done += 1
        self._update_row_record(rec)
        self._refresh_status_bar()

    def _on_batch_finished(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        self._active_job_name = ""
        self._set_running_ui(False)
        self._refresh_status_bar()

    # ---- Button & Menu actions ----

    def _set_running_ui(self, running: bool) -> None:
        self.clear_btn.setEnabled(not running)
        self.count_stop_btn.setText("Stop" if running else "Count")
        self.count_stop_btn.setProperty("stopMode", running)
        self.count_stop_btn.style().unpolish(self.count_stop_btn)
        self.count_stop_btn.style().polish(self.count_stop_btn)

    def _on_add_folder_clicked(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select VN Folder")
        if chosen:
            self.add_folders([Path(chosen)], auto_start=(self._worker is None))

    def _on_scan_library_clicked(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select Parent Library Folder")
        if not chosen:
            return
        folders = discover_child_vn_folders(Path(chosen))
        if not folders:
            QMessageBox.information(self, "Scan Library", f"No child folders found in:\n{chosen}")
            return
        self.add_folders(folders, auto_start=(self._worker is None))

    def _on_count_or_stop_clicked(self) -> None:
        if self._worker is not None:
            self.stop_counting()
        else:
            self.start_counting()

    def _on_clear_clicked(self) -> None:
        if self._worker is not None:
            return
        self._records.clear()
        self.results_table.setRowCount(0)
        self._batch_total = 0
        self._batch_done = 0
        self._batch_errors = 0
        self._refresh_detail_tabs()
        self._refresh_status_bar()

    def _on_export_csv_clicked(self) -> None:
        records = self._ordered_records()
        if not records:
            QMessageBox.information(self, "Export CSV", "No rows to export.")
            return
        fname, _ = QFileDialog.getSaveFileName(
            self, "Export CSV", "vn_char_counts.csv", "CSV Files (*.csv)"
        )
        if fname:
            export_reports_csv(records, Path(fname))

    def _on_export_json_clicked(self) -> None:
        records = self._ordered_records()
        if not records:
            QMessageBox.information(self, "Export JSON", "No rows to export.")
            return
        fname, _ = QFileDialog.getSaveFileName(
            self, "Export JSON", "vn_char_counts.json", "JSON Files (*.json)"
        )
        if fname:
            export_reports_json(records, Path(fname))

    def _on_table_context_menu(self, pos) -> None:  # type: ignore[no-untyped-def]
        sel_ids = self._selected_job_ids()
        if not sel_ids:
            return

        menu = QMenu(self)
        rerun_act = QAction("Re-run Selected", menu)
        rerun_act.setEnabled(self._worker is None)
        rerun_act.triggered.connect(lambda: self.start_counting(sel_ids))

        copy_chars_act = QAction("Copy Total Chars", menu)
        copy_chars_act.triggered.connect(self._on_copy_selected_chars)

        copy_sum_act = QAction("Copy Summary", menu)
        copy_sum_act.triggered.connect(self._on_copy_selected_summary)

        copy_json_act = QAction("Copy JSON", menu)
        copy_json_act.triggered.connect(self._on_copy_selected_json)

        open_act = QAction("Open in Explorer", menu)
        open_act.triggered.connect(self._on_open_selected_in_explorer)

        remove_act = QAction("Remove Row", menu)
        remove_act.setEnabled(self._worker is None)
        remove_act.triggered.connect(lambda: self._remove_jobs(sel_ids))

        for act in (rerun_act, copy_chars_act, copy_sum_act, copy_json_act, open_act, remove_act):
            menu.addAction(act)
        menu.exec(self.results_table.viewport().mapToGlobal(pos))

    def _on_copy_selected_chars(self) -> None:
        vals = [
            str(self._records[jid].report.total_chars)
            for jid in self._selected_job_ids()
            if jid in self._records and self._records[jid].report is not None
        ]
        if vals:
            QApplication.clipboard().setText("\n".join(vals))

    def _on_copy_selected_summary(self) -> None:
        texts = [
            format_summary_text(self._records[jid])
            for jid in self._selected_job_ids()
            if jid in self._records
        ]
        if texts:
            QApplication.clipboard().setText(("\n\n" + "-" * 40 + "\n\n").join(texts).strip())

    def _on_copy_selected_json(self) -> None:
        items = [
            {
                "folder": self._records[jid].path.name or str(self._records[jid].path),
                "path": str(self._records[jid].path),
                "status": self._records[jid].status,
                "error": self._records[jid].error,
                "report": (
                    self._records[jid].report.to_dict()
                    if self._records[jid].report is not None
                    else None
                ),
            }
            for jid in self._selected_job_ids()
            if jid in self._records
        ]
        if items:
            payload = items[0] if len(items) == 1 else items
            QApplication.clipboard().setText(json.dumps(payload, ensure_ascii=False, indent=2))

    def _on_open_selected_in_explorer(self) -> None:
        rec = self._selected_record()
        if rec is None or not rec.path.exists():
            return
        if hasattr(os, "startfile"):
            os.startfile(str(rec.path))  # type: ignore[attr-defined]
        else:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(rec.path)))

    def _remove_jobs(self, job_ids: Sequence[int]) -> None:
        if self._worker is not None:
            return
        was_sorting = self.results_table.isSortingEnabled()
        self.results_table.setSortingEnabled(False)
        try:
            for jid in job_ids:
                row = self._find_row_by_job_id(jid)
                if row is not None:
                    self.results_table.removeRow(row)
                self._records.pop(jid, None)
        finally:
            self.results_table.setSortingEnabled(was_sorting)
        self._refresh_detail_tabs()
        self._refresh_status_bar()

    # ---- Detail Tabs & Status ----

    def _refresh_detail_tabs(self) -> None:
        rec = self._selected_record()
        if rec is None:
            self.summary_edit.setPlainText("")
            self._refresh_groups_tab()
            self._refresh_files_tab()
            self.sample_counted_edit.setPlainText("")
            self.sample_skipped_edit.setPlainText("")
            self.warnings_edit.setPlainText("")
            return

        self.summary_edit.setPlainText(format_summary_text(rec))
        self._refresh_groups_tab()
        self._refresh_files_tab()

        rep = rec.report
        if rep is None:
            self.sample_counted_edit.setPlainText("")
            self.sample_skipped_edit.setPlainText("")
            self.warnings_edit.setPlainText(f"Error: {rec.error}" if rec.error else "")
            return

        counted_lines = []
        for item in rep.sample_counted:
            spk = f"[{item['speaker']}] " if "speaker" in item else ""
            counted_lines.append(f"({item['file']} | {item['kind']}) {spk}{item['text']}")
        self.sample_counted_edit.setPlainText(
            "\n".join(counted_lines) if counted_lines else "No sampled counted lines (Samples = 0 or empty)."
        )

        skipped_lines = [
            f"({item['file']} | {item['reason']}) {item['text']}"
            for item in rep.sample_skipped
        ]
        self.sample_skipped_edit.setPlainText(
            "\n".join(skipped_lines) if skipped_lines else "No skipped Japanese snippets sampled."
        )

        warn_lines: list[str] = []
        if rec.error:
            warn_lines.append(f"Error: {rec.error}")
        if rep.warnings:
            for idx, w in enumerate(rep.warnings, 1):
                warn_lines.append(f"{idx}. {w}")
        self.warnings_edit.setPlainText(
            "\n".join(warn_lines) if warn_lines else "No warnings or errors."
        )

    def _refresh_groups_tab(self) -> None:
        rec = self._selected_record()
        if rec is None or rec.report is None:
            self.groups_hint_label.setText(
                "Heuristic grouping by folder & filename prefix (not exact for all engines)."
            )
            self.groups_table.setRowCount(0)
            return

        groups = rec.report.group_counts
        if not groups:
            self.groups_hint_label.setText("No route/section grouping detected for this title.")
            self.groups_table.setRowCount(0)
            return

        self.groups_hint_label.setText(
            f"Heuristic grouping ({len(groups)} estimated routes/sections by folder & filename prefix)."
        )
        was_sorting = self.groups_table.isSortingEnabled()
        self.groups_table.setSortingEnabled(False)
        try:
            self.groups_table.setRowCount(len(groups))
            for row, gc in enumerate(groups):
                self.groups_table.setItem(row, 0, QTableWidgetItem(gc.group_name))

                for col_offset, val in enumerate((gc.files, gc.chars), start=1):
                    it = NumericTableItem(f"{val:,}", val)
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    self.groups_table.setItem(row, col_offset, it)

                share_item = NumericTableItem(f"{gc.share_pct:.1f}%", gc.share_pct)
                share_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.groups_table.setItem(row, 3, share_item)

                for col_offset, val in enumerate(
                    (gc.dialogue_chars, gc.narration_chars, gc.lines), start=4
                ):
                    it = NumericTableItem(f"{val:,}", val)
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    self.groups_table.setItem(row, col_offset, it)

                self.groups_table.setItem(row, 7, QTableWidgetItem(", ".join(gc.top_speakers)))
        finally:
            self.groups_table.setSortingEnabled(was_sorting)

    def _refresh_files_tab(self) -> None:
        rec = self._selected_record()
        if rec is None or rec.report is None:
            self.files_subtotal_label.setText("")
            self.files_table.setRowCount(0)
            return

        needle = self.file_filter_edit.text().strip().casefold()
        all_files = rec.report.file_counts
        file_counts = (
            [fc for fc in all_files if needle in fc.source_file.casefold()]
            if needle
            else all_files
        )

        sum_chars = sum(fc.chars for fc in file_counts)
        sum_dlg = sum(fc.dialogue_chars for fc in file_counts)
        sum_nar = sum(fc.narration_chars for fc in file_counts)
        sum_cho = sum(fc.choice_chars for fc in file_counts)
        sum_lines = sum(fc.lines for fc in file_counts)
        self.files_subtotal_label.setText(
            f"Showing {len(file_counts):,} of {len(all_files):,} files · "
            f"{sum_chars:,} chars ({sum_dlg:,} dialogue, {sum_nar:,} narration, {sum_cho:,} choices) · "
            f"{sum_lines:,} lines"
        )

        was_sorting = self.files_table.isSortingEnabled()
        self.files_table.setSortingEnabled(False)
        try:
            self.files_table.setRowCount(len(file_counts))
            for row, fc in enumerate(file_counts):
                name_item = QTableWidgetItem(fc.source_file)
                self.files_table.setItem(row, 0, name_item)

                nums = [fc.chars, fc.dialogue_chars, fc.narration_chars, fc.choice_chars, fc.lines]
                for col_offset, val in enumerate(nums, start=1):
                    it = NumericTableItem(f"{val:,}", val)
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    self.files_table.setItem(row, col_offset, it)

                extra_item = QTableWidgetItem("yes" if fc.is_extra else "")
                extra_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.files_table.setItem(row, 6, extra_item)
        finally:
            self.files_table.setSortingEnabled(was_sorting)

    def _refresh_status_bar(self) -> None:
        records = list(self._records.values())
        done_records = [r for r in records if r.status == "Done" and r.report is not None]
        cumulative_chars = sum(r.report.total_chars for r in done_records if r.report is not None)
        errors = sum(1 for r in records if r.status == "Error")

        if self._worker is not None:
            self.progress_bar.setRange(0, max(1, self._batch_total))
            self.progress_bar.setValue(self._batch_done)
            active = f"Counting: {self._active_job_name} | " if self._active_job_name else ""
            self.status_label.setText(
                f"{active}{self._batch_done}/{self._batch_total} done | "
                f"{errors} errors | Total: {cumulative_chars:,} chars"
            )
        else:
            if not records:
                self.progress_bar.setRange(0, 1)
                self.progress_bar.setValue(0)
                self.status_label.setText("Ready — Drop VN folders or add a library to begin")
            else:
                self.progress_bar.setRange(0, len(records))
                self.progress_bar.setValue(len(done_records) + errors)
                self.status_label.setText(
                    f"{len(done_records)}/{len(records)} counted | "
                    f"{errors} errors | Cumulative Total: {cumulative_chars:,} chars"
                )

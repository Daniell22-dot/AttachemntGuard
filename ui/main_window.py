import os
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QFileSystemWatcher, QSortFilterProxyModel, Qt, QTimer, QUrl
from PyQt6.QtGui import QDesktopServices, QFont, QFontDatabase
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QStatusBar,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from core.clamav_service import build_clamav_service
from core.paths import resource_dir, user_data_dir
from core.scan_history import get_recent_scans
from ui.scan_table_model import ScanTableModel
from workers.scan_manager import ScanManager


class ScanResultsProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._query = ""
        self._verdict = "ALL"
        self.setDynamicSortFilter(True)

    def set_query(self, query: str) -> None:
        self._query = query.casefold().strip()
        self.invalidateFilter()

    def set_verdict(self, verdict: str) -> None:
        self._verdict = verdict
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent) -> bool:
        model = self.sourceModel()
        verdict = str(model.index(source_row, 1, source_parent).data() or "")
        if self._verdict != "ALL" and verdict != self._verdict:
            return False
        if not self._query:
            return True
        return any(
            self._query in str(model.index(source_row, column, source_parent).data() or "").casefold()
            for column in range(model.columnCount(source_parent))
        )


class MainWindow(QMainWindow):
    def __init__(
        self,
        root: Optional[Path] = None,
        scan_manager: Optional[ScanManager] = None,
        data_dir: Optional[Path] = None,
    ):
        super().__init__()
        self.root = Path(root) if root is not None else resource_dir()
        self.data_dir = Path(data_dir) if data_dir is not None else user_data_dir()
        self.reports_dir = self.data_dir / "reports"
        self.quarantine_dir = self.data_dir / "quarantine"
        self.log_path = self.data_dir / "logs" / "attachmentguard.log"
        self._known_files: set[str] = set()
        self._retired_paths: set[str] = set()
        self._pending_folder_paths: set[str] = set()
        self._pending_file_paths: set[str] = set()

        self.setWindowTitle("AttachmentGuard")
        self.resize(1280, 820)
        self.setMinimumSize(900, 620)
        font_family = self._load_ui_font()
        self.setFont(QFont(font_family, 10))
        self.setStyleSheet(self._style_sheet(font_family))

        central = QWidget(self)
        central.setObjectName("appRoot")
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(28, 22, 28, 16)
        layout.setSpacing(16)

        header = QHBoxLayout()
        header.setSpacing(14)
        brand_mark = QLabel("AG")
        brand_mark.setObjectName("brandMark")
        brand_mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_mark.setFixedSize(48, 48)
        header.addWidget(brand_mark)
        brand_titles = QVBoxLayout()
        brand_titles.setSpacing(1)
        title = QLabel("AttachmentGuard")
        title.setObjectName("appTitle")
        subtitle = QLabel("A safer checkpoint for the files you receive")
        subtitle.setObjectName("mutedText")
        brand_titles.addWidget(title)
        brand_titles.addWidget(subtitle)
        header.addLayout(brand_titles)
        header.addStretch(1)

        clamav = getattr(scan_manager, "clamav", None) if scan_manager is not None else None
        if scan_manager is None:
            config_path = self.data_dir / "config.ini"
            if not config_path.exists():
                config_path = self.root / "config.ini"
            clamav = build_clamav_service(config_path)
        self.clamav_label = QLabel(
            "●  ClamAV enabled" if clamav is not None else "●  ClamAV disabled"
        )
        self.clamav_label.setObjectName("engineBadge")
        self.clamav_label.setProperty("clamavEnabled", clamav is not None)
        header.addWidget(self.clamav_label, 0, Qt.AlignmentFlag.AlignRight)
        layout.addLayout(header)

        monitor_card = QFrame()
        monitor_card.setObjectName("surfaceCard")
        monitor_layout = QGridLayout(monitor_card)
        monitor_layout.setContentsMargins(20, 16, 20, 16)
        monitor_layout.setHorizontalSpacing(14)
        monitor_layout.setVerticalSpacing(7)
        monitor_heading = QLabel("Folder monitoring")
        monitor_heading.setObjectName("sectionTitle")
        self.folder_label = QLabel("No folder selected")
        self.folder_label.setObjectName("folderPath")
        self.folder_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.folder_label.setToolTip("Choose a folder to scan existing files and monitor new or changed files.")
        monitor_layout.addWidget(monitor_heading, 0, 0, 1, 2)
        monitor_layout.addWidget(self.folder_label, 1, 0, 1, 2)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.folder_btn = QPushButton("Choose folder")
        self.folder_btn.setObjectName("primaryButton")
        self.folder_btn.clicked.connect(self.select_folder)
        actions.addWidget(self.folder_btn)
        self.stop_btn = QPushButton("Stop monitoring")
        self.stop_btn.setObjectName("secondaryButton")
        self.stop_btn.clicked.connect(self._stop_monitoring)
        self.stop_btn.setEnabled(False)
        actions.addWidget(self.stop_btn)
        monitor_layout.addLayout(actions, 0, 2, 2, 1, Qt.AlignmentFlag.AlignRight)
        layout.addWidget(monitor_card)

        metrics = QHBoxLayout()
        metrics.setSpacing(12)
        self.total_value = self._add_metric(metrics, "Scanned files", "0", "neutral")
        self.safe_value = self._add_metric(metrics, "Allowed", "0", "safe")
        self.review_value = self._add_metric(metrics, "Needs attention", "0", "warning")
        self.blocked_value = self._add_metric(metrics, "Blocked", "0", "danger")
        layout.addLayout(metrics)

        results_header = QHBoxLayout()
        results_header.setSpacing(10)
        results_title = QLabel("Scan results")
        results_title.setObjectName("sectionTitle")
        results_header.addWidget(results_title)
        results_header.addStretch(1)
        self.search_input = QLineEdit()
        self.search_input.setObjectName("searchInput")
        self.search_input.setPlaceholderText("Search file, hash, type, or reason")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.setFixedWidth(290)
        results_header.addWidget(self.search_input)
        self.verdict_filter = QComboBox()
        self.verdict_filter.setObjectName("verdictFilter")
        self.verdict_filter.addItem("All verdicts", "ALL")
        for verdict in ("ALLOW", "WARN", "QUARANTINE", "BLOCK"):
            self.verdict_filter.addItem(verdict.title(), verdict)
        self.verdict_filter.setFixedWidth(155)
        results_header.addWidget(self.verdict_filter)
        self.open_report_btn = QPushButton("Open report")
        self.open_report_btn.setObjectName("secondaryButton")
        self.open_report_btn.clicked.connect(self._open_selected_report)
        results_header.addWidget(self.open_report_btn)
        layout.addLayout(results_header)

        self.table_model = ScanTableModel()
        self.results_proxy = ScanResultsProxy(self)
        self.results_proxy.setSourceModel(self.table_model)
        self.table_view = QTableView()
        self.table_view.setObjectName("resultsTable")
        self.table_view.setModel(self.results_proxy)
        self.table_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_view.doubleClicked.connect(self._open_selected_report)
        self.table_view.setAlternatingRowColors(True)
        self.table_view.setShowGrid(False)
        self.table_view.setSortingEnabled(True)
        self.table_view.horizontalHeader().setStretchLastSection(False)
        self.table_view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table_view.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        for column, width in {
            0: 160,
            1: 110,
            2: 90,
            3: 210,
            4: 170,
            6: 155,
            7: 115,
        }.items():
            self.table_view.setColumnWidth(column, width)
        self.table_view.verticalHeader().setVisible(False)
        self.table_view.verticalHeader().setDefaultSectionSize(38)
        layout.addWidget(self.table_view, 1)
        self.table_view.selectionModel().currentRowChanged.connect(self._on_result_selected)
        self.search_input.textChanged.connect(self.results_proxy.set_query)
        self.verdict_filter.currentIndexChanged.connect(
            lambda _index: self.results_proxy.set_verdict(self.verdict_filter.currentData())
        )

        detail_card = QFrame()
        detail_card.setObjectName("detailCard")
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(16, 12, 16, 12)
        detail_layout.setSpacing(4)
        self.detail_title = QLabel("Scan details")
        self.detail_title.setObjectName("detailTitle")
        self.detail_summary = QLabel("Select a result to see its explanation and file location.")
        self.detail_summary.setObjectName("mutedText")
        self.detail_summary.setWordWrap(True)
        self.detail_summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        detail_layout.addWidget(self.detail_title)
        detail_layout.addWidget(self.detail_summary)
        layout.addWidget(detail_card)

        self._watch_timer = QTimer(self)
        self._watch_timer.setSingleShot(True)
        self._watch_timer.setInterval(500)
        self._watch_timer.timeout.connect(self._flush_watcher_queue)
        self._file_watch_timer = QTimer(self)
        self._file_watch_timer.setSingleShot(True)
        self._file_watch_timer.setInterval(500)
        self._file_watch_timer.timeout.connect(self._flush_file_queue)

        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("scanProgress")
        self.progress_bar.setRange(0, 100)

        self.pending_label = QLabel("Queued: 0")
        self.quarantine_label = QLabel(f"Quarantine: {self.quarantine_dir}")
        footer = QHBoxLayout()
        footer.addWidget(self.progress_bar, 1)
        footer.addWidget(self.pending_label)
        footer.addSpacing(10)
        footer.addWidget(self.quarantine_label)
        layout.addLayout(footer)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.setObjectName("statusBar")
        self.status_bar.showMessage("Ready")
        self.status_bar.setSizeGripEnabled(False)
        self._load_scan_history()

        self._watcher = QFileSystemWatcher(self)
        self._watcher.directoryChanged.connect(self._on_directory_changed)
        self._watcher.fileChanged.connect(self._on_file_changed)

        if scan_manager is None:
            scan_manager = ScanManager(
                self,
                clamav=clamav,
                quarantine_dir=self.quarantine_dir,
                reports_dir=self.reports_dir,
                log_path=self.log_path,
                record_history=True,
            )
        self.scan_manager = scan_manager
        self.scan_manager.scan_started.connect(self._on_scan_started)
        self.scan_manager.scan_progress.connect(self._on_scan_progress)
        self.scan_manager.scan_finished.connect(self._on_scan_finished)
        self.scan_manager.scan_failed.connect(self._on_scan_failed)
        self.scan_manager.scan_cancelled.connect(self._on_scan_cancelled)
        self.scan_manager.folder_scan_finished.connect(self._on_folder_scan_finished)
        self.scan_manager.folder_scan_failed.connect(self._on_folder_scan_failed)
        self.scan_manager.queue_size_changed.connect(self._on_queue_size_changed)

    @staticmethod
    def _load_ui_font() -> str:
        preferred = ("Segoe UI", "Arial", "Tahoma")
        installed = {family.casefold(): family for family in QFontDatabase.families()}
        for family in preferred:
            if family.casefold() in installed:
                return installed[family.casefold()]

        font_directory = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
        for filename, family in (
            ("segoeui.ttf", "Segoe UI"),
            ("arial.ttf", "Arial"),
            ("tahoma.ttf", "Tahoma"),
        ):
            font_path = font_directory / filename
            if font_path.is_file():
                font_id = QFontDatabase.addApplicationFont(str(font_path))
                if font_id >= 0:
                    loaded = QFontDatabase.applicationFontFamilies(font_id)
                    if loaded:
                        return loaded[0]

        app = QApplication.instance()
        return app.font().family() if app is not None else "Sans Serif"

    @staticmethod
    def _style_sheet(font_family: str = "Segoe UI") -> str:
        return f"""
            QWidget#appRoot {{ background: #f4f7fb; color: #17243b; font-family: "{font_family}"; font-size: 10pt; }}
            QLabel#brandMark {{ background: #1959c7; color: white; border-radius: 13px; font-size: 16pt; font-weight: 700; }}
            QLabel#appTitle {{ color: #14213a; font-size: 21pt; font-weight: 700; }}
            QLabel#mutedText {{ color: #75839a; font-size: 9pt; }}
            QLabel#sectionTitle {{ color: #182743; font-size: 12pt; font-weight: 700; }}
            QLabel#folderPath {{ color: #33425c; font-size: 10pt; }}
            QLabel#engineBadge {{ background: #edf1f7; color: #627087; border-radius: 12px; padding: 7px 12px; font-size: 9pt; font-weight: 600; }}
            QLabel#engineBadge[clamavEnabled="true"] {{ background: #e6f6ef; color: #16794d; }}
            QFrame#surfaceCard, QFrame#metricCard, QFrame#detailCard {{ background: white; border: 1px solid #e3e9f2; border-radius: 12px; }}
            QFrame#metricCard {{ min-height: 82px; }}
            QLabel#metricCaption {{ color: #75839a; font-size: 9pt; }}
            QLabel#metricValue {{ color: #17243b; font-size: 22pt; font-weight: 700; }}
            QLabel#metricValue[sentiment="safe"] {{ color: #16835d; }}
            QLabel#metricValue[sentiment="warning"] {{ color: #bd7411; }}
            QLabel#metricValue[sentiment="danger"] {{ color: #c23b45; }}
            QLineEdit#searchInput, QComboBox#verdictFilter {{ background: white; border: 1px solid #dce4ef; border-radius: 8px; padding: 8px 10px; color: #263650; }}
            QLineEdit#searchInput:focus, QComboBox#verdictFilter:focus {{ border: 1px solid #4b83dc; }}
            QPushButton {{ border-radius: 8px; padding: 9px 14px; font-weight: 600; }}
            QPushButton#primaryButton {{ background: #1959c7; color: white; border: 1px solid #1959c7; }}
            QPushButton#primaryButton:hover {{ background: #124ba9; }}
            QPushButton#secondaryButton {{ background: white; color: #34445d; border: 1px solid #dce4ef; }}
            QPushButton#secondaryButton:hover {{ background: #f2f6fc; }}
            QPushButton:disabled {{ background: #eef1f5; color: #a2adbd; border-color: #e5e9ef; }}
            QTableView#resultsTable {{ background: white; alternate-background-color: #f8fafd; border: 1px solid #e3e9f2; border-radius: 10px; selection-background-color: #e8f0ff; selection-color: #17243b; }}
            QTableView#resultsTable::item {{ padding: 5px 8px; border: none; }}
            QHeaderView::section {{ background: #f7f9fc; color: #718099; border: none; border-bottom: 1px solid #e3e9f2; padding: 10px 8px; font-weight: 600; }}
            QLabel#detailTitle {{ color: #263650; font-weight: 700; }}
            QProgressBar#scanProgress {{ background: #e7edf5; border: none; border-radius: 4px; height: 8px; text-align: center; }}
            QProgressBar#scanProgress::chunk {{ background: #3775d4; border-radius: 4px; }}
            QStatusBar#statusBar {{ background: transparent; color: #718099; }}
        """

    @staticmethod
    def _add_metric(layout: QHBoxLayout, caption: str, initial_value: str, sentiment: str) -> QLabel:
        card = QFrame()
        card.setObjectName("metricCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(15, 11, 15, 10)
        card_layout.setSpacing(0)
        caption_label = QLabel(caption)
        caption_label.setObjectName("metricCaption")
        value_label = QLabel(initial_value)
        value_label.setObjectName("metricValue")
        value_label.setProperty("sentiment", sentiment)
        card_layout.addWidget(caption_label)
        card_layout.addWidget(value_label)
        layout.addWidget(card, 1)
        return value_label

    def _refresh_summary(self) -> None:
        verdicts = [
            str(self.table_model.verdict_at(row) or "").upper()
            for row in range(self.table_model.rowCount())
        ]
        self.total_value.setText(str(len(verdicts)))
        self.safe_value.setText(str(verdicts.count("ALLOW")))
        self.review_value.setText(str(verdicts.count("WARN") + verdicts.count("QUARANTINE")))
        self.blocked_value.setText(str(verdicts.count("BLOCK")))

    def _on_result_selected(self, current, _previous) -> None:
        if not current.isValid():
            self.detail_title.setText("Scan details")
            self.detail_summary.setText("Select a result to see its explanation and file location.")
            return
        source_index = self.results_proxy.mapToSource(current)
        result = self.table_model.result_at(source_index.row()) or {}
        verdict = str(result.get("verdict", "UNKNOWN")).upper()
        reasons = result.get("reasons") or []
        explanation = "; ".join(str(reason) for reason in reasons) or "No issues detected."
        file_path = result.get("file_path") or result.get("path") or "File location unavailable"
        self.detail_title.setText(f"{verdict}  ·  {result.get('file', 'unknown')}")
        self.detail_summary.setText(f"{explanation}\n{file_path}")

    def select_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Monitor")
        if not folder:
            return

        folder_path = str(Path(folder).resolve())
        self._clear_watch_paths()
        self._known_files.clear()
        self._retired_paths.clear()
        self.folder_label.setText(folder_path)
        self._watch_directory(folder_path)
        self.scan_manager.scan_folder(folder_path)
        self.stop_btn.setEnabled(True)
        self.status_bar.showMessage(f"Monitoring: {folder_path}")

    def _on_directory_changed(self, path: str) -> None:
        self._pending_folder_paths.add(str(Path(path).resolve()))
        self._watch_timer.start()

    def _on_file_changed(self, path: str) -> None:
        if path in self._retired_paths:
            return
        resolved = str(Path(path).resolve())
        self._pending_file_paths.add(resolved)
        self._file_watch_timer.start()

    def _flush_watcher_queue(self) -> None:
        folders = set(self._pending_folder_paths)
        self._pending_folder_paths.clear()
        for folder in folders:
            self.scan_manager.scan_folder(folder)

    def _flush_file_queue(self) -> None:
        if not self._pending_file_paths:
            return
        paths = set(self._pending_file_paths)
        self._pending_file_paths.clear()
        for path in paths:
            if path in self._retired_paths:
                continue
            self._watch_file(path)
            self.scan_manager.start_scan(path)

    def _load_scan_history(self) -> None:
        try:
            for row in reversed(get_recent_scans(limit=50)):
                reasons = [reason for reason in str(row.get("reasons") or "").split("|") if reason]
                self.table_model.add_result(
                    {
                        "file": row.get("file_name", "unknown"),
                        "file_path": row.get("file_path", ""),
                        "verdict": row.get("verdict", "ALLOW"),
                        "size_bytes": row.get("size_bytes", 0),
                        "sha256": row.get("sha256", ""),
                        "detected_mime_type": row.get("detected_mime_type", "unknown"),
                        "reasons": reasons,
                        "scanned_at": row.get("scanned_at", ""),
                        "quarantined": bool(row.get("quarantine")),
                        "quarantine_path": row.get("quarantine") or "",
                        "report_path": row.get("report_path") or "",
                    }
                )
        except Exception:
            self.status_bar.showMessage("Scan history could not be loaded")
        self._refresh_summary()

    def _on_folder_scan_finished(self, folder: str, files: list) -> None:
        self._watch_directory(folder)
        for file_path in files:
            self._watch_file(file_path)
            if file_path in self._retired_paths:
                continue
            if file_path not in self._known_files:
                self._known_files.add(file_path)
                self.scan_manager.start_scan(file_path)

    def _on_folder_scan_failed(self, folder: str, error: str) -> None:
        self.status_bar.showMessage(f"Folder scan failed ({folder}): {error}")

    def _on_scan_started(self, file_name: str) -> None:
        self.progress_bar.setValue(0)
        self.status_bar.showMessage(f"Scanning started: {file_name}")

    def _on_scan_progress(self, file_name: str, value: int) -> None:
        self.progress_bar.setValue(value)
        self.status_bar.showMessage(f"Scanning {file_name}: {value}%")

    def _on_scan_finished(self, result: dict) -> None:
        if result.get("quarantined"):
            original = result.get("file_path", result.get("path", ""))
            if original:
                self._retired_paths.add(str(Path(original)))
        self.table_model.add_result(result)
        self._refresh_summary()
        self.table_view.resizeColumnToContents(0)
        verdict = result.get("verdict", "ALLOW")
        file_name = result.get("file", "unknown")
        reasons = result.get("reasons", [])
        reason_str = "; ".join(reasons) if reasons else "No issues detected"
        self.status_bar.showMessage(f"{verdict}: {file_name} — {reason_str}")

    def _on_scan_failed(self, error: str, file_path: str) -> None:
        self.status_bar.showMessage(f"Scan failed ({Path(file_path).name}): {error}")
        self.progress_bar.setValue(0)

    def _on_scan_cancelled(self, file_path: str) -> None:
        self.status_bar.showMessage(f"Scan cancelled: {Path(file_path).name}")
        self.progress_bar.setValue(0)

    def _on_queue_size_changed(self, count: int) -> None:
        self.pending_label.setText(f"Queued: {count}")

    def _open_selected_report(self) -> None:
        proxy_index = self.table_view.currentIndex()
        if not proxy_index.isValid():
            self.status_bar.showMessage("Select a scan result first")
            return

        source_index = self.results_proxy.mapToSource(proxy_index)
        report_path = self.table_model.report_path(source_index.row())
        if not report_path:
            self.status_bar.showMessage("No report is available for this result")
            return

        QDesktopServices.openUrl(QUrl.fromLocalFile(report_path))
        self.status_bar.showMessage(f"Opening report: {Path(report_path).name}")

    def _watch_directory(self, path: str) -> None:
        if path not in self._watcher.directories():
            self._watcher.addPath(path)

    def _watch_file(self, path: str) -> None:
        if path not in self._watcher.files():
            self._watcher.addPath(path)

    def _clear_watch_paths(self) -> None:
        for path in self._watcher.directories() + self._watcher.files():
            self._watcher.removePath(path)

    def _stop_monitoring(self) -> None:
        self.scan_manager.stop()
        self._watch_timer.stop()
        self._file_watch_timer.stop()
        self._pending_folder_paths.clear()
        self._pending_file_paths.clear()
        self._clear_watch_paths()
        self._known_files.clear()
        self._retired_paths.clear()
        self.stop_btn.setEnabled(False)
        self.folder_label.setText("No folder selected")
        self.progress_bar.setValue(0)
        self.pending_label.setText("Queued: 0")
        self.status_bar.showMessage("Monitoring stopped")

    def closeEvent(self, event) -> None:
        self._stop_monitoring()
        super().closeEvent(event)

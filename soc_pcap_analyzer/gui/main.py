"""Main desktop dashboard for SOC PCAP Analyzer."""

import sys
import json
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
    QFileDialog,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QComboBox,
    QMessageBox,
)

from ..core.pcap_forensics import analyze_capture
from ..core.evidence import sha256_file
from ..modules.dns.analyzer import DNSAnalyzer
from ..modules.flows.analyzer import FlowAnalyzer
from ..modules.http.analyzer import HTTPAnalyzer
from ..modules.tls.analyzer import TLSAnalyzer
from ..modules.ports.analyzer import PortAnalyzer
from ..modules.threat_detection.analyzer import ThreatDetectionAnalyzer
from ..modules.threat_intelligence.manager import ThreatIntelligenceManager
from ..modules.mitre_attack import MitreAttackMapper
from ..core.evidence_manager import EvidenceManager
from ..core.evidence_manifest import EvidenceManifestExporter
from ..modules.reporting.generator import ReportGenerator


# ============================================================
# PCAP ANALYSIS
# ============================================================

class PCAPAnalysisWorker(QThread):
    """Run PCAP analysis in a background thread."""

    result_ready = Signal(object, str)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = analyze_capture(str(self.capture_path))
            file_hash = sha256_file(self.capture_path)
            self.result_ready.emit(result, file_hash)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class PCAPAnalysisPage(QWidget):
    """PCAP file selection and analysis interface."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("PCAP Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Analyze PCAP and PCAPNG files and generate forensic results."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 20, 20, 20)
        file_layout.setSpacing(12)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)

        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start PCAP Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.clicked.connect(self.start_analysis)
        self.analyze_button.setEnabled(False)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        evidence_card = QFrame()
        evidence_card.setObjectName("metric_card")
        evidence_layout = QVBoxLayout(evidence_card)
        evidence_layout.setContentsMargins(20, 15, 20, 15)

        evidence_heading = QLabel("SHA-256 Evidence Hash")
        evidence_heading.setObjectName("metric_title")

        self.hash_output = QLineEdit()
        self.hash_output.setReadOnly(True)
        self.hash_output.setPlaceholderText(
            "SHA-256 hash will appear after analysis..."
        )

        evidence_layout.addWidget(evidence_heading)
        evidence_layout.addWidget(self.hash_output)
        layout.addWidget(evidence_card)

        results_heading = QLabel("Analysis Results")
        results_heading.setObjectName("welcome_title")

        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "PCAP analysis results will appear here..."
        )

        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP Capture",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.hash_output.clear()
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText("Analyzing capture... Please wait.")
        self.results_output.setPlainText("PCAP analysis is running...")
        self.hash_output.clear()

        self.worker = PCAPAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result, file_hash):
        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )
        self.hash_output.setText(file_hash)
        self.status_label.setText("Analysis completed successfully.")

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"PCAP ANALYSIS FAILED\n\n{error_message}"
        )
        self.status_label.setText("Analysis failed.")

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# DNS ANALYSIS
# ============================================================

class DNSAnalysisWorker(QThread):
    """Run DNS analysis in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = DNSAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class DNSAnalysisPage(QWidget):
    """DNS analysis interface."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("DNS Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Investigate DNS queries, responses and domain activity "
            "inside a packet capture."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 20, 20, 20)
        file_layout.setSpacing(12)

        heading = QLabel("Select Packet Capture")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setReadOnly(True)
        self.file_input.setPlaceholderText(
            "Select a PCAP file for DNS analysis..."
        )

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)

        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start DNS Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        results_heading = QLabel("DNS Analysis Results")
        results_heading.setObjectName("welcome_title")

        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "DNS analysis results will appear here..."
        )

        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for DNS Analysis",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText("DNS analysis running... Please wait.")
        self.results_output.setPlainText(
            "Processing DNS packets...\nPlease wait."
        )

        self.worker = DNSAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )
        self.status_label.setText("DNS analysis completed successfully.")

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"DNS ANALYSIS FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "DNS analysis failed. Check the error above."
        )

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# TCP/UDP FLOW ANALYSIS
# ============================================================

class FlowAnalysisWorker(QThread):
    """Run TCP/UDP flow analysis in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = FlowAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class FlowAnalysisPage(QWidget):
    """TCP and UDP bidirectional flow analysis interface."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("TCP / UDP Flow Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Investigate network conversations, bidirectional flows, "
            "packet counts, transferred bytes and TCP flags."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 15, 20, 15)
        file_layout.setSpacing(10)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)

        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start Flow Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        stats_card = QFrame()
        stats_card.setObjectName("metric_card")
        stats_card.setMinimumHeight(210)

        stats_layout = QVBoxLayout(stats_card)
        stats_layout.setContentsMargins(20, 15, 20, 15)
        stats_layout.setSpacing(8)

        stats_heading = QLabel("Flow Analysis Summary")
        stats_heading.setObjectName("welcome_title")

        self.stats_label = QLabel(
            "Total Flows: --\n"
            "TCP Flows: --\n"
            "UDP Flows: --\n"
            "TCP Packets: --\n"
            "UDP Packets: --\n"
            "Total Packets: --\n"
            "Total Bytes: --"
        )
        self.stats_label.setObjectName("welcome_text")
        self.stats_label.setMinimumHeight(140)
        self.stats_label.setWordWrap(True)

        stats_layout.addWidget(stats_heading)
        stats_layout.addWidget(self.stats_label)
        layout.addWidget(stats_card)

        results_heading = QLabel("Detailed Flow Results")
        results_heading.setObjectName("welcome_title")

        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setMinimumHeight(180)
        self.results_output.setPlaceholderText(
            "TCP and UDP flow details will appear here..."
        )

        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for Flow Analysis",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.stats_label.setText("Waiting for analysis...")
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            self.status_label.setText("Please select a PCAP file first.")
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText(
            "TCP/UDP flow analysis running... Please wait."
        )
        self.stats_label.setText("Analysis in progress...")
        self.results_output.setPlainText(
            "Processing TCP and UDP flows...\nPlease wait."
        )

        self.worker = FlowAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        self.stats_label.setText(
            f"Total Flows: {result.get('total_flows', 0)}\n"
            f"TCP Flows: {result.get('tcp_flows', 0)}\n"
            f"UDP Flows: {result.get('udp_flows', 0)}\n"
            f"TCP Packets: {result.get('total_tcp_packets', 0)}\n"
            f"UDP Packets: {result.get('total_udp_packets', 0)}\n"
            f"Total Packets: {result.get('total_packets_analyzed', 0)}\n"
            f"Total Bytes: {result.get('total_bytes_analyzed', 0):,}"
        )
        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )
        self.status_label.setText(
            "TCP/UDP flow analysis completed successfully."
        )

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"FLOW ANALYSIS FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "Flow analysis failed. Check the error above."
        )

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# HTTP ANALYSIS
# ============================================================

class HTTPAnalysisWorker(QThread):
    """Run HTTP analysis in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = HTTPAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class HTTPAnalysisPage(QWidget):
    """HTTP request and response analysis interface."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("HTTP Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Investigate HTTP requests, responses, hosts, "
            "request methods and server information."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 15, 20, 15)
        file_layout.setSpacing(10)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)

        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start HTTP Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        stats_card = QFrame()
        stats_card.setObjectName("metric_card")
        stats_layout = QVBoxLayout(stats_card)
        stats_layout.setContentsMargins(20, 15, 20, 15)
        stats_layout.setSpacing(8)

        stats_heading = QLabel("HTTP Analysis Summary")
        stats_heading.setObjectName("welcome_title")

        self.stats_label = QLabel(
            "HTTP Requests: --\n"
            "HTTP Responses: --\n"
            "Unique Hosts: --"
        )
        self.stats_label.setObjectName("welcome_text")
        self.stats_label.setMinimumHeight(60)

        stats_layout.addWidget(stats_heading)
        stats_layout.addWidget(self.stats_label)
        layout.addWidget(stats_card)

        results_heading = QLabel("Detailed HTTP Analysis Results")
        results_heading.setObjectName("welcome_title")

        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "HTTP requests, responses and host details will appear here..."
        )

        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for HTTP Analysis",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.stats_label.setText("Waiting for analysis...")
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            self.status_label.setText("Please select a PCAP file first.")
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText("HTTP analysis running... Please wait.")
        self.stats_label.setText("Analysis in progress...")
        self.results_output.setPlainText(
            "Processing HTTP packets...\nPlease wait."
        )

        self.worker = HTTPAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        self.stats_label.setText(
            f"HTTP Requests: {result.get('total_http_requests', 0)}\n"
            f"HTTP Responses: {result.get('total_http_responses', 0)}\n"
            f"Unique Hosts: {result.get('unique_hosts', 0)}"
        )
        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )
        self.status_label.setText("HTTP analysis completed successfully.")

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"HTTP ANALYSIS FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "HTTP analysis failed. Check the error above."
        )

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# TLS ANALYSIS
# ============================================================

class TLSAnalysisWorker(QThread):
    """Run TLS analysis in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = TLSAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class TLSAnalysisPage(QWidget):
    """TLS handshake and encryption metadata analysis interface."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("TLS Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Investigate TLS handshakes, encryption versions, "
            "server names, cipher suites and TLS extensions."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 15, 20, 15)
        file_layout.setSpacing(10)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)

        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start TLS Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        stats_card = QFrame()
        stats_card.setObjectName("metric_card")
        stats_layout = QVBoxLayout(stats_card)
        stats_layout.setContentsMargins(20, 15, 20, 15)
        stats_layout.setSpacing(8)

        stats_heading = QLabel("TLS Analysis Summary")
        stats_heading.setObjectName("welcome_title")

        self.stats_label = QLabel(
            "TLS Records: --\n"
            "Malformed Records: --\n"
            "Client Hello Messages: --\n"
            "Server Hello Messages: --\n"
            "Unique Server Names: --"
        )
        self.stats_label.setObjectName("welcome_text")
        self.stats_label.setMinimumHeight(110)
        self.stats_label.setWordWrap(True)

        stats_layout.addWidget(stats_heading)
        stats_layout.addWidget(self.stats_label)
        layout.addWidget(stats_card)

        results_heading = QLabel("Detailed TLS Analysis Results")
        results_heading.setObjectName("welcome_title")

        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "TLS records, handshakes, server names, "
            "cipher suites and extensions will appear here..."
        )

        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for TLS Analysis",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.stats_label.setText("Waiting for analysis...")
            self.results_output.clear()
            self.status_label.setText(
                f"Selected: {self.capture_path.name}"
            )

    def start_analysis(self):
        if not self.capture_path:
            self.status_label.setText(
                "Please select a PCAP file first."
            )
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText(
            "TLS analysis running... Please wait."
        )
        self.stats_label.setText("Analysis in progress...")
        self.results_output.setPlainText(
            "Processing TLS packets...\nPlease wait."
        )

        self.worker = TLSAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        self.stats_label.setText(
            f"TLS Records: {result.get('total_tls_records', 0)}\n"
            f"Malformed Records: {result.get('malformed_tls_records', 0)}\n"
            f"Client Hello Messages: {result.get('total_client_hellos', 0)}\n"
            f"Server Hello Messages: {result.get('total_server_hellos', 0)}\n"
            f"Unique Server Names: {result.get('unique_server_names', 0)}"
        )
        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )
        self.status_label.setText(
            "TLS analysis completed successfully."
        )

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"TLS ANALYSIS FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "TLS analysis failed. Check the error above."
        )

    def analysis_stopped(self):
        self.analyze_button.setEnabled(
            self.capture_path is not None
        )

# ============================================================
# PORT ANALYSIS
# ============================================================

class PortAnalysisWorker(QThread):
    """Run TCP/UDP port analysis in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = PortAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class PortAnalysisPage(QWidget):
    """Interface for observed TCP/UDP port and service analysis."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("Port Analysis")
        title.setObjectName("page_title")

        description = QLabel(
            "Examine observed TCP/UDP ports, common services, traffic volume, "
            "and source/destination port activity. Observed traffic does not "
            "by itself prove that a service is listening or a port is open."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 15, 20, 15)
        file_layout.setSpacing(10)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)
        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Start Port Analysis")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        stats_card = QFrame()
        stats_card.setObjectName("metric_card")
        stats_layout = QVBoxLayout(stats_card)
        stats_layout.setContentsMargins(20, 15, 20, 15)
        stats_layout.setSpacing(8)

        stats_heading = QLabel("Port Analysis Summary")
        stats_heading.setObjectName("welcome_title")
        self.stats_label = QLabel(
            "TCP Packets: --\n"
            "UDP Packets: --\n"
            "Total Transport Packets: --\n"
            "Unique Observed Ports: --"
        )
        self.stats_label.setObjectName("welcome_text")
        self.stats_label.setMinimumHeight(95)
        self.stats_label.setWordWrap(True)
        stats_layout.addWidget(stats_heading)
        stats_layout.addWidget(self.stats_label)
        layout.addWidget(stats_card)

        results_heading = QLabel("Detailed Port and Service Results")
        results_heading.setObjectName("welcome_title")
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "Observed ports, service names, packet counts, byte counts, "
            "and source/destination statistics will appear here..."
        )
        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for Port Analysis",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.stats_label.setText("Waiting for analysis...")
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            self.status_label.setText("Please select a PCAP file first.")
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText("Port analysis running... Please wait.")
        self.stats_label.setText("Analysis in progress...")
        self.results_output.setPlainText("Processing TCP/UDP port activity...\nPlease wait.")

        self.worker = PortAnalysisWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        self.stats_label.setText(
            f"TCP Packets: {result.get('total_tcp_packets', 0)}\n"
            f"UDP Packets: {result.get('total_udp_packets', 0)}\n"
            f"Total Transport Packets: {result.get('total_transport_packets', 0)}\n"
            f"Unique Observed Ports: {result.get('unique_observed_ports', 0)}"
        )
        self.results_output.setPlainText(json.dumps(result, indent=4, default=str))
        self.status_label.setText("Port analysis completed successfully.")

    def display_error(self, error_message):
        self.results_output.setPlainText(f"PORT ANALYSIS FAILED\n\n{error_message}")
        self.status_label.setText("Port analysis failed. Check the error above.")

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# THREAT DETECTION
# ============================================================

class ThreatDetectionWorker(QThread):
    """Run rule-based threat detection in a background thread."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path):
        super().__init__()
        self.capture_path = Path(capture_path)

    def run(self):
        try:
            result = ThreatDetectionAnalyzer().analyze(str(self.capture_path))
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class ThreatDetectionPage(QWidget):
    """Interface for rule-based network threat detection and alert review."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("Threat Detection")
        title.setObjectName("page_title")

        description = QLabel(
            "Inspect packet captures with the built-in rule-based detection "
            "engine. Review alert severity, detection rules, descriptions, "
            "and supporting packet evidence. Alerts are investigation "
            "indicators and should be validated with additional evidence."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 15, 20, 15)
        file_layout.setSpacing(10)

        heading = QLabel("Select Packet Capture File")
        heading.setObjectName("welcome_title")

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText(
            "Select a .pcap, .pcapng or .cap file..."
        )
        self.file_input.setReadOnly(True)

        browse_button = QPushButton("Browse PCAP")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_file)
        file_row.addWidget(self.file_input, stretch=1)
        file_row.addWidget(browse_button)

        self.analyze_button = QPushButton("Run Threat Detection")
        self.analyze_button.setObjectName("primary_button")
        self.analyze_button.setEnabled(False)
        self.analyze_button.clicked.connect(self.start_analysis)

        self.status_label = QLabel("Waiting for a PCAP file.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        file_layout.addWidget(heading)
        file_layout.addLayout(file_row)
        file_layout.addWidget(self.analyze_button)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        stats_card = QFrame()
        stats_card.setObjectName("metric_card")
        stats_layout = QVBoxLayout(stats_card)
        stats_layout.setContentsMargins(20, 15, 20, 15)
        stats_layout.setSpacing(8)

        stats_heading = QLabel("Threat Detection Summary")
        stats_heading.setObjectName("welcome_title")

        self.stats_label = QLabel(
            "Packets Analyzed: --\n"
            "Total Alerts: --\n"
            "Critical: --    High: --\n"
            "Medium: --    Low: --"
        )
        self.stats_label.setObjectName("welcome_text")
        self.stats_label.setMinimumHeight(105)
        self.stats_label.setWordWrap(True)

        stats_layout.addWidget(stats_heading)
        stats_layout.addWidget(self.stats_label)
        layout.addWidget(stats_card)

        results_heading = QLabel("Detection Alerts and Evidence")
        results_heading.setObjectName("welcome_title")
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "Detection alerts, rule IDs, severity, descriptions and "
            "supporting evidence will appear here..."
        )
        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def browse_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for Threat Detection",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.analyze_button.setEnabled(True)
            self.stats_label.setText("Waiting for analysis...")
            self.results_output.clear()
            self.status_label.setText(f"Selected: {self.capture_path.name}")

    def start_analysis(self):
        if not self.capture_path:
            self.status_label.setText("Please select a PCAP file first.")
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.analyze_button.setEnabled(False)
        self.status_label.setText(
            "Threat detection running... Please wait."
        )
        self.stats_label.setText("Analysis in progress...")
        self.results_output.setPlainText(
            "Applying threat detection rules to captured packets...\n"
            "Please wait."
        )

        self.worker = ThreatDetectionWorker(self.capture_path)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.analysis_stopped)
        self.worker.start()

    def display_results(self, result):
        severity = result.get("severity_counts", {}) or {}
        self.stats_label.setText(
            f"Packets Analyzed: {result.get('total_packets', 0)}\n"
            f"Total Alerts: {result.get('total_alerts', 0)}\n"
            f"Critical: {severity.get('CRITICAL', 0)}    "
            f"High: {severity.get('HIGH', 0)}\n"
            f"Medium: {severity.get('MEDIUM', 0)}    "
            f"Low: {severity.get('LOW', 0)}"
        )

        alerts = result.get("alerts", []) or []
        if not alerts:
            details = (
                "THREAT DETECTION COMPLETED\n"
                "=" * 32 + "\n\n"
                "No alerts were generated by the configured detection rules.\n"
                "This does not guarantee that the capture is free of threats."
            )
        else:
            sections = [
                f"THREAT DETECTION RESULTS — {len(alerts)} ALERT(S)",
                "=" * 60,
            ]
            for index, alert in enumerate(alerts, start=1):
                sections.extend([
                    "",
                    f"[{index}] {alert.get('title', 'Untitled alert')}",
                    f"Rule ID: {alert.get('rule_id', 'N/A')}",
                    f"Severity: {alert.get('severity', 'UNKNOWN')}",
                    f"Description: {alert.get('description', 'No description provided')}",
                    "Evidence:",
                    json.dumps(alert.get("evidence", {}), indent=4, default=str),
                    "-" * 60,
                ])
            details = "\n".join(sections)

        self.results_output.setPlainText(details)
        self.status_label.setText(
            f"Threat detection completed. {len(alerts)} alert(s) generated."
        )

    def display_error(self, error_message):
        self.results_output.setPlainText(
            f"THREAT DETECTION FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "Threat detection failed. Check the error above."
        )

    def analysis_stopped(self):
        self.analyze_button.setEnabled(self.capture_path is not None)


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

class ThreatIntelligenceWorker(QThread):
    """Perform an IOC lookup without blocking the desktop interface."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, indicator):
        super().__init__()
        self.indicator = indicator

    def run(self):
        try:
            result = ThreatIntelligenceManager().lookup(self.indicator)
            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class ThreatIntelligencePage(QWidget):
    """Investigate public IP addresses and domain indicators."""

    def __init__(self):
        super().__init__()
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("Threat Intelligence")
        title.setObjectName("page_title")
        description = QLabel(
            "Investigate IP addresses and domain names using configured "
            "VirusTotal, AbuseIPDB and AlienVault OTX providers. "
            "External lookups are performed only by providers with API keys configured."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(description)

        lookup_card = QFrame()
        lookup_card.setObjectName("metric_card")
        lookup_layout = QVBoxLayout(lookup_card)
        lookup_layout.setContentsMargins(20, 18, 20, 18)
        lookup_layout.setSpacing(10)

        heading = QLabel("Indicator of Compromise (IOC) Lookup")
        heading.setObjectName("welcome_title")
        self.indicator_input = QLineEdit()
        self.indicator_input.setPlaceholderText(
            "Enter an IP address (e.g. 8.8.8.8) or domain (e.g. example.com)"
        )
        self.indicator_input.returnPressed.connect(self.start_lookup)

        self.lookup_button = QPushButton("Investigate Indicator")
        self.lookup_button.setObjectName("primary_button")
        self.lookup_button.clicked.connect(self.start_lookup)

        self.status_label = QLabel("Enter an IP address or domain to begin.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)

        lookup_layout.addWidget(heading)
        lookup_layout.addWidget(self.indicator_input)
        lookup_layout.addWidget(self.lookup_button)
        lookup_layout.addWidget(self.status_label)
        layout.addWidget(lookup_card)

        summary_card = QFrame()
        summary_card.setObjectName("metric_card")
        summary_layout = QVBoxLayout(summary_card)
        summary_layout.setContentsMargins(20, 15, 20, 15)
        summary_layout.setSpacing(8)

        summary_heading = QLabel("Investigation Summary")
        summary_heading.setObjectName("welcome_title")
        self.summary_label = QLabel(
            "Indicator: --\n"
            "Type: --\n"
            "Lookup Status: --\n"
            "Providers: --"
        )
        self.summary_label.setObjectName("welcome_text")
        self.summary_label.setWordWrap(True)
        self.summary_label.setMinimumHeight(80)
        summary_layout.addWidget(summary_heading)
        summary_layout.addWidget(self.summary_label)
        layout.addWidget(summary_card)

        results_heading = QLabel("Provider Results and Intelligence Evidence")
        results_heading.setObjectName("welcome_title")
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText(
            "Provider verdicts, reputation information, abuse scores, "
            "pulse details and lookup status will appear here..."
        )
        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, stretch=1)

    def start_lookup(self):
        indicator = self.indicator_input.text().strip()
        if not indicator:
            self.status_label.setText("Enter an IP address or domain first.")
            self.indicator_input.setFocus()
            return

        if self.worker is not None and self.worker.isRunning():
            return

        self.lookup_button.setEnabled(False)
        self.status_label.setText(
            "Threat intelligence lookup running... Please wait."
        )
        self.summary_label.setText("Investigation in progress...")
        self.results_output.setPlainText(
            f"Investigating indicator: {indicator}\n"
            "Contacting configured intelligence providers..."
        )

        self.worker = ThreatIntelligenceWorker(indicator)
        self.worker.result_ready.connect(self.display_results)
        self.worker.error_occurred.connect(self.display_error)
        self.worker.finished.connect(self.lookup_stopped)
        self.worker.start()

    def display_results(self, result):
        providers = result.get("providers", {}) or {}
        status = result.get("status", "unknown")
        indicator = result.get("indicator", self.indicator_input.text().strip())
        indicator_type = result.get("indicator_type", "unknown")

        counts = {}
        for provider_result in providers.values():
            provider_status = str(provider_result.get("status", "unknown")).lower()
            counts[provider_status] = counts.get(provider_status, 0) + 1

        provider_summary = ", ".join(
            f"{name}: {data.get('status', 'unknown')}"
            for name, data in providers.items()
        ) or "No provider results returned"

        self.summary_label.setText(
            f"Indicator: {indicator}\n"
            f"Type: {indicator_type.upper()}\n"
            f"Lookup Status: {status.upper()}\n"
            f"Provider Results: {provider_summary}"
        )

        if status == "skipped":
            message = result.get("message", "External lookup was skipped.")
            self.status_label.setText(message)
        else:
            self.status_label.setText(
                f"Lookup completed. {len(providers)} provider result(s) received."
            )

        self.results_output.setPlainText(
            json.dumps(result, indent=4, default=str)
        )

    def display_error(self, error_message):
        self.summary_label.setText("Lookup Status: FAILED")
        self.results_output.setPlainText(
            f"THREAT INTELLIGENCE LOOKUP FAILED\n\n{error_message}"
        )
        self.status_label.setText(
            "Threat intelligence lookup failed. Check the details below."
        )

    def lookup_stopped(self):
        self.lookup_button.setEnabled(True)



# ============================================================
# MITRE ATT&CK MAPPING
# ============================================================

class MitreAttackPage(QWidget):
    """Explore local MITRE ATT&CK techniques and detection-rule mappings."""

    def __init__(self):
        super().__init__()
        self.mapper = MitreAttackMapper()
        self._setup_ui()
        self.load_techniques()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(12)

        title = QLabel("MITRE ATT&CK Mapping")
        title.setObjectName("page_title")
        description = QLabel(
            "Explore ATT&CK techniques and inspect how local threat-detection "
            "rules map to adversary tactics and techniques."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(description)

        actions = QFrame()
        actions.setObjectName("metric_card")
        actions_layout = QVBoxLayout(actions)
        actions_layout.setContentsMargins(18, 15, 18, 15)
        actions_layout.setSpacing(9)

        row = QHBoxLayout()
        self.rule_input = QLineEdit()
        self.rule_input.setPlaceholderText("Enter a detection rule ID, e.g. TD-001")
        self.lookup_button = QPushButton("Look Up Rule Mapping")
        self.lookup_button.setObjectName("primary_button")
        self.lookup_button.clicked.connect(self.lookup_rule)
        self.refresh_button = QPushButton("Refresh ATT&CK Data")
        self.refresh_button.setObjectName("action_button")
        self.refresh_button.clicked.connect(self.load_techniques)
        row.addWidget(self.rule_input, 1)
        row.addWidget(self.lookup_button)
        row.addWidget(self.refresh_button)
        actions_layout.addLayout(row)
        self.status_label = QLabel("Loading local ATT&CK mappings...")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)
        actions_layout.addWidget(self.status_label)
        layout.addWidget(actions)

        results_title = QLabel("ATT&CK Techniques and Rule Mappings")
        results_title.setObjectName("welcome_title")
        layout.addWidget(results_title)
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText("ATT&CK technique information will appear here...")
        layout.addWidget(self.results_output, 1)

    def load_techniques(self):
        try:
            techniques = self.mapper.list_techniques()
            mappings = self.mapper.list_mappings()
            result = {
                "total_techniques": len(techniques),
                "total_rule_mappings": len(mappings),
                "techniques": techniques,
                "rule_mappings": mappings,
            }
            self.results_output.setPlainText(json.dumps(result, indent=4, default=str))
            self.status_label.setText(
                f"Loaded {len(techniques)} techniques and {len(mappings)} rule mappings."
            )
        except Exception as exc:
            self.results_output.setPlainText(f"MITRE ATT&CK LOAD FAILED\n\n{exc}")
            self.status_label.setText("Could not load ATT&CK mapping data.")

    def lookup_rule(self):
        rule_id = self.rule_input.text().strip()
        if not rule_id:
            self.status_label.setText("Enter a detection rule ID first.")
            return
        try:
            result = self.mapper.get_rule_mapping(rule_id)
            if result is None:
                self.results_output.setPlainText(f"No ATT&CK mapping found for {rule_id}.")
                self.status_label.setText("No mapping found.")
                return
            self.results_output.setPlainText(json.dumps(result, indent=4, default=str))
            self.status_label.setText(f"Displayed ATT&CK mapping for {rule_id}.")
        except Exception as exc:
            self.results_output.setPlainText(f"RULE MAPPING LOOKUP FAILED\n\n{exc}")
            self.status_label.setText("Rule mapping lookup failed.")


# ============================================================
# EVIDENCE AND CASE MANAGEMENT
# ============================================================

class EvidenceManagementPage(QWidget):
    """Manage investigation cases, evidence integrity and manifests."""

    def __init__(self):
        super().__init__()
        self.manager = EvidenceManager(db_path="data/evidence.db")
        self.exporter = EvidenceManifestExporter(self.manager)
        self.selected_file = None
        self._setup_ui()
        self.list_cases()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(12)

        title = QLabel("Evidence Management")
        title.setObjectName("page_title")
        description = QLabel(
            "Create investigation cases, register original evidence files, "
            "verify SHA-256 integrity and chain of custody, and export case manifests."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(description)

        case_card = QFrame()
        case_card.setObjectName("metric_card")
        case_layout = QVBoxLayout(case_card)
        case_layout.setContentsMargins(18, 15, 18, 15)
        case_layout.setSpacing(8)
        case_heading = QLabel("Investigation Case")
        case_heading.setObjectName("welcome_title")
        case_layout.addWidget(case_heading)

        case_row = QHBoxLayout()
        self.case_name_input = QLineEdit()
        self.case_name_input.setPlaceholderText("Case name")
        self.examiner_input = QLineEdit()
        self.examiner_input.setPlaceholderText("Examiner / investigator")
        case_row.addWidget(self.case_name_input, 2)
        case_row.addWidget(self.examiner_input, 2)
        case_layout.addLayout(case_row)

        self.case_description_input = QLineEdit()
        self.case_description_input.setPlaceholderText("Case description (optional)")
        case_layout.addWidget(self.case_description_input)

        case_buttons = QHBoxLayout()
        create_case_button = QPushButton("Create Case")
        create_case_button.setObjectName("primary_button")
        create_case_button.setStyleSheet("""
            QPushButton {
                background-color: #2563eb;
                color: white;
                border: 1px solid #1d4ed8;
                border-radius: 6px;
                padding: 10px 18px;
                min-height: 20px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1d4ed8;
            }
            QPushButton:disabled {
                background-color: #94a3b8;
                color: white;
            }
        """)
        create_case_button.clicked.connect(self.create_case)
        list_cases_button = QPushButton("Refresh Case List")
        list_cases_button.setObjectName("action_button")
        list_cases_button.clicked.connect(self.list_cases)
        case_buttons.addWidget(create_case_button)
        case_buttons.addWidget(list_cases_button)
        case_layout.addLayout(case_buttons)
        layout.addWidget(case_card)

        evidence_card = QFrame()
        evidence_card.setObjectName("metric_card")
        evidence_layout = QVBoxLayout(evidence_card)
        evidence_layout.setContentsMargins(18, 15, 18, 15)
        evidence_layout.setSpacing(8)
        evidence_heading = QLabel("Register and Verify Evidence")
        evidence_heading.setObjectName("welcome_title")
        evidence_layout.addWidget(evidence_heading)

        self.case_id_input = QLineEdit()
        self.case_id_input.setPlaceholderText("Case ID (from the case list)")
        evidence_layout.addWidget(self.case_id_input)

        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setReadOnly(True)
        self.file_input.setPlaceholderText("Choose evidence file to register...")
        browse_button = QPushButton("Browse Evidence")
        browse_button.setObjectName("action_button")
        browse_button.clicked.connect(self.browse_evidence)
        file_row.addWidget(self.file_input, 1)
        file_row.addWidget(browse_button)
        evidence_layout.addLayout(file_row)

        self.registered_by_input = QLineEdit()
        self.registered_by_input.setPlaceholderText("Registered by / examiner")
        evidence_layout.addWidget(self.registered_by_input)

        evidence_buttons = QHBoxLayout()
        register_button = QPushButton("Register Evidence")
        register_button.setObjectName("primary_button")
        register_button.setStyleSheet("""
            QPushButton {
                background-color: #2563eb;
                color: white;
                border: 1px solid #1d4ed8;
                border-radius: 6px;
                padding: 10px 18px;
                min-height: 20px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1d4ed8;
            }
            QPushButton:disabled {
                background-color: #94a3b8;
                color: white;
            }
        """)
        register_button.clicked.connect(self.register_evidence)
        list_evidence_button = QPushButton("List Case Evidence")
        list_evidence_button.setObjectName("action_button")
        list_evidence_button.clicked.connect(self.list_evidence)
        evidence_buttons.addWidget(register_button)
        evidence_buttons.addWidget(list_evidence_button)
        evidence_layout.addLayout(evidence_buttons)

        verify_row = QHBoxLayout()
        self.evidence_id_input = QLineEdit()
        self.evidence_id_input.setPlaceholderText("Evidence ID to verify")
        verify_button = QPushButton("Verify SHA-256")
        verify_button.setObjectName("action_button")
        verify_button.clicked.connect(self.verify_evidence)
        chain_button = QPushButton("Verify Custody Chain")
        chain_button.setObjectName("action_button")
        chain_button.clicked.connect(self.verify_custody_chain)
        verify_row.addWidget(self.evidence_id_input, 1)
        verify_row.addWidget(verify_button)
        verify_row.addWidget(chain_button)
        evidence_layout.addLayout(verify_row)
        layout.addWidget(evidence_card)

        manifest_card = QFrame()
        manifest_card.setObjectName("metric_card")
        manifest_layout = QVBoxLayout(manifest_card)
        manifest_layout.setContentsMargins(18, 15, 18, 15)
        manifest_layout.setSpacing(8)
        manifest_heading = QLabel("Evidence Manifest")
        manifest_heading.setObjectName("welcome_title")
        manifest_layout.addWidget(manifest_heading)
        manifest_row = QHBoxLayout()
        self.manifest_path_input = QLineEdit()
        self.manifest_path_input.setPlaceholderText("Output path, e.g. reports/case_manifest.json")
        export_button = QPushButton("Export Case Manifest")
        export_button.setObjectName("primary_button")
        export_button.setStyleSheet("""
            QPushButton {
                background-color: #2563eb;
                color: white;
                border: 1px solid #1d4ed8;
                border-radius: 6px;
                padding: 10px 18px;
                min-height: 20px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1d4ed8;
            }
            QPushButton:disabled {
                background-color: #94a3b8;
                color: white;
            }
        """)
        export_button.clicked.connect(self.export_manifest)
        manifest_row.addWidget(self.manifest_path_input, 1)
        manifest_row.addWidget(export_button)
        manifest_layout.addLayout(manifest_row)
        layout.addWidget(manifest_card)

        self.status_label = QLabel("Evidence database ready.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        output_heading = QLabel("Case and Evidence Activity")
        output_heading.setObjectName("welcome_title")
        layout.addWidget(output_heading)
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setPlaceholderText("Case and evidence records will appear here...")
        layout.addWidget(self.results_output, 1)

    def _display(self, result, message):
        self.results_output.setPlainText(json.dumps(result, indent=4, default=str))
        self.status_label.setText(message)

    def _show_error(self, action, exc):
        self.results_output.setPlainText(f"{action.upper()} FAILED\n\n{exc}")
        self.status_label.setText(f"{action} failed. Check the details below.")

    def create_case(self):
        case_name = self.case_name_input.text().strip()
        examiner = self.examiner_input.text().strip()
        if not case_name or not examiner:
            message = "Enter both a case name and examiner."
            self.status_label.setText(message)
            QMessageBox.warning(self, "Missing case details", message)
            return

        try:
            created_case = self.manager.create_case(
                case_name=case_name,
                examiner=examiner,
                description=self.case_description_input.text().strip(),
            )

            # Refresh the case list without replacing the creation result.
            cases = self.manager.list_cases()
            self.results_output.setPlainText(
                "CASE CREATED SUCCESSFULLY\n\n"
                + json.dumps(created_case, indent=4, default=str)
                + "\n\nALL INVESTIGATION CASES\n\n"
                + json.dumps(cases, indent=4, default=str)
            )
            self.status_label.setText("Investigation case created successfully.")

            # Make the new case ID immediately available for evidence registration.
            if isinstance(created_case, dict):
                new_case_id = created_case.get("case_id", created_case.get("id"))
                if new_case_id is not None:
                    self.case_id_input.setText(str(new_case_id))

            QMessageBox.information(
                self,
                "Case created",
                "Investigation case created successfully.",
            )
        except Exception as exc:
            self._show_error("Create case", exc)
            QMessageBox.critical(
                self,
                "Create case failed",
                str(exc),
            )

    def list_cases(self):
        try:
            result = self.manager.list_cases()
            self._display(result, "Investigation cases loaded.")
        except Exception as exc:
            self._show_error("List cases", exc)

    def browse_evidence(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select Evidence File", "", "All Files (*)"
        )
        if file_path:
            self.selected_file = Path(file_path)
            self.file_input.setText(str(self.selected_file))

    def register_evidence(self):
        case_id = self.case_id_input.text().strip()
        registered_by = self.registered_by_input.text().strip()
        if not case_id or not registered_by or not self.selected_file:
            self.status_label.setText("Enter Case ID and examiner, then select an evidence file.")
            return
        try:
            result = self.manager.register_evidence(
                case_id=case_id,
                file_path=str(self.selected_file),
                registered_by=registered_by,
            )
            self._display(result, "Evidence registered. Original file was not modified by this interface.")
        except Exception as exc:
            self._show_error("Register evidence", exc)

    def list_evidence(self):
        case_id = self.case_id_input.text().strip()
        if not case_id:
            self.status_label.setText("Enter a Case ID first.")
            return
        try:
            result = self.manager.list_evidence(case_id)
            self._display(result, "Evidence records loaded for the selected case.")
        except Exception as exc:
            self._show_error("List evidence", exc)

    def verify_evidence(self):
        evidence_id = self.evidence_id_input.text().strip()
        if not evidence_id:
            self.status_label.setText("Enter an Evidence ID first.")
            return
        try:
            result = self.manager.verify_evidence(evidence_id)
            self._display(result, "Evidence integrity verification completed.")
        except Exception as exc:
            self._show_error("Verify evidence", exc)

    def verify_custody_chain(self):
        evidence_id = self.evidence_id_input.text().strip()
        if not evidence_id:
            self.status_label.setText("Enter an Evidence ID first.")
            return
        try:
            result = self.manager.verify_custody_chain(evidence_id)
            self._display(result, "Chain-of-custody verification completed.")
        except Exception as exc:
            self._show_error("Verify custody chain", exc)

    def export_manifest(self):
        case_id = self.case_id_input.text().strip()
        output_path = self.manifest_path_input.text().strip()
        if not case_id or not output_path:
            self.status_label.setText("Enter a Case ID and manifest output path.")
            return
        try:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            result = self.exporter.export_case_manifest(
                case_id=case_id,
                output_path=output_path,
            )
            self._display(result, f"Case evidence manifest exported to {output_path}.")
        except Exception as exc:
            self._show_error("Export manifest", exc)


# ============================================================
# REPORT GENERATION
# ============================================================

class ReportGenerationWorker(QThread):
    """Run threat detection and generate an investigation report."""

    result_ready = Signal(object)
    error_occurred = Signal(str)

    def __init__(self, capture_path, output_path, report_format,
                 evidence_manifest_path=None):
        super().__init__()
        self.capture_path = Path(capture_path)
        self.output_path = Path(output_path)
        self.report_format = report_format
        self.evidence_manifest_path = evidence_manifest_path

    def run(self):
        try:
            analysis = ThreatDetectionAnalyzer().analyze(str(self.capture_path))
            if not isinstance(analysis, dict):
                raise ValueError("Threat detection did not return a valid analysis result.")

            # The reporting engine uses this field for PCAP metadata and hashing.
            analysis["pcap_file"] = str(self.capture_path.resolve())
            generator = ReportGenerator()

            if self.report_format == "json":
                result = generator.generate_json_report(
                    analysis,
                    self.output_path,
                    self.evidence_manifest_path,
                )
            else:
                result = generator.generate_html_report(
                    analysis,
                    self.output_path,
                    self.evidence_manifest_path,
                )

            self.result_ready.emit(result)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class ReportsPage(QWidget):
    """Generate JSON and HTML investigation reports from a PCAP file."""

    def __init__(self):
        super().__init__()
        self.capture_path = None
        self.manifest_path = None
        self.worker = None
        self._setup_ui()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("Investigation Reports")
        title.setObjectName("page_title")
        description = QLabel(
            "Generate structured JSON or readable HTML investigation reports. "
            "The report includes threat-detection findings, severity totals, "
            "MITRE ATT&CK mappings, PCAP SHA-256 integrity information, and "
            "an optional evidence-manifest verification summary."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(description)

        file_card = QFrame()
        file_card.setObjectName("metric_card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 18, 20, 18)
        file_layout.setSpacing(12)

        heading = QLabel("Report Source")
        heading.setObjectName("welcome_title")
        file_layout.addWidget(heading)

        pcap_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setReadOnly(True)
        self.file_input.setPlaceholderText("Choose a PCAP / PCAPNG / CAP file...")
        browse_pcap = QPushButton("Browse PCAP")
        browse_pcap.setObjectName("action_button")
        browse_pcap.clicked.connect(self.browse_pcap)
        pcap_row.addWidget(self.file_input, 1)
        pcap_row.addWidget(browse_pcap)
        file_layout.addLayout(pcap_row)

        manifest_row = QHBoxLayout()
        self.manifest_input = QLineEdit()
        self.manifest_input.setReadOnly(True)
        self.manifest_input.setPlaceholderText(
            "Optional: choose an exported evidence manifest JSON file..."
        )
        browse_manifest = QPushButton("Browse Manifest")
        browse_manifest.setObjectName("action_button")
        browse_manifest.clicked.connect(self.browse_manifest)
        clear_manifest = QPushButton("Clear")
        clear_manifest.setObjectName("action_button")
        clear_manifest.clicked.connect(self.clear_manifest)
        manifest_row.addWidget(self.manifest_input, 1)
        manifest_row.addWidget(browse_manifest)
        manifest_row.addWidget(clear_manifest)
        file_layout.addLayout(manifest_row)

        button_row = QHBoxLayout()
        self.json_button = QPushButton("Generate JSON Report")
        self.json_button.setObjectName("primary_button")
        self.json_button.setStyleSheet("""
            QPushButton {
                background-color: #2563eb;
                color: #ffffff;
                border: 1px solid #1d4ed8;
                border-radius: 6px;
                padding: 12px 18px;
                min-height: 22px;
                font-weight: 700;
            }
            QPushButton:hover { background-color: #1d4ed8; color: #ffffff; }
            QPushButton:pressed { background-color: #1e40af; color: #ffffff; }
            QPushButton:disabled { background-color: #cbd5e1; color: #475569; border-color: #cbd5e1; }
        """)
        self.json_button.setEnabled(False)
        self.json_button.clicked.connect(lambda: self.generate_report("json"))

        self.html_button = QPushButton("Generate HTML Report")
        self.html_button.setObjectName("primary_button")
        self.html_button.setStyleSheet("""
            QPushButton {
                background-color: #2563eb;
                color: #ffffff;
                border: 1px solid #1d4ed8;
                border-radius: 6px;
                padding: 12px 18px;
                min-height: 22px;
                font-weight: 700;
            }
            QPushButton:hover { background-color: #1d4ed8; color: #ffffff; }
            QPushButton:pressed { background-color: #1e40af; color: #ffffff; }
            QPushButton:disabled { background-color: #cbd5e1; color: #475569; border-color: #cbd5e1; }
        """)
        self.html_button.setEnabled(False)
        self.html_button.clicked.connect(lambda: self.generate_report("html"))
        button_row.addWidget(self.json_button)
        button_row.addWidget(self.html_button)
        file_layout.addLayout(button_row)

        self.status_label = QLabel("Select a PCAP file to generate a report.")
        self.status_label.setObjectName("page_description")
        self.status_label.setWordWrap(True)
        file_layout.addWidget(self.status_label)
        layout.addWidget(file_card)

        results_heading = QLabel("Report Generation Details")
        results_heading.setObjectName("welcome_title")
        self.results_output = QPlainTextEdit()
        self.results_output.setReadOnly(True)
        self.results_output.setMinimumHeight(180)
        self.results_output.setPlaceholderText(
            "Report generation results and saved file location will appear here..."
        )
        layout.addWidget(results_heading)
        layout.addWidget(self.results_output, 1)

    def browse_pcap(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP for Report Generation",
            "",
            "Packet Capture Files (*.pcap *.pcapng *.cap);;All Files (*)",
        )
        if file_path:
            self.capture_path = Path(file_path)
            self.file_input.setText(str(self.capture_path))
            self.json_button.setEnabled(True)
            self.html_button.setEnabled(True)
            self.results_output.clear()
            self.status_label.setText(f"Selected PCAP: {self.capture_path.name}")

    def browse_manifest(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Evidence Manifest",
            "",
            "JSON Files (*.json);;All Files (*)",
        )
        if file_path:
            self.manifest_path = Path(file_path)
            self.manifest_input.setText(str(self.manifest_path))
            self.status_label.setText(
                "Evidence manifest selected. It will be verified during report generation."
            )

    def clear_manifest(self):
        self.manifest_path = None
        self.manifest_input.clear()
        self.status_label.setText("Optional evidence manifest cleared.")

    def generate_report(self, report_format):
        if not self.capture_path:
            self._show_themed_message(
                "PCAP Required", "Please select a PCAP file first.",
                QMessageBox.Icon.Warning,
            )
            return
        if self.worker is not None and self.worker.isRunning():
            return

        suffix = ".json" if report_format == "json" else ".html"
        default_name = f"{self.capture_path.stem}_report{suffix}"
        default_path = Path("reports") / default_name
        output_path, _ = QFileDialog.getSaveFileName(
            self,
            f"Save {report_format.upper()} Investigation Report",
            str(default_path),
            "JSON Reports (*.json);;All Files (*)" if report_format == "json"
            else "HTML Reports (*.html *.htm);;All Files (*)",
        )
        if not output_path:
            return

        output = Path(output_path)
        if output.suffix.lower() not in (".json",) if report_format == "json" else output.suffix.lower() not in (".html", ".htm"):
            output = output.with_suffix(suffix)

        self._set_busy(True)
        self.status_label.setText(
            f"Generating {report_format.upper()} report... Running threat detection."
        )
        self.results_output.setPlainText(
            "Analyzing the selected PCAP and preparing the investigation report...\n"
            "Please wait."
        )

        manifest = str(self.manifest_path) if self.manifest_path else None
        self.worker = ReportGenerationWorker(
            self.capture_path, output, report_format, manifest
        )
        self.worker.result_ready.connect(self.report_completed)
        self.worker.error_occurred.connect(self.report_failed)
        self.worker.finished.connect(lambda: self._set_busy(False))
        self.worker.start()

    def _set_busy(self, busy):
        enabled = self.capture_path is not None and not busy
        self.json_button.setEnabled(enabled)
        self.html_button.setEnabled(enabled)

    def report_completed(self, result):
        output_path = result.get("output_path", "")
        details = (
            "REPORT GENERATED SUCCESSFULLY\n"
            "=" * 34 + "\n\n"
            f"Format: {str(result.get('format', '')).upper()}\n"
            f"Status: {result.get('status', 'success')}\n"
            f"Total Alerts: {result.get('total_alerts', 0)}\n"
            f"Saved To: {output_path}\n\n"
            "The report contains the threat-detection findings and available "
            "PCAP integrity / MITRE ATT&CK information."
        )
        self.results_output.setPlainText(details)
        self.status_label.setText(
            f"{str(result.get('format', 'Report')).upper()} report saved successfully."
        )
        self._show_themed_message(
            "Report Created",
            f"Investigation report created successfully.\n\n{output_path}",
            QMessageBox.Icon.Information,
        )

    def report_failed(self, error_message):
        self.results_output.setPlainText(
            f"REPORT GENERATION FAILED\n\n{error_message}"
        )
        self.status_label.setText("Report generation failed. Check the error above.")
        self._show_themed_message(
            "Report Generation Failed", error_message,
            QMessageBox.Icon.Critical,
        )

    def _show_themed_message(self, title, message, icon):
        """Show a readable message box regardless of the Windows theme."""
        dialog = QMessageBox(self)
        dialog.setWindowTitle(title)
        dialog.setText(message)
        dialog.setIcon(icon)
        dialog.setStandardButtons(QMessageBox.StandardButton.Ok)
        dialog.setStyleSheet("""
            QMessageBox {
                background-color: #ffffff;
                color: #172554;
                font-family: "Segoe UI";
                font-size: 13px;
            }
            QMessageBox QLabel {
                background-color: #ffffff;
                color: #172554;
                min-width: 380px;
                padding: 8px;
            }
            QMessageBox QPushButton {
                background-color: #2563eb;
                color: #ffffff;
                border: 1px solid #1d4ed8;
                border-radius: 5px;
                min-width: 80px;
                padding: 8px 18px;
                font-weight: 700;
            }
            QMessageBox QPushButton:hover {
                background-color: #1d4ed8;
                color: #ffffff;
            }
            QMessageBox QPushButton:pressed {
                background-color: #1e40af;
                color: #ffffff;
            }
        """)
        dialog.exec()


# ============================================================
# MAIN WINDOW
# ============================================================

class MainWindow(QMainWindow):
    """Main application window."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("SOC PCAP Analyzer")
        self.resize(1320, 700)
        self.setMinimumSize(1000, 600)

        self.navigation_buttons = {}
        self.pages = {}

        self._setup_ui()
        self.show_page("Dashboard")

    def _setup_ui(self):
        central = QWidget()
        central.setObjectName("central_widget")
        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(235)

        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(15, 20, 15, 15)
        sidebar_layout.setSpacing(8)

        brand_top = QLabel("SOC PCAP")
        brand_top.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_top.setStyleSheet("""
            color: white;
            font-size: 22px;
            font-weight: bold;
            padding-top: 12px;
        """)

        brand_bottom = QLabel("ANALYZER")
        brand_bottom.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_bottom.setStyleSheet("""
            color: white;
            font-size: 22px;
            font-weight: bold;
            padding-bottom: 8px;
        """)

        sidebar_layout.addWidget(brand_top)
        sidebar_layout.addWidget(brand_bottom)

        tagline = QLabel("NETWORK THREAT INVESTIGATION")
        tagline.setObjectName("sidebar_tagline")
        tagline.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sidebar_layout.addWidget(tagline)

        separator = QFrame()
        separator.setFrameShape(QFrame.Shape.HLine)
        separator.setObjectName("separator")
        sidebar_layout.addWidget(separator)

        navigation_label = QLabel("MAIN MENU")
        navigation_label.setObjectName("section_label")
        sidebar_layout.addWidget(navigation_label)

        menu_items = [
            "Dashboard",
            "PCAP Analysis",
            "DNS Analysis",
            "TCP/UDP Flows",
            "HTTP Analysis",
            "TLS Analysis",
            "Port Analysis",
            "Threat Detection",
            "Threat Intelligence",
            "MITRE ATT&CK",
            "Evidence Management",
            "Reports",
        ]

        for item in menu_items:
            button = QPushButton(item)
            button.setObjectName("nav_button")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setCheckable(True)
            button.clicked.connect(
                lambda checked=False, name=item: self.show_page(name)
            )
            sidebar_layout.addWidget(button)
            self.navigation_buttons[item] = button

        sidebar_layout.addStretch()

        version = QLabel("SOC PCAP Analyzer  |  v1.0")
        version.setObjectName("version_label")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sidebar_layout.addWidget(version)

        content_area = QWidget()
        content_area.setObjectName("content_area")
        content_layout = QVBoxLayout(content_area)
        content_layout.setContentsMargins(25, 20, 25, 15)
        content_layout.setSpacing(15)

        header = QFrame()
        header.setObjectName("top_header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 12, 20, 12)

        header_title = QLabel(
            "Advanced Network Threat Intelligence "
            "& Investigation Toolkit"
        )
        header_title.setObjectName("header_title")
        header_title.setWordWrap(True)

        header_status = QLabel("● SYSTEM READY")
        header_status.setObjectName("header_status")

        header_layout.addWidget(header_title)
        header_layout.addStretch()
        header_layout.addWidget(header_status)
        content_layout.addWidget(header)

        self.stack = QStackedWidget()
        self.stack.setObjectName("page_stack")
        self.stack.setStyleSheet(
            "QStackedWidget { background-color: #f1f5f9; border: none; }"
        )
        content_layout.addWidget(self.stack, stretch=1)

        for item in menu_items:
            if item == "Dashboard":
                page = self._create_dashboard_page()
            elif item == "PCAP Analysis":
                page = PCAPAnalysisPage()
            elif item == "DNS Analysis":
                page = DNSAnalysisPage()
            elif item == "TCP/UDP Flows":
                page = FlowAnalysisPage()
                page.setMinimumHeight(720)
            elif item == "HTTP Analysis":
                page = HTTPAnalysisPage()
            elif item == "TLS Analysis":
                page = TLSAnalysisPage()
            elif item == "Port Analysis":
                page = PortAnalysisPage()
            elif item == "Threat Detection":
                page = ThreatDetectionPage()
            elif item == "Threat Intelligence":
                page = ThreatIntelligencePage()
            elif item == "MITRE ATT&CK":
                page = MitreAttackPage()
            elif item == "Evidence Management":
                page = EvidenceManagementPage()
            elif item == "Reports":
                page = ReportsPage()
            else:
                page = self._create_placeholder_page(item)

            page.setObjectName("workspace_page")
            page.setAutoFillBackground(True)

            scroll_area = QScrollArea()
            scroll_area.setObjectName("workspace_scroll_area")
            scroll_area.setWidgetResizable(True)
            scroll_area.setFrameShape(QFrame.Shape.NoFrame)
            scroll_area.setHorizontalScrollBarPolicy(
                Qt.ScrollBarPolicy.ScrollBarAsNeeded
            )
            scroll_area.setVerticalScrollBarPolicy(
                Qt.ScrollBarPolicy.ScrollBarAsNeeded
            )
            scroll_area.setStyleSheet("""
                QScrollArea {
                    background-color: #f1f5f9;
                    border: none;
                }
            """)
            scroll_area.viewport().setStyleSheet(
                "background-color: #f1f5f9; border: none;"
            )
            scroll_area.setWidget(page)

            self.pages[item] = scroll_area
            self.stack.addWidget(scroll_area)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(content_area, stretch=1)
        self.setCentralWidget(central)

        self.setStyleSheet("""
            QWidget {
                font-family: "Segoe UI";
            }

            QMainWindow, #central_widget, #content_area {
                background-color: #f1f5f9;
            }

            #sidebar {
                background-color: #111c35;
            }

            #sidebar_tagline {
                color: #94a3b8;
                font-size: 9px;
                font-weight: bold;
                padding-bottom: 12px;
            }

            #separator {
                background-color: #334155;
                max-height: 1px;
                border: none;
                margin-top: 5px;
                margin-bottom: 10px;
            }

            #section_label {
                color: #94a3b8;
                font-size: 10px;
                font-weight: bold;
                padding: 5px;
            }

            #nav_button {
                background-color: transparent;
                color: #cbd5e1;
                border: none;
                border-radius: 5px;
                text-align: left;
                padding: 9px 12px;
                min-height: 18px;
                font-size: 12px;
            }

            #nav_button:hover {
                background-color: #263653;
                color: white;
            }

            #nav_button:checked {
                background-color: #2563eb;
                color: white;
                font-weight: bold;
            }

            #version_label {
                color: #94a3b8;
                font-size: 10px;
                padding: 8px;
            }

            #top_header {
                background-color: white;
                border: 1px solid #e2e8f0;
                border-radius: 7px;
            }

            #header_title {
                color: #172554;
                font-size: 14px;
                font-weight: bold;
            }

            #header_status {
                color: #15803d;
                font-size: 10px;
                font-weight: bold;
            }

            #page_stack {
                background-color: #f1f5f9;
                border: none;
            }

            #workspace_page {
                background-color: #f1f5f9;
            }

            #page_title {
                color: #172554;
                font-size: 25px;
                font-weight: bold;
                padding-top: 3px;
                padding-bottom: 3px;
            }

            #page_description {
                color: #475569;
                font-size: 13px;
                padding-top: 2px;
                padding-bottom: 2px;
            }

            #metric_card {
                background-color: white;
                border: 1px solid #e2e8f0;
                border-radius: 8px;
            }

            #metric_title {
                color: #475569;
                font-size: 12px;
                font-weight: bold;
            }

            #metric_value {
                color: #172554;
                font-size: 23px;
                font-weight: bold;
            }

            #welcome_card {
                background-color: white;
                border: 1px solid #e2e8f0;
                border-radius: 8px;
                padding: 15px;
            }

            #welcome_title {
                color: #172554;
                font-size: 18px;
                font-weight: bold;
                padding-top: 3px;
                padding-bottom: 3px;
            }

            #welcome_text {
                color: #475569;
                font-size: 13px;
                padding-top: 2px;
                padding-bottom: 2px;
            }

            #placeholder_card {
                background-color: white;
                border: 1px solid #e2e8f0;
                border-radius: 8px;
            }

            #placeholder_message {
                color: #475569;
                font-size: 15px;
            }

            #action_button {
                background-color: #e2e8f0;
                color: #172554;
                border: none;
                border-radius: 5px;
                padding: 10px 18px;
                font-weight: bold;
            }

            #action_button:hover {
                background-color: #cbd5e1;
            }

            #primary_button {
                background-color: #2563eb;
                color: white;
                border: none;
                border-radius: 5px;
                padding: 12px;
                min-height: 20px;
                font-weight: bold;
            }

            #primary_button:hover {
                background-color: #1d4ed8;
            }

            #primary_button:disabled {
                background-color: #94a3b8;
                color: #e2e8f0;
            }

            QLineEdit {
                background-color: white;
                color: #1e293b;
                border: 1px solid #cbd5e1;
                border-radius: 5px;
                padding: 9px;
                min-height: 18px;
                selection-background-color: #2563eb;
            }

            QPlainTextEdit {
                background-color: white;
                color: #1e293b;
                border: 1px solid #cbd5e1;
                border-radius: 7px;
                padding: 10px;
                font-family: Consolas;
                font-size: 12px;
                selection-background-color: #2563eb;
            }

            QScrollBar:vertical {
                background-color: #e2e8f0;
                width: 10px;
                margin: 0;
                border: none;
            }

            QScrollBar::handle:vertical {
                background-color: #94a3b8;
                min-height: 25px;
                border-radius: 4px;
            }

            QScrollBar::handle:vertical:hover {
                background-color: #64748b;
            }

            QScrollBar::add-line:vertical,
            QScrollBar::sub-line:vertical {
                height: 0;
                border: none;
            }

            QScrollBar:horizontal {
                background-color: #e2e8f0;
                height: 10px;
                border: none;
            }

            QScrollBar::handle:horizontal {
                background-color: #94a3b8;
                min-width: 25px;
                border-radius: 4px;
            }

            QScrollBar::add-line:horizontal,
            QScrollBar::sub-line:horizontal {
                width: 0;
                border: none;
            }
        """)

        self.statusBar().showMessage("Ready")

    def _create_dashboard_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(5, 10, 5, 5)
        layout.setSpacing(15)

        title = QLabel("Dashboard")
        title.setObjectName("page_title")

        description = QLabel(
            "Network security monitoring and investigation workspace."
        )
        description.setObjectName("page_description")
        description.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(description)

        cards_layout = QGridLayout()
        cards_layout.setSpacing(12)

        cards = [
            ("PCAP INVESTIGATION", "Ready", "Packet capture analysis"),
            ("DNS ANALYSIS", "Ready", "DNS query investigation"),
            ("TCP/UDP FLOWS", "Ready", "Bidirectional flow investigation"),
            ("THREAT DETECTION", "Ready", "Network threat analysis"),
            ("THREAT INTELLIGENCE", "Ready", "Indicator investigation"),
        ]

        for index, (card_title, value, detail_text) in enumerate(cards):
            card = QFrame()
            card.setObjectName("metric_card")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(15, 15, 15, 15)
            card_layout.setSpacing(8)

            heading = QLabel(card_title)
            heading.setObjectName("metric_title")

            number = QLabel(value)
            number.setObjectName("metric_value")

            detail = QLabel(detail_text)
            detail.setObjectName("page_description")
            detail.setWordWrap(True)

            card_layout.addWidget(heading)
            card_layout.addWidget(number)
            card_layout.addWidget(detail)
            cards_layout.addWidget(card, index // 2, index % 2)

        layout.addLayout(cards_layout)

        welcome = QFrame()
        welcome.setObjectName("welcome_card")
        welcome_layout = QVBoxLayout(welcome)
        welcome_layout.setContentsMargins(20, 20, 20, 20)
        welcome_layout.setSpacing(12)

        welcome_title = QLabel("Welcome to SOC PCAP Analyzer")
        welcome_title.setObjectName("welcome_title")

        welcome_text = QLabel(
            "Your advanced network forensics and threat investigation "
            "workspace.\n\n"
            "Use the navigation panel to access the available analysis "
            "modules.\n\n"
            "PCAP, DNS and TCP/UDP flow analysis are now connected "
            "to the analysis engine."
        )
        welcome_text.setObjectName("welcome_text")
        welcome_text.setWordWrap(True)

        welcome_layout.addWidget(welcome_title)
        welcome_layout.addWidget(welcome_text)
        layout.addWidget(welcome)
        layout.addStretch()

        return page

    def _create_placeholder_page(self, module_name):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(5, 10, 5, 5)

        title = QLabel(module_name)
        title.setObjectName("page_title")

        description = QLabel(f"{module_name} workspace")
        description.setObjectName("page_description")

        card = QFrame()
        card.setObjectName("placeholder_card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 40, 20, 40)

        message = QLabel(
            f"{module_name} interface will be connected "
            "to the analysis engine in a later development step."
        )
        message.setObjectName("placeholder_message")
        message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        message.setWordWrap(True)

        card_layout.addWidget(message)
        layout.addWidget(title)
        layout.addWidget(description)
        layout.addWidget(card, stretch=1)

        return page

    def show_page(self, page_name):
        page = self.pages.get(page_name)
        if page is None:
            return

        self.stack.setCurrentWidget(page)

        for name, button in self.navigation_buttons.items():
            button.setChecked(name == page_name)

        self.statusBar().showMessage(f"{page_name} workspace")


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()

"""
analyzer.py
===========
High-level orchestrator that ties together capture parsing, protocol
analysis, TCP/DNS/HTTP analysis, suspicious-indicator detection, and
report generation into a single cohesive workflow.
"""

import logging
import os
from typing import Any, Dict, Optional

from dns_analysis import DNSAnalyzer
from http_analysis import HTTPAnalyzer
from parser import PacketParser
from protocol_analyzer import ProtocolAnalyzer
from report_generator import ReportGenerator
from tcp_analysis import TCPAnalyzer

import utils


class PacketAnalyzer:
    """
    Coordinates the full packet-analysis workflow for a single capture
    file: parsing, per-protocol analysis, suspicious-indicator
    detection, and report generation.
    """

    def __init__(self, file_path: str) -> None:
        """
        Args:
            file_path: Path to the .pcap or .pcapng file to analyze.
        """
        self.file_path: str = file_path
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)

        self.parser: PacketParser = PacketParser(file_path)
        self.report_generator: ReportGenerator = ReportGenerator()

        # Populated once packets have been loaded.
        self._packets_loaded: bool = False
        self.protocol_analyzer: Optional[ProtocolAnalyzer] = None
        self.tcp_analyzer: Optional[TCPAnalyzer] = None
        self.dns_analyzer: Optional[DNSAnalyzer] = None
        self.http_analyzer: Optional[HTTPAnalyzer] = None

        # Cached results from the most recent full analysis run.
        self.last_results: Optional[Dict[str, Any]] = None

    def load(self) -> None:
        """
        Load the capture file and initialize all sub-analyzers.

        Raises:
            CaptureParseError: If the capture file cannot be parsed.
        """
        packets = self.parser.load_packets()
        self.protocol_analyzer = ProtocolAnalyzer(packets)
        self.tcp_analyzer = TCPAnalyzer(packets)
        self.dns_analyzer = DNSAnalyzer(packets)
        self.http_analyzer = HTTPAnalyzer(packets)
        self._packets_loaded = True

    def _ensure_loaded(self) -> None:
        """Load packets if they have not already been loaded."""
        if not self._packets_loaded:
            self.load()

    def run_full_analysis(self) -> Dict[str, Any]:
        """
        Execute the complete analysis pipeline and return a single
        aggregated results dictionary.

        Returns:
            A dictionary containing overview info plus results from
            every analysis module (protocol, TCP, DNS, HTTP) and
            suspicious-activity indicators.
        """
        self._ensure_loaded()
        self.logger.info("Running full analysis on %s", self.file_path)

        assert self.protocol_analyzer is not None
        assert self.tcp_analyzer is not None
        assert self.dns_analyzer is not None
        assert self.http_analyzer is not None

        packet_summaries = self.protocol_analyzer.extract_all_packet_summaries()

        results: Dict[str, Any] = {
            "overview": {
                "file_name": os.path.basename(self.file_path),
                "file_path": self.file_path,
                "total_packets": self.parser.get_total_packets(),
                "capture_duration_seconds": self.parser.get_capture_duration(),
            },
            "protocol_analysis": {
                "protocol_distribution": self.protocol_analyzer.get_protocol_distribution(),
                "unknown_protocols": self.protocol_analyzer.get_unknown_protocols(),
            },
            "tcp_analysis": {
                "flag_counts": self.tcp_analyzer.count_tcp_flags(),
                "handshake_analysis": self.tcp_analyzer.analyze_handshakes(),
                "syn_counts_by_source": self.tcp_analyzer.get_syn_counts_by_source(),
            },
            "dns_analysis": self.dns_analyzer.analyze(),
            "http_analysis": self.http_analyzer.analyze(),
            "packets": packet_summaries,
        }

        results["traffic_bursts"] = self.report_generator.detect_traffic_bursts(
            packet_summaries
        )
        results["suspicious_indicators"] = self.report_generator.detect_suspicious_indicators(
            results
        )

        self.last_results = results
        self.logger.info("Full analysis complete for %s", self.file_path)
        return results

    def get_tcp_analysis(self) -> Dict[str, Any]:
        """
        Run (or reuse) full analysis and return only the TCP section.

        Returns:
            TCP analysis results dictionary.
        """
        results = self.last_results or self.run_full_analysis()
        return results["tcp_analysis"]

    def get_dns_analysis(self) -> Dict[str, Any]:
        """
        Run (or reuse) full analysis and return only the DNS section.

        Returns:
            DNS analysis results dictionary.
        """
        results = self.last_results or self.run_full_analysis()
        return results["dns_analysis"]

    def get_http_analysis(self) -> Dict[str, Any]:
        """
        Run (or reuse) full analysis and return only the HTTP section.

        Returns:
            HTTP analysis results dictionary.
        """
        results = self.last_results or self.run_full_analysis()
        return results["http_analysis"]

    def generate_reports(self) -> Dict[str, str]:
        """
        Generate the console summary, JSON report, and TXT report from
        the most recent (or a freshly run) full analysis.

        Returns:
            A dictionary with the paths to the generated JSON and TXT
            report files.
        """
        results = self.last_results or self.run_full_analysis()

        self.report_generator.print_console_summary(results)
        json_path = self.report_generator.save_json_report(results)
        txt_path = self.report_generator.save_txt_report(results)

        return {"json_report": json_path, "txt_report": txt_path}

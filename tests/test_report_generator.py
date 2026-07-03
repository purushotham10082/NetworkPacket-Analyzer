"""
test_report_generator.py
=========================
Unit tests for ReportGenerator's suspicious-indicator detection and
traffic burst detection logic. These tests use synthetic analysis
data and do not require an actual capture file.
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import config  # noqa: E402
from report_generator import ReportGenerator  # noqa: E402


class TestSuspiciousIndicators(unittest.TestCase):
    """Tests for ReportGenerator.detect_suspicious_indicators."""

    def setUp(self) -> None:
        self.temp_output_dir = tempfile.mkdtemp()
        self.generator = ReportGenerator(output_dir=self.temp_output_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_output_dir, ignore_errors=True)

    def test_high_syn_count_detected(self) -> None:
        analysis_results = {
            "tcp_analysis": {
                "syn_counts_by_source": {
                    "10.0.0.5": config.SYN_FLOOD_THRESHOLD + 1
                }
            },
            "dns_analysis": {"domain_query_frequency": {}},
            "traffic_bursts": [],
            "protocol_analysis": {"unknown_protocols": []},
        }
        indicators = self.generator.detect_suspicious_indicators(analysis_results)
        self.assertTrue(any("SYN packet count" in i for i in indicators))

    def test_low_syn_count_not_flagged(self) -> None:
        analysis_results = {
            "tcp_analysis": {"syn_counts_by_source": {"10.0.0.5": 2}},
            "dns_analysis": {"domain_query_frequency": {}},
            "traffic_bursts": [],
            "protocol_analysis": {"unknown_protocols": []},
        }
        indicators = self.generator.detect_suspicious_indicators(analysis_results)
        self.assertEqual(indicators, [])

    def test_repeated_dns_query_detected(self) -> None:
        analysis_results = {
            "tcp_analysis": {"syn_counts_by_source": {}},
            "dns_analysis": {
                "domain_query_frequency": {
                    "example.com": config.REPEATED_DNS_QUERY_THRESHOLD + 5
                }
            },
            "traffic_bursts": [],
            "protocol_analysis": {"unknown_protocols": []},
        }
        indicators = self.generator.detect_suspicious_indicators(analysis_results)
        self.assertTrue(any("Repeated DNS queries" in i for i in indicators))

    def test_unknown_protocol_detected(self) -> None:
        analysis_results = {
            "tcp_analysis": {"syn_counts_by_source": {}},
            "dns_analysis": {"domain_query_frequency": {}},
            "traffic_bursts": [],
            "protocol_analysis": {"unknown_protocols": ["MYSTERYPROTO"]},
        }
        indicators = self.generator.detect_suspicious_indicators(analysis_results)
        self.assertTrue(any("MYSTERYPROTO" in i for i in indicators))

    def test_no_indicators_when_clean(self) -> None:
        analysis_results = {
            "tcp_analysis": {"syn_counts_by_source": {}},
            "dns_analysis": {"domain_query_frequency": {}},
            "traffic_bursts": [],
            "protocol_analysis": {"unknown_protocols": []},
        }
        indicators = self.generator.detect_suspicious_indicators(analysis_results)
        self.assertEqual(indicators, [])


class TestTrafficBurstDetection(unittest.TestCase):
    """Tests for ReportGenerator.detect_traffic_bursts."""

    def setUp(self) -> None:
        self.temp_output_dir = tempfile.mkdtemp()
        self.generator = ReportGenerator(output_dir=self.temp_output_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_output_dir, ignore_errors=True)

    def test_no_burst_with_few_packets(self) -> None:
        summaries = [
            {"timestamp": "2026-01-01 10:00:00.000000"},
            {"timestamp": "2026-01-01 10:00:00.100000"},
        ]
        bursts = self.generator.detect_traffic_bursts(summaries)
        self.assertEqual(bursts, [])

    def test_burst_detected_with_many_packets_in_window(self) -> None:
        base_time = "2026-01-01 10:00:00."
        summaries = [
            {"timestamp": f"{base_time}{str(i).zfill(6)}"}
            for i in range(config.TRAFFIC_BURST_PACKET_COUNT + 10)
        ]
        bursts = self.generator.detect_traffic_bursts(summaries)
        self.assertTrue(len(bursts) > 0)

    def test_ignores_unknown_timestamps(self) -> None:
        summaries = [{"timestamp": "Unknown"} for _ in range(500)]
        bursts = self.generator.detect_traffic_bursts(summaries)
        self.assertEqual(bursts, [])


class TestReportFileGeneration(unittest.TestCase):
    """Tests that JSON and TXT reports are written to disk correctly."""

    def setUp(self) -> None:
        self.temp_output_dir = tempfile.mkdtemp()
        self.generator = ReportGenerator(output_dir=self.temp_output_dir)
        self.sample_results = {
            "overview": {
                "file_name": "sample.pcap",
                "total_packets": 10,
                "capture_duration_seconds": 5.0,
            },
            "protocol_analysis": {"protocol_distribution": {"TCP": 10}},
            "tcp_analysis": {
                "flag_counts": {"SYN": 2, "ACK": 5, "FIN": 1, "RST": 0},
                "handshake_analysis": {
                    "total_tcp_connections": 1,
                    "complete_handshakes": 1,
                    "incomplete_handshakes": 0,
                },
            },
            "dns_analysis": {
                "total_dns_queries": 0,
                "total_dns_responses": 0,
                "unique_domains_requested": [],
            },
            "http_analysis": {
                "http_methods": {},
                "hosts": [],
                "response_status_codes": {},
            },
            "suspicious_indicators": [],
        }

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_output_dir, ignore_errors=True)

    def test_json_report_created(self) -> None:
        path = self.generator.save_json_report(self.sample_results, "test_report.json")
        self.assertTrue(os.path.isfile(path))

    def test_txt_report_created(self) -> None:
        path = self.generator.save_txt_report(self.sample_results, "test_report.txt")
        self.assertTrue(os.path.isfile(path))
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("NETWORK PACKET ANALYZER", content)


if __name__ == "__main__":
    unittest.main()

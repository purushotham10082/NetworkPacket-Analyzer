"""
report_generator.py
====================
Builds suspicious-traffic indicators from analysis results and writes
console, JSON, and TXT reports summarizing the full capture analysis.

All heuristics here are simple, transparent, defensive triage aids —
not a substitute for a full intrusion detection system.
"""

import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List

import config
import utils


class ReportGenerator:
    """
    Aggregates analysis results, derives suspicious-activity indicators,
    and writes formatted reports to the output/ directory.
    """

    def __init__(self, output_dir: str = config.OUTPUT_DIR) -> None:
        """
        Args:
            output_dir: Directory where report files will be written.
        """
        self.output_dir: str = output_dir
        self.logger: logging.Logger = utils.setup_logger(self.__class__.__name__)
        os.makedirs(self.output_dir, exist_ok=True)

    def detect_suspicious_indicators(self, analysis_results: Dict[str, Any]) -> List[str]:
        """
        Derive a list of human-readable suspicious-activity indicators
        based on simple, transparent thresholds.

        Args:
            analysis_results: The combined analysis dictionary produced
                by PacketAnalyzer.run_full_analysis().

        Returns:
            A list of indicator description strings. Empty if nothing
            noteworthy was found.
        """
        indicators: List[str] = []

        # 1. High SYN packet count from a single source.
        syn_by_source: Dict[str, int] = analysis_results.get("tcp_analysis", {}).get(
            "syn_counts_by_source", {}
        )
        for source_ip, count in syn_by_source.items():
            if count >= config.SYN_FLOOD_THRESHOLD:
                indicators.append(
                    f"High SYN packet count from {source_ip}: {count} SYN packets "
                    f"(threshold: {config.SYN_FLOOD_THRESHOLD}) — possible scan/flood."
                )

        # 2. Repeated DNS requests for the same domain.
        dns_results = analysis_results.get("dns_analysis", {})
        frequency: Dict[str, int] = dns_results.get("domain_query_frequency", {})
        for domain, count in frequency.items():
            if count >= config.REPEATED_DNS_QUERY_THRESHOLD:
                indicators.append(
                    f"Repeated DNS queries for '{domain}': {count} requests "
                    f"(threshold: {config.REPEATED_DNS_QUERY_THRESHOLD}) — possible beaconing."
                )

        # 3. Large traffic bursts (many packets within a short window).
        burst_windows = analysis_results.get("traffic_bursts", [])
        for burst in burst_windows:
            indicators.append(
                f"Traffic burst detected: {burst['packet_count']} packets within "
                f"{config.BURST_WINDOW_SECONDS}s starting at {burst['start_time']}."
            )

        # 4. Unknown / unrecognized protocols.
        unknown_protocols = analysis_results.get("protocol_analysis", {}).get(
            "unknown_protocols", []
        )
        if unknown_protocols:
            indicators.append(
                "Unknown/unrecognized protocols observed: "
                + ", ".join(unknown_protocols)
            )

        return indicators

    def detect_traffic_bursts(self, packet_summaries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect windows of time where the packet rate exceeds the
        configured burst threshold.

        Args:
            packet_summaries: List of packet summary dicts, each
                containing a "timestamp" field.

        Returns:
            A list of dictionaries describing detected burst windows.
        """
        bursts: List[Dict[str, Any]] = []
        timestamps: List[datetime] = []

        for summary in packet_summaries:
            ts_str = summary.get("timestamp")
            if not ts_str or ts_str == "Unknown":
                continue
            try:
                timestamps.append(datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f"))
            except ValueError:
                continue

        timestamps.sort()
        window_start_idx = 0

        for i in range(len(timestamps)):
            while (
                (timestamps[i] - timestamps[window_start_idx]).total_seconds()
                > config.BURST_WINDOW_SECONDS
            ):
                window_start_idx += 1

            packets_in_window = i - window_start_idx + 1
            if packets_in_window >= config.TRAFFIC_BURST_PACKET_COUNT:
                bursts.append({
                    "start_time": timestamps[window_start_idx].strftime(
                        "%Y-%m-%d %H:%M:%S.%f"
                    ),
                    "packet_count": packets_in_window,
                })

        # De-duplicate overlapping burst windows, keeping only the
        # highest packet count per unique start time.
        deduped: Dict[str, Dict[str, Any]] = {}
        for burst in bursts:
            key = burst["start_time"]
            if key not in deduped or burst["packet_count"] > deduped[key]["packet_count"]:
                deduped[key] = burst

        return list(deduped.values())

    def print_console_summary(self, analysis_results: Dict[str, Any]) -> None:
        """
        Print a human-readable summary of the analysis results to the
        console.

        Args:
            analysis_results: The combined analysis dictionary.
        """
        utils.print_section_header("CAPTURE SUMMARY")
        overview = analysis_results.get("overview", {})
        print(f"File analyzed      : {overview.get('file_name', 'N/A')}")
        print(f"Total packets      : {overview.get('total_packets', 0)}")
        print(f"Capture duration   : {overview.get('capture_duration_seconds', 0):.2f} seconds")

        utils.print_section_header("PROTOCOL DISTRIBUTION")
        protocol_dist = analysis_results.get("protocol_analysis", {}).get(
            "protocol_distribution", {}
        )
        for protocol, count in protocol_dist.items():
            print(f"  {protocol:<10}: {count}")

        utils.print_section_header("TCP ANALYSIS")
        tcp_results = analysis_results.get("tcp_analysis", {})
        flags = tcp_results.get("flag_counts", {})
        print(f"  SYN packets        : {flags.get('SYN', 0)}")
        print(f"  ACK packets        : {flags.get('ACK', 0)}")
        print(f"  FIN packets        : {flags.get('FIN', 0)}")
        print(f"  RST packets        : {flags.get('RST', 0)}")
        handshake_info = tcp_results.get("handshake_analysis", {})
        print(f"  TCP connections    : {handshake_info.get('total_tcp_connections', 0)}")
        print(f"  Complete handshakes: {handshake_info.get('complete_handshakes', 0)}")
        print(f"  Incomplete handshakes: {handshake_info.get('incomplete_handshakes', 0)}")

        utils.print_section_header("DNS ANALYSIS")
        dns_results = analysis_results.get("dns_analysis", {})
        print(f"  DNS queries        : {dns_results.get('total_dns_queries', 0)}")
        print(f"  DNS responses      : {dns_results.get('total_dns_responses', 0)}")
        domains = dns_results.get("unique_domains_requested", [])
        print(f"  Unique domains     : {len(domains)}")
        for domain in domains[:10]:
            print(f"    - {domain}")
        if len(domains) > 10:
            print(f"    ... and {len(domains) - 10} more")

        utils.print_section_header("HTTP ANALYSIS")
        http_results = analysis_results.get("http_analysis", {})
        methods = http_results.get("http_methods", {})
        for method, count in methods.items():
            print(f"  {method:<8}: {count}")
        hosts = http_results.get("hosts", [])
        print(f"  Unique hosts       : {len(hosts)}")
        status_codes = http_results.get("response_status_codes", {})
        for code, count in status_codes.items():
            print(f"  Status {code}        : {count}")

        utils.print_section_header("SUSPICIOUS INDICATORS")
        indicators = analysis_results.get("suspicious_indicators", [])
        if indicators:
            for indicator in indicators:
                print(f"  [!] {indicator}")
        else:
            print("  No suspicious indicators detected.")

    def save_json_report(self, analysis_results: Dict[str, Any], file_name: str = config.JSON_REPORT_NAME) -> str:
        """
        Write the full analysis results to a JSON file.

        Args:
            analysis_results: The combined analysis dictionary.
            file_name: Name of the output JSON file.

        Returns:
            The full path to the written JSON report.
        """
        output_path = os.path.join(self.output_dir, file_name)
        try:
            with open(output_path, "w", encoding="utf-8") as json_file:
                json.dump(analysis_results, json_file, indent=4, default=str)
            self.logger.info("JSON report saved to %s", output_path)
        except OSError as exc:
            self.logger.error("Failed to write JSON report: %s", exc)
            raise
        return output_path

    def save_txt_report(self, analysis_results: Dict[str, Any], file_name: str = config.TXT_REPORT_NAME) -> str:
        """
        Write a human-readable plain-text summary report.

        Args:
            analysis_results: The combined analysis dictionary.
            file_name: Name of the output TXT file.

        Returns:
            The full path to the written TXT report.
        """
        output_path = os.path.join(self.output_dir, file_name)
        overview = analysis_results.get("overview", {})
        protocol_dist = analysis_results.get("protocol_analysis", {}).get(
            "protocol_distribution", {}
        )
        tcp_results = analysis_results.get("tcp_analysis", {})
        dns_results = analysis_results.get("dns_analysis", {})
        http_results = analysis_results.get("http_analysis", {})
        indicators = analysis_results.get("suspicious_indicators", [])

        lines: List[str] = []
        lines.append("=" * 60)
        lines.append("NETWORK PACKET ANALYZER - REPORT")
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 60)

        lines.append("\n[ CAPTURE OVERVIEW ]")
        lines.append(f"File analyzed        : {overview.get('file_name', 'N/A')}")
        lines.append(f"Total packets        : {overview.get('total_packets', 0)}")
        lines.append(
            f"Capture duration (s) : {overview.get('capture_duration_seconds', 0):.2f}"
        )

        lines.append("\n[ PROTOCOL DISTRIBUTION ]")
        for protocol, count in protocol_dist.items():
            lines.append(f"  {protocol:<10}: {count}")

        lines.append("\n[ TCP ANALYSIS ]")
        flags = tcp_results.get("flag_counts", {})
        lines.append(f"  SYN packets           : {flags.get('SYN', 0)}")
        lines.append(f"  ACK packets           : {flags.get('ACK', 0)}")
        lines.append(f"  FIN packets           : {flags.get('FIN', 0)}")
        lines.append(f"  RST packets           : {flags.get('RST', 0)}")
        handshake_info = tcp_results.get("handshake_analysis", {})
        lines.append(f"  TCP connections       : {handshake_info.get('total_tcp_connections', 0)}")
        lines.append(f"  Complete handshakes   : {handshake_info.get('complete_handshakes', 0)}")
        lines.append(f"  Incomplete handshakes : {handshake_info.get('incomplete_handshakes', 0)}")

        lines.append("\n[ DNS ANALYSIS ]")
        lines.append(f"  DNS queries           : {dns_results.get('total_dns_queries', 0)}")
        lines.append(f"  DNS responses         : {dns_results.get('total_dns_responses', 0)}")
        domains = dns_results.get("unique_domains_requested", [])
        lines.append(f"  Unique domains        : {len(domains)}")
        for domain in domains:
            lines.append(f"    - {domain}")

        lines.append("\n[ HTTP ANALYSIS ]")
        methods = http_results.get("http_methods", {})
        for method, count in methods.items():
            lines.append(f"  Method {method:<8}: {count}")
        hosts = http_results.get("hosts", [])
        lines.append(f"  Unique hosts          : {len(hosts)}")
        for host in hosts:
            lines.append(f"    - {host}")
        status_codes = http_results.get("response_status_codes", {})
        for code, count in status_codes.items():
            lines.append(f"  Status {code}             : {count}")

        lines.append("\n[ SUSPICIOUS INDICATORS ]")
        if indicators:
            for indicator in indicators:
                lines.append(f"  [!] {indicator}")
        else:
            lines.append("  No suspicious indicators detected.")

        lines.append("\n" + "=" * 60)
        lines.append("END OF REPORT")
        lines.append("=" * 60)

        try:
            with open(output_path, "w", encoding="utf-8") as txt_file:
                txt_file.write("\n".join(lines))
            self.logger.info("TXT report saved to %s", output_path)
        except OSError as exc:
            self.logger.error("Failed to write TXT report: %s", exc)
            raise

        return output_path
